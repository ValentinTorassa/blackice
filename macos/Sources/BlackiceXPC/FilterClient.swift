// The CLI's and the daemon's side of the XPC protocol. Compiled, not run (see Protocols.swift).
import Foundation
import BlackiceCore

public struct FilterClientError: Error, CustomStringConvertible {
    public let description: String
    init(_ description: String) { self.description = description }
}

/// One request and its reply, for `blackice pending`, `approve` and `deny`.
public final class FilterClient {
    public static let replyTimeout: TimeInterval = 10

    private let connection: NSXPCConnection

    /// Connects to the extension of `teamID`, the team this binary is signed with, on the Mach
    /// service of the extension inside `app`: the build this binary ships with.
    public init(teamID: String, app: URL = Bundle.main.bundleURL) throws {
        guard let requirement = Peers.filterRequirement(teamID: teamID) else {
            throw FilterClientError("this binary has no valid Team ID")
        }
        guard let service = Peers.machServiceName(teamID: teamID, app: app) else {
            throw FilterClientError("the network extension inside \(app.path) names no valid XPC service")
        }
        connection = NSXPCConnection(machServiceName: service, options: [])
        // Checked on every reply: only our own extension can answer.
        connection.setCodeSigningRequirement(requirement)
        connection.remoteObjectInterface = NSXPCInterface(with: FilterServiceXPC.self)
        connection.resume()
    }

    deinit { connection.invalidate() }

    public func pending() throws -> PendingReply {
        try call(PendingReply.self) { proxy, done in
            proxy.pending(try Messages.encode(PendingRequest()), reply: done)
        }
    }

    public func answer(_ request: AnswerRequest) throws -> AnswerReply {
        try call(AnswerReply.self) { proxy, done in
            proxy.answer(try Messages.encode(request), reply: done)
        }
    }

    public func forget() throws -> AnswerReply {
        try call(AnswerReply.self) { proxy, done in
            proxy.forget(try Messages.encode(ForgetRequest()), reply: done)
        }
    }

    /// `blackice run`. Keep the same client for the whole run: the run ends with its connection.
    public func run(_ request: RunRequest) throws -> RunReply {
        try call(RunReply.self) { proxy, done in
            proxy.run(try Messages.encode(request), reply: done)
        }
    }

    private func call<Reply: CheckedMessage>(_ type: Reply.Type,
                                             _ send: (FilterServiceXPC, @escaping (Data) -> Void) throws -> Void) throws -> Reply {
        let box = ReplyBox()
        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ error in
            box.fail("cannot reach the network extension (\((error as NSError).domain) \((error as NSError).code)); " +
                     "is blackice started?")
        }) as? FilterServiceXPC else { throw FilterClientError("cannot make the XPC proxy") }
        try send(proxy) { data in box.finish(data) }
        guard let data = box.wait(timeout: Self.replyTimeout) else {
            throw FilterClientError(box.failure ?? "the network extension did not answer in time")
        }
        do {
            return try Messages.decode(Reply.self, from: data)
        } catch {
            throw FilterClientError("the network extension sent an invalid reply: \(error)")
        }
    }
}

/// A reply or a failure, set once from the XPC queue.
private final class ReplyBox: @unchecked Sendable {
    private let semaphore = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var data: Data?
    private(set) var failure: String?
    private var done = false

    func finish(_ value: Data) {
        lock.lock()
        defer { lock.unlock() }
        guard !done else { return }
        done = true
        data = value
        semaphore.signal()
    }

    func fail(_ message: String) {
        lock.lock()
        defer { lock.unlock() }
        guard !done else { return }
        done = true
        failure = message
        semaphore.signal()
    }

    func wait(timeout: TimeInterval) -> Data? {
        guard semaphore.wait(timeout: .now() + timeout) == .success else { return nil }
        lock.lock(); defer { lock.unlock() }
        return data
    }
}

/// The daemon's intake: registers with the extension, takes the configuration it sends back and
/// turns its messages into events. Each event names the generation of the configuration the
/// extension held when it sent it; when the daemon holds another, it calls `configuration()`,
/// which registers again on the same connection and returns what the extension holds now. The
/// daemon never reads a configuration from anywhere else.
/// When the connection ends (the extension stopped or restarted), the stream finishes, the daemon
/// stops its hooks and exits with an error, so launchd starts it again and it registers anew.
/// After an upgrade that is the new binary, which connects to the new build's Mach service.
public final class XPCEventIntake: NSObject, EventIntake, EventReceiverXPC, @unchecked Sendable {
    private let teamID: String
    private let app: URL
    private let onVerdict: @Sendable (String, Verdict) -> Void
    private let report: @Sendable (String) -> Void
    private let lock = NSLock()
    private var continuation: AsyncStream<IntakeMessage>.Continuation?
    private var connection: NSXPCConnection?
    private var stopped = false

    /// `app` is the Blackice.app whose extension it connects to.
    public init(teamID: String, app: URL = Bundle.main.bundleURL, onVerdict: @escaping @Sendable (String, Verdict) -> Void,
                report: @escaping @Sendable (String) -> Void) {
        self.teamID = teamID
        self.app = app
        self.onVerdict = onVerdict
        self.report = report
    }

    public func messages() -> AsyncStream<IntakeMessage> {
        AsyncStream { continuation in
            guard let requirement = Peers.filterRequirement(teamID: teamID) else {
                report("no valid Team ID")
                continuation.finish()
                return
            }
            guard let service = Peers.machServiceName(teamID: teamID, app: app) else {
                report("the network extension inside \(app.path) names no valid XPC service")
                continuation.finish()
                return
            }
            let connection = NSXPCConnection(machServiceName: service, options: [])
            connection.setCodeSigningRequirement(requirement)
            connection.remoteObjectInterface = NSXPCInterface(with: FilterServiceXPC.self)
            connection.exportedInterface = NSXPCInterface(with: EventReceiverXPC.self)
            connection.exportedObject = self
            connection.invalidationHandler = { [report] in
                report("the connection to the network extension ended")
                continuation.finish()
            }
            connection.interruptionHandler = { [report] in
                report("the network extension went away")
                continuation.finish()
            }
            // Set before `stop` can see the stream: a stream finished first never calls a handler
            // set after, and the connection then stayed open, so the extension went on sending
            // events to a daemon on its way out, each to wait until its deadline.
            let opened = ObjectIdentifier(connection)
            continuation.onTermination = { [weak self] _ in self?.close(opened) }
            lock.lock()
            guard !stopped else {
                lock.unlock()
                connection.invalidate()
                continuation.finish()
                return
            }
            self.continuation = continuation
            self.connection = connection
            // Resumed under the lock, so that `stop` comes either before, and the connection is
            // never resumed, or after, and finishing the stream closes it. NSXPCConnection calls
            // its handlers on a queue of its own, never from within resume().
            connection.resume()
            lock.unlock()
            Task { [report] in
                do {
                    let configuration = try await self.configuration()
                    report("registered with the network extension; configuration \(configuration.summary)")
                    continuation.yield(.registered(configuration))
                } catch {
                    report("registration failed: \(error)")
                    continuation.finish()
                }
            }
        }
    }

    /// Registers on the open connection and returns the configuration in the extension's reply.
    /// Registering again on the same connection only asks for the configuration once more.
    public func configuration() async throws -> DaemonConfiguration {
        guard let connection = currentConnection() else { throw FilterClientError("not connected to the network extension") }
        let request = try Messages.encode(RegisterRequest())
        return try await withCheckedThrowingContinuation { continuation in
            let once = ResumeOnce(continuation)
            guard let proxy = connection.remoteObjectProxyWithErrorHandler({ error in
                let error = error as NSError
                once.resume(throwing: FilterClientError("cannot reach the network extension (\(error.domain) \(error.code))"))
            }) as? FilterServiceXPC else {
                once.resume(throwing: FilterClientError("cannot make the XPC proxy"))
                return
            }
            proxy.register(request) { data in
                do {
                    once.resume(returning: try RegisterReply.configuration(from: data))
                } catch {
                    once.resume(throwing: FilterClientError("the network extension did not accept the registration: \(error)"))
                }
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + FilterClient.replyTimeout) {
                once.resume(throwing: FilterClientError("the network extension did not answer the registration in time"))
            }
        }
    }

    /// Sends a hook's answer, with the event's token, on the daemon's own connection: the extension
    /// takes a token only there. Only the daemon sends these.
    public func answer(_ request: AnswerRequest) async throws -> AnswerReply {
        guard let connection = currentConnection() else { throw FilterClientError("not connected to the network extension") }
        let data = try Messages.encode(request)
        return try await withCheckedThrowingContinuation { continuation in
            let once = ResumeOnce(continuation)
            guard let proxy = connection.remoteObjectProxyWithErrorHandler({ error in
                let error = error as NSError
                once.resume(throwing: FilterClientError("cannot reach the network extension (\(error.domain) \(error.code))"))
            }) as? FilterServiceXPC else {
                once.resume(throwing: FilterClientError("cannot make the XPC proxy"))
                return
            }
            proxy.answer(data) { reply in
                do {
                    once.resume(returning: try Messages.decode(AnswerReply.self, from: reply))
                } catch {
                    once.resume(throwing: FilterClientError("the network extension sent an invalid reply: \(error)"))
                }
            }
            // Its own error: the connection may be up and the extension slow, and the answer taken.
            DispatchQueue.global().asyncAfter(deadline: .now() + FilterClient.replyTimeout) {
                once.resume(throwing: AnswerReplyTimeout(seconds: FilterClient.replyTimeout))
            }
        }
    }

    /// Ends the stream of messages, and the connection with it, as when the extension goes away:
    /// the daemon got SIGTERM. A stream asked for later ends at once.
    public func stop() {
        lock.lock()
        stopped = true
        let continuation = self.continuation
        lock.unlock()
        continuation?.finish()
    }

    /// Whether `stop` was called.
    public var isStopped: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopped
    }

    private func currentConnection() -> NSXPCConnection? {
        lock.lock()
        defer { lock.unlock() }
        return connection
    }

    /// Ends the connection `opened` names, with its stream, when it is still the one held.
    private func close(_ opened: ObjectIdentifier) {
        lock.lock()
        guard let current = connection, ObjectIdentifier(current) == opened else {
            lock.unlock()
            return
        }
        connection = nil
        continuation = nil
        lock.unlock()
        current.invalidate()
    }

    public func receive(_ message: Data, reply: @escaping (Bool) -> Void) {
        let decoded: DaemonMessage
        do {
            decoded = try Messages.decode(DaemonMessage.self, from: message)
        } catch {
            report("refused a message from the network extension: \(error)")
            reply(false)
            return
        }
        switch decoded.kind {
        case .event:
            lock.lock()
            let continuation = self.continuation
            lock.unlock()
            if let event = decoded.event, let generation = decoded.generation {
                continuation?.yield(.event(event, generation: generation))
            }
        case .verdict:
            if let id = decoded.eventID, let verdict = decoded.verdict { onVerdict(id, verdict) }
        }
        reply(true)
    }
}

/// Resumes a continuation once, from whichever of the reply, the error handler and the timeout
/// comes first.
private final class ResumeOnce<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Value, Error>?

    init(_ continuation: CheckedContinuation<Value, Error>) { self.continuation = continuation }

    func resume(returning value: Value) { take()?.resume(returning: value) }
    func resume(throwing error: Error) { take()?.resume(throwing: error) }

    private func take() -> CheckedContinuation<Value, Error>? {
        lock.lock()
        defer { lock.unlock() }
        let current = continuation
        continuation = nil
        return current
    }
}
