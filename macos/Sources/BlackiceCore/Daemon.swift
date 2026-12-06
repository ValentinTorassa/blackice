import Darwin
import Foundation

/// What the extension sends the daemon, in the order the intake receives it.
public enum IntakeMessage: Sendable {
    /// The extension accepted the registration and sent the configuration it holds.
    case registered(DaemonConfiguration)
    /// A paused connection, with the generation of the configuration the extension held when it
    /// sent the event.
    case event(HookEvent, generation: UInt64)
}

/// Where the daemon's events and configuration come from: the extension.
///
/// BlackiceXPC.XPCEventIntake implements this over XPC from the extension, checking the
/// extension's code signature and every message (`Messages.decode`). Tests provide their own.
/// Do not back it with a socket, a file or anything else another local process could write to:
/// a forged event would make the daemon run hooks with data the attacker chose, and a forged
/// configuration would make it run the attacker's hooks.
public protocol EventIntake: Sendable {
    /// Registers with the extension and yields the configuration it sends back, then the events.
    /// Finishes when the connection ends.
    func messages() -> AsyncStream<IntakeMessage>
    /// Asks the extension again for the configuration it holds now.
    func configuration() async throws -> DaemonConfiguration
    /// Sends a hook's answer, with the event's token, on the same connection. The extension takes
    /// an answer with a token only from the daemon it registered.
    func answer(_ request: AnswerRequest) async throws -> AnswerReply
}

/// Where the daemon sends a hook's answer: to the extension, through `EventIntake.answer`.
public typealias AnswerSender = @Sendable (AnswerRequest) async throws -> AnswerReply

/// The extension did not reply to an answer within `seconds`. Unlike a connection that is gone
/// (`unreachable`), the answer may still have been taken, late: it is logged as `reply_timeout`.
public struct AnswerReplyTimeout: Error, CustomStringConvertible {
    public let seconds: TimeInterval

    public init(seconds: TimeInterval) { self.seconds = seconds }

    public var description: String { "the network extension did not reply to the answer within \(Int(seconds)) s" }
}

/// Writes one line of the daemon's own to stderr (or `handle`), which the LaunchAgent sends to
/// daemon.err.log, after the time in UTC to the millisecond and the daemon's PID, so that it can
/// be put beside the event log and the system log, and told from the lines of the daemon before:
/// `2026-11-14T21:03:04.123Z [82988] blackice daemon: …`. A write that fails is dropped:
/// `FileHandle.write(_:)` raises an Objective-C exception for one (a full disk, a closed pipe),
/// which ends the process, and a daemon that cannot say a line should go on answering.
public func daemonLine(_ text: String, to handle: FileHandle = .standardError, at date: Date = Date()) {
    try? handle.write(contentsOf: Data((daemonLinePrefix(at: date, pid: getpid()) + text + "\n").utf8))
}

func daemonLinePrefix(at date: Date, pid: pid_t) -> String {
    "\(EventLog.timestamp(date)) [\(pid)] blackice daemon: "
}

/// Sets the files the daemon's stdout and stderr go to (`descriptors`) to mode 0600, when they
/// are regular files of the current user's: launchd creates daemon.out.log and daemon.err.log
/// with mode 0644. Their directory is private, which keeps others out today, but a file moved or
/// copied out of it takes its own mode along, and the event log beside them is 0600 by itself.
/// A terminal or a pipe is left as it is, and so is a file of another user's.
public func makeDaemonOutputPrivate(_ descriptors: [Int32] = [STDOUT_FILENO, STDERR_FILENO]) {
    for descriptor in descriptors {
        var info = stat()
        guard fstat(descriptor, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == geteuid(),
              (info.st_mode & 0o7777) != 0o600 else { continue }
        _ = fchmod(descriptor, 0o600)
    }
}

/// The hooks and the timeout the daemon runs with. They come only from the configuration the
/// extension holds, the one `blackice start` and `blackice mode` saved after Touch ID, and never
/// from a file: any program of the user can start `blackice daemon`, but it cannot choose the
/// hooks that daemon runs.
public struct DaemonConfiguration: Equatable, Sendable {
    public let generation: UInt64
    /// The whole blackice.toml, parsed with the strict parser. The daemon uses its hooks (those
    /// `answers` in [agent] leaves running) and its timeout.
    public let config: BlackiceConfig

    public init(generation: UInt64, configText: String) throws {
        guard generation > 0 else { throw ProviderConfigurationError("generation must be at least 1") }
        self.generation = generation
        config = try BlackiceConfig(text: configText)
    }

    public var hooks: [Hook] { config.activeHooks }
    public var timeoutSeconds: Int { config.timeoutSeconds }

    public var summary: String {
        let count = hooks.count == 1 ? "1 hook" : "\(hooks.count) hooks"
        return "generation \(generation), \(count), timeout \(timeoutSeconds) s"
    }
}

/// The configuration the daemon holds. When an event names another generation, the daemon asks
/// the extension again rather than trusting the event or keeping old hooks; an older generation
/// never replaces a newer one.
public actor ConfigurationStore {
    private var held: DaemonConfiguration?
    private var fetching: Task<DaemonConfiguration, Error>?
    private let fetch: @Sendable () async throws -> DaemonConfiguration
    private let loaded: @Sendable (DaemonConfiguration) -> Void

    /// `fetch` asks the extension for its configuration; `loaded` is told about each one the
    /// store takes.
    public init(fetch: @escaping @Sendable () async throws -> DaemonConfiguration,
                loaded: @escaping @Sendable (DaemonConfiguration) -> Void = { _ in }) {
        self.fetch = fetch
        self.loaded = loaded
    }

    public var current: DaemonConfiguration? { held }

    /// Takes a configuration from the extension, unless the store holds a newer one. Returns the
    /// configuration held afterwards.
    @discardableResult
    public func offer(_ configuration: DaemonConfiguration) -> DaemonConfiguration {
        if let held, held.generation >= configuration.generation { return held }
        held = configuration
        loaded(configuration)
        return configuration
    }

    /// The configuration for an event of `generation`: the one held when it matches, otherwise the
    /// newest the extension has. A fetch already under way is joined; if it brings another
    /// generation (it may have started before the change), one more fetch follows. The result can
    /// still be another generation when the configuration changed again; the caller checks.
    public func configuration(for generation: UInt64) async throws -> DaemonConfiguration {
        if let held, held.generation == generation { return held }
        if let fetching {
            let joined = try await result(of: fetching)
            if joined.generation == generation { return joined }
        }
        return try await result(of: fetching ?? startFetch())
    }

    private func startFetch() -> Task<DaemonConfiguration, Error> {
        let task = Task { [fetch] in try await fetch() }
        fetching = task
        return task
    }

    private func result(of task: Task<DaemonConfiguration, Error>) async throws -> DaemonConfiguration {
        defer { if fetching == task { fetching = nil } }
        return offer(try await task.value)
    }
}

/// The user the daemon runs as, read from the user database and from confstr, never from the
/// environment, which whoever started the process chose.
public struct UserAccount: Equatable, Sendable {
    public let uid: uid_t
    public let name: String
    /// The home directory from the user database.
    public let home: String
    /// The per-user temporary directory, confstr(_CS_DARWIN_USER_TEMP_DIR), as macOS spells it
    /// (with a trailing slash).
    public let temporaryDirectory: String

    public init(uid: uid_t, name: String, home: String, temporaryDirectory: String) throws {
        guard !name.isEmpty, name.utf8.count <= 255,
              name.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value != 0x7F && $0 != "=" && $0 != "/" }) else {
            throw FileSafetyError("user name", "is empty or not a plain name")
        }
        for (label, path) in [("home directory", home), ("temporary directory", temporaryDirectory)] {
            guard path.hasPrefix("/"), path.utf8.count <= Int(PATH_MAX),
                  !path.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) else {
                throw FileSafetyError(label, "must be an absolute path without control characters")
            }
        }
        self.uid = uid
        self.name = name
        self.home = home
        self.temporaryDirectory = temporaryDirectory
    }

    public var homeURL: URL { URL(fileURLWithPath: home, isDirectory: true) }
    public var temporaryURL: URL { URL(fileURLWithPath: temporaryDirectory, isDirectory: true) }

    /// The real user ID's entry in the user database (getpwuid_r), and its temporary directory.
    public static func current() throws -> UserAccount {
        let uid = getuid()
        let size = 16_384
        let entry: (name: String, home: String)? = withUnsafeTemporaryAllocation(of: CChar.self, capacity: size) { buffer in
            var record = passwd()
            var result: UnsafeMutablePointer<passwd>?
            guard let base = buffer.baseAddress, getpwuid_r(uid, &record, base, size, &result) == 0, result != nil,
                  let name = record.pw_name, let home = record.pw_dir else { return nil }
            return (String(cString: name), String(cString: home))
        }
        guard let entry else { throw FileSafetyError("uid \(uid)", "has no entry in the user database") }
        let length = confstr(_CS_DARWIN_USER_TEMP_DIR, nil, 0)
        guard length > 0 else { throw FileSafetyError("_CS_DARWIN_USER_TEMP_DIR", "confstr failed: \(errnoText(errno))") }
        var buffer = [CChar](repeating: 0, count: length)
        guard confstr(_CS_DARWIN_USER_TEMP_DIR, &buffer, length) > 0 else {
            throw FileSafetyError("_CS_DARWIN_USER_TEMP_DIR", "confstr failed: \(errnoText(errno))")
        }
        let temporary = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return try UserAccount(uid: uid, name: entry.name, home: entry.home, temporaryDirectory: temporary)
    }
}

/// Where `blackice daemon` keeps its files. Callers pass the directories from `UserAccount`.
public enum DaemonPaths {
    /// ~/Library/Logs/blackice, private (0700): the event log, the logs set aside before it
    /// (`EventLog.rotated`), and launchd's copies of the daemon's stdout and stderr.
    public static func logDirectory(home: URL) -> URL {
        home.appendingPathComponent("Library/Logs/blackice", isDirectory: true)
    }

    /// ~/Library/Logs/blackice/runs, private (0700): one log per `blackice run --log`.
    public static func runLogDirectory(home: URL) -> URL {
        logDirectory(home: home).appendingPathComponent("runs", isDirectory: true)
    }

    /// The JSONL event log.
    public static func eventLog(home: URL) -> URL {
        logDirectory(home: home).appendingPathComponent("events.jsonl")
    }

    /// The private directory for the hooks' per-event directories, under the user's own temporary
    /// directory.
    public static func hookDirectory(temporary: URL) -> URL {
        temporary.appendingPathComponent("blackice-hooks", isDirectory: true)
    }
}

/// The user-level side of blackice: takes paused connections from the intake, runs the hooks
/// of the configuration the extension holds for each one, and records everything in the event
/// log. It does not decide anything itself. A hook answers on its stdout (`HookAnswer`), and the
/// daemon sends that answer to the extension for the event's app and host, with the event's
/// token, which no hook ever gets.
///
/// When the agent that answers fails by itself, the next connected agent answers that event
/// (`BlackiceConfig.fallbackHooks`, `answer(_:with:then:_:send:)`). On 20 and 29 November 2026 one
/// agent's hook exited with status 1 in about 200 ms for every event, two other agents were
/// connected, and 168 of 183 and 169 of 188 events were dropped at their timeout.
public final class Daemon: Sendable {
    /// How long after the answering agent was last tried a new event goes straight to the next
    /// agent, once the answering one has failed `FailingHooks.threshold` times in a row. An agent
    /// that fails fast costs little to try, but one that fails slowly (a provider that answers
    /// with an error after 20 s) would leave the next agent too little of the event's time.
    public static let retryAnswererAfter: TimeInterval = 600
    /// The `reason` of a `hook_fallback` for an answering agent that was not tried.
    static let skippedReason = "failing"

    public let log: EventLog
    public let runner: HookRunner
    /// What tells the daemon about sleep and wake, once `watchSystemPower` gave it one: a
    /// measurement, with everything it does in SystemPower.swift.
    let power = SystemPowerWatch()
    private let reportLogFailure: @Sendable (Error) -> Void
    private let failures = FailureRun()
    /// The events whose hooks the daemon before this one ran to their end (`EndedEvents`).
    private let endedBefore: EndedEvents
    /// The time of day, for when the answering agent was last tried. Tests replace it.
    private let now: @Sendable () -> Date

    /// `reportLogFailure` is called for every record the log could not take. The default prints
    /// to stderr, which the LaunchAgent sends to its own file.
    ///
    /// A run of hooks that failed, which the end of the log shows with no answer after it, goes on
    /// from where the daemon before this one left it: launchd starts the daemon again whenever
    /// the extension restarts (an upgrade, a `start`) and at login, and a count that started over
    /// made the next `hooks_failing` say 3 in a row since a minute ago after 299 over 13 hours.
    /// When the answering agent was last tried is not in the log: a daemon that starts tries it
    /// first, whatever the run's count.
    public init(log: EventLog, runner: HookRunner,
                reportLogFailure: @escaping @Sendable (Error) -> Void = Daemon.printLogFailure,
                now: @escaping @Sendable () -> Date = { Date() }) {
        self.log = log
        self.runner = runner
        self.reportLogFailure = reportLogFailure
        self.now = now
        endedBefore = EndedEvents(url: log.url)
        if let run = FailingHooks.read(url: log.url, minimum: 1) {
            failures.count = run.count
            failures.since = run.since
            failures.fallbackAnswered = run.fallbackAnswered
        }
    }

    /// Sets the event log aside when it has grown past `limit` (`EventLog.rotate`), and says so
    /// with `say`. For the start of the daemon, once `init` has read the end of the log and
    /// before the first event. A rotation that cannot be done is said once, here, and the log
    /// goes on in the file it has; the next start tries again.
    public func rotateLog(past limit: off_t = EventLog.rotationBytes, say: (String) -> Void = { daemonLine($0) }) {
        do {
            guard try log.rotate(past: limit) else { return }
            say("the event log was set aside as \(EventLog.rotated(log.url, 1).lastPathComponent), and a new one starts")
        } catch {
            say("the event log was not set aside: \(error)")
        }
    }

    /// Handles events until the intake finishes, several at a time. The group discards each
    /// event's task as it ends: a plain task group keeps finished ones until they are collected,
    /// and this one lasts as long as the daemon. It returns once every event's task has ended.
    ///
    /// With `stopHooksWhenIntakeEnds`, as `blackice daemon` runs it, the end of the intake stops
    /// the hooks (`HookRunner.stopAll`), so that it returns within the grace period: the extension
    /// that sent their events is gone, and with it their tokens. Up to 1.0.7 it waited for each
    /// hook to end on its own or at its timeout, and launchd could not start the next daemon
    /// meanwhile, so the restarted extension's events found none (`event_not_sent no_daemon`).
    ///
    /// An event it has already taken runs no hook again (`hooks_skipped`, `already_received`). The
    /// extension sends a daemon that registers the events still waiting (since 1.1.0), and one
    /// raised while the daemon registers can reach it both on its own and in that resend: its
    /// agent would run twice for one connection, and the second answer be refused as spent. Nor
    /// does an event whose hooks the daemon before this one ran to their end (`hooks_skipped`,
    /// `already_ran`): that resend brings those too, and their hooks had their say.
    public func run(_ intake: some EventIntake, stopHooksWhenIntakeEnds: Bool = false) async {
        let store = ConfigurationStore(fetch: { try await intake.configuration() },
                                       loaded: { configuration in self.record(.configurationLoaded(configuration)) })
        // The events taken, each until its deadline, after which the extension sends it no more.
        var taken: [String: Date] = [:]
        await withDiscardingTaskGroup { group in
            for await message in intake.messages() {
                switch message {
                case .registered(let configuration):
                    await store.offer(configuration)
                case .event(let event, let generation):
                    let now = Date()
                    taken = taken.filter { $0.value > now }
                    guard taken.updateValue(event.deadline, forKey: event.id) == nil else {
                        record(.hooksSkipped(eventID: event.id, reason: "already_received"))
                        continue
                    }
                    guard !endedBefore.contains(event) else {
                        record(.hooksSkipped(eventID: event.id, reason: "already_ran"))
                        continue
                    }
                    group.addTask {
                        await self.handle(event, generation: generation, store: store) { try await intake.answer($0) }
                    }
                }
            }
            if stopHooksWhenIntakeEnds { runner.stopAll() }
        }
    }

    /// Logs the event, then runs the hooks of the configuration of the event's generation and
    /// sends their answers with `send`. When that configuration cannot be had, no hook runs, and
    /// with no answer the extension denies the connection at its deadline.
    public func handle(_ event: HookEvent, generation: UInt64, store: ConfigurationStore, send: @escaping AnswerSender) async {
        record(.eventReceived(event))
        let configuration: DaemonConfiguration
        do {
            configuration = try await store.configuration(for: generation)
        } catch {
            record(.hooksSkipped(eventID: event.id, reason: "configuration_unavailable"))
            return
        }
        guard configuration.generation == generation else {
            // The extension holds another configuration now. Installing it dropped every paused
            // connection, this event's included, so its token is already dead.
            record(.hooksSkipped(eventID: event.id, reason: "configuration_changed"))
            return
        }
        await runHooks(for: event, configuration, send: send)
    }

    /// Logs the event, runs the configuration's hooks for it, logs how each one went and sends
    /// their answers with `send`.
    public func handle(_ event: HookEvent, with configuration: DaemonConfiguration, send: @escaping AnswerSender) async {
        record(.eventReceived(event))
        await runHooks(for: event, configuration, send: send)
    }

    private func runHooks(for event: HookEvent, _ configuration: DaemonConfiguration, send: @escaping AnswerSender) async {
        let hooks = configuration.hooks.filter { $0.on == event.event }
        guard !hooks.isEmpty else {
            record(.noHooks(eventID: event.id))
            return
        }
        let fallbacks = configuration.config.fallbackHooks.filter { $0.on == event.event }
        // One task per hook, so each answer goes out as soon as its hook is done. With several
        // hooks the first answer counts; the token is spent then, and later ones are refused.
        await withTaskGroup(of: Void.self) { group in
            for hook in hooks {
                group.addTask {
                    // Only the answering agent's hook has others to answer in its place.
                    let others = hook.program?.instructions == nil ? [] : fallbacks
                    await self.answer(event, with: hook, then: others, configuration, send: send)
                }
            }
        }
    }

    /// Runs `hook` for the event, and when it fails by itself (`failed`: it exited with another
    /// status, died of a signal or printed no answer) the first of `fallbacks`, the hooks of the
    /// other connected agents, then the next when that one fails the same way. Each is logged with
    /// a `hook_fallback` before it starts, and runs as any hook does: through the runner, with its
    /// slot and its place in the queue, started only with its signature and with its agent's home
    /// checked; its answer goes to the extension with the event's token as any answer.
    ///
    /// Never after a hook that was refused or whose agent's home changed, where the event waits for
    /// its owner as before, nor after one that ran out of time, since the event is over. And only
    /// while the runner would still start a hook that had to wait for the event (`startsInTime`).
    ///
    /// Once the answering agent has failed `FailingHooks.threshold` times in a row it is not tried
    /// for every event: a new one goes straight to the fallback hooks, and the agent is tried
    /// first again `retryAnswererAfter` after its last try, or as soon as another configuration is
    /// loaded. One answer from it ends the run. An event with too little time left for another
    /// agent is the answering one's alone, as it always was.
    private func answer(_ event: HookEvent, with hook: Hook, then fallbacks: [Hook], _ configuration: DaemonConfiguration,
                        send: @escaping AnswerSender) async {
        var failedLine = hook.line
        var reason = Self.skippedReason
        let inTime = Self.startsInTime(event, timeoutSeconds: configuration.timeoutSeconds,
                                       minimumStartBudget: runner.options.minimumStartBudget)
        if fallbacks.isEmpty || !inTime || triesAnswerer(generation: configuration.generation) {
            guard case .failed(let why) = await run(hook, for: event, configuration, send: send, fallback: false) else { return }
            reason = why
        }
        for next in fallbacks {
            guard Self.startsInTime(event, timeoutSeconds: configuration.timeoutSeconds,
                                    minimumStartBudget: runner.options.minimumStartBudget) else { return }
            record(.hookFallback(eventID: event.id, hookLine: failedLine, toHookLine: next.line, reason: reason))
            guard case .failed(let why) = await run(next, for: event, configuration, send: send, fallback: true) else { return }
            failedLine = next.line
            reason = why
        }
    }

    /// Whether a hook that takes another's place would still get to answer the event: as much of
    /// its time is left as the runner asks of a hook that waited for a slot (`minimumStartBudget`,
    /// or the whole timeout when that is shorter).
    static func startsInTime(_ event: HookEvent, timeoutSeconds: Int, minimumStartBudget: TimeInterval,
                             at date: Date = Date()) -> Bool {
        event.deadline.timeIntervalSince(date) >= min(minimumStartBudget, TimeInterval(timeoutSeconds))
    }

    /// Runs one hook for the event, logs how it went and sends its answer. What came of it.
    private func run(_ hook: Hook, for event: HookEvent, _ configuration: DaemonConfiguration, send: AnswerSender,
                     fallback: Bool) async -> Delivery {
        let results = await runner.run([hook], for: event, timeoutSeconds: configuration.timeoutSeconds,
                                       notes: configuration.config.agentNotes) { progress in
            switch progress {
            case .queued(let hookLine, let waiting):
                self.record(.hookQueued(eventID: event.id, hookLine: hookLine, waiting: waiting))
            case .started(let hookLine, let pid, let waited):
                self.record(.hookStarted(eventID: event.id, hookLine: hookLine, pid: pid, waited: waited))
            case .finished(let result):
                self.record(.hookFinished(eventID: event.id, result))
            }
        }
        var delivery = Delivery.none
        for result in results { delivery = await deliver(result, for: event, send: send, fallback: fallback) }
        return delivery
    }

    /// What came of a hook's run, for whether another hook takes its place.
    private enum Delivery {
        /// It answered.
        case answered
        /// It gave no answer of its own making (`failed`); `reason` as its `hook_no_answer` has it.
        case failed(reason: String)
        /// Anything else: it did not run, ran out of time, or its agent's home changed.
        case none
    }

    /// Logs what a hook that ran answered, and sends the answer. A hook that ran in the answering
    /// agent's place (`fallback`) is marked so in its records, and neither its failure nor its
    /// answer counts for the run of hooks failing in a row: that run is the answering agent's.
    private func deliver(_ result: HookResult, for event: HookEvent, send: AnswerSender, fallback: Bool) async -> Delivery {
        switch result.answer {
        case nil:
            return .none
        case .failure(let missing)?:
            var previous: String?
            if case .output(.unrecognized) = missing { previous = HookAnswer.previousLinePrefix(result.stdout) }
            let stdoutLine = Self.failedLine(result, missing)
            let now = Date()
            record(.hookNoAnswer(eventID: event.id, hookLine: result.hookLine, missing, previousPrefix: previous,
                                 stdoutLine: stdoutLine, fallback: fallback), at: now)
            guard Self.failed(missing) else { return .none }
            if !fallback { countFailure(missing.reason, stderr: result.stderr, stdoutLine: stdoutLine, at: now) }
            return .failed(reason: missing.reason)
        case .success(let answer)?:
            record(.hookAnswered(eventID: event.id, hookLine: result.hookLine, answer, fallback: fallback))
            if fallback { countFallbackAnswer() } else { countAnswer() }
            guard let request = Self.request(answer, for: event) else {
                record(.answerRefused(eventID: event.id, hookLine: result.hookLine, reason: "invalid_event"))
                return .answered
            }
            let reason: String
            do {
                let reply = try await send(request)
                guard reply.status != .done else { return .answered }
                reason = reply.reason
            } catch {
                reason = error is AnswerReplyTimeout ? "reply_timeout" : "unreachable"
                daemonLine("the answer of hook line \(result.hookLine) for event \(event.id) was not taken: \(error)")
            }
            record(.answerRefused(eventID: event.id, hookLine: result.hookLine, reason: reason))
            return .answered
        }
    }

    // MARK: - Hooks failing in a row

    /// Whether a hook that ran and gave no answer failed by itself: it exited with another status,
    /// died of a signal of its own, or printed no answer. Not when it ran out of time, which a busy
    /// queue or a sleep causes, nor when its home changed while it ran.
    static func failed(_ missing: HookResult.NoAnswer) -> Bool {
        switch missing {
        case .exitStatus, .signaled, .output: return true
        case .deadline, .unsafeHome: return false
        }
    }

    /// The start of the last line on stdout of a hook that exited with another status than 0 or
    /// died of a signal, for its `hook_no_answer` record; nil for any other reason, whose last
    /// line is model output or says nothing about a failure. Some programs write their error to
    /// stdout and nothing to stderr: without this the log, `blackice status` and the menu could
    /// only say "it exited with status 1".
    static func failedLine(_ result: HookResult, _ missing: HookResult.NoAnswer) -> String? {
        switch missing {
        case .exitStatus, .signaled: return HookAnswer.failedLinePrefix(result.stdout, truncated: result.stdoutTruncated)
        case .deadline, .output, .unsafeHome: return nil
        }
    }

    /// The counts at which `hooks_failing` is written: 3, 10, 30, 100, 300, 1000 and so on, often
    /// at first and ever less after, so that an agent that stays broken does not fill the log.
    static func isMilestone(_ count: Int) -> Bool {
        guard count >= 3 else { return false }
        var rest = count
        while rest % 10 == 0 { rest /= 10 }
        return rest == 3 || (rest == 1 && count >= 10)
    }

    /// One more hook failed. Every hook may be failing the same way, such as an agent whose login
    /// expired, and the log then holds only a `hook_no_answer` per event: the run's count, its
    /// latest reason and the last line its hook wrote to stderr go in a record of their own, which
    /// `blackice status` and the menu show. That line is taken as `FailingHooks` takes it from the
    /// hook's own record (`FailingHooks.lastLine`), so that both say the same: an agent says why
    /// it failed last, after a banner or its progress, often in color. `stdoutLine`, the start of
    /// its last line on stdout when it exited with another status or died of a signal, goes with
    /// it, for a program that says there why it failed. Nothing stops the hooks; the next event
    /// runs them as always.
    private func countFailure(_ reason: String, stderr: String, stdoutLine: String?, at date: Date) {
        failures.lock.lock()
        defer { failures.lock.unlock() }
        if failures.count == 0 { failures.since = date }
        failures.count += 1
        guard Self.isMilestone(failures.count) else { return }
        record(.hooksFailing(count: failures.count, reason: reason, stderrLine: FailingHooks.lastLine(stderr) ?? "",
                             stdoutLine: stdoutLine, fallbackAnswered: failures.fallbackAnswered,
                             since: failures.since ?? date))
    }

    /// Whether this event's answering agent is tried before the fallback hooks: always, until it
    /// has failed `FailingHooks.threshold` times in a row; then only when its last try is
    /// `retryAnswererAfter` old, and that try is this one. A clock that went back does not keep it
    /// from being tried, and neither does a try under another configuration: its owner may have
    /// picked another agent to answer, or mended this one, and the agent that failed would
    /// otherwise go on standing in for the one just picked.
    private func triesAnswerer(generation: UInt64) -> Bool {
        failures.lock.lock()
        defer { failures.lock.unlock() }
        let time = now()
        if failures.count >= FailingHooks.threshold, failures.triedGeneration == generation, let tried = failures.triedAt {
            let since = time.timeIntervalSince(tried)
            if since >= 0, since < Self.retryAnswererAfter { return false }
        }
        failures.triedAt = time
        failures.triedGeneration = generation
        return true
    }

    /// A hook that ran in the answering agent's place answered: counted for the run's next
    /// `hooks_failing`, so that `blackice status` and the menu can say that the events are
    /// answered while the agent fails.
    private func countFallbackAnswer() {
        failures.lock.lock()
        defer { failures.lock.unlock() }
        if failures.count > 0 { failures.fallbackAnswered += 1 }
    }

    /// A hook answered: the run of failures is over, and when it was long enough to be written,
    /// that it ended is written too.
    private func countAnswer() {
        failures.lock.lock()
        defer { failures.lock.unlock() }
        if failures.count >= 3 { record(.hooksRecovered(after: failures.count)) }
        failures.count = 0
        failures.since = nil
        failures.fallbackAnswered = 0
    }

    /// The answer as the extension takes it: for the event's app and host, never anything from the
    /// hook, with the event's token. nil for an event with no host, which nothing can answer.
    static func request(_ answer: HookAnswer, for event: HookEvent) -> AnswerRequest? {
        guard let identity = event.app.identity, let host = event.host else { return nil }
        switch answer {
        case .approve(let seconds):
            return AnswerRequest(kind: .approve, app: identity, host: host, seconds: seconds, token: event.token)
        case .deny:
            return AnswerRequest(kind: .deny, app: identity, host: host, seconds: nil, token: event.token)
        }
    }

    /// The extension reported how a paused connection ended. Its hooks that still wait for a slot
    /// have nothing left to decide and are dropped.
    public func recordVerdict(eventID: String, _ verdict: Verdict) {
        record(.verdict(eventID: eventID, verdict))
        runner.eventEnded(eventID)
    }

    func record(_ record: LogRecord, at date: Date = Date()) {
        do {
            try log.append(record, at: date)
        } catch {
            reportLogFailure(error)
        }
        // Whatever runs a hook writes its `hook_started` here, so this is where the measurement
        // of sleep and wake hears of it (SystemPower.swift).
        if case .hookStarted(let eventID, let hookLine, _, _) = record { hookStarted(eventID: eventID, hookLine: hookLine) }
    }

    public static let printLogFailure: @Sendable (Error) -> Void = { error in
        daemonLine("event log write failed: \(error)")
    }
}

/// The hooks in a row that failed (`Daemon.failed`), with no answer between them. Kept in memory,
/// and taken up from the end of the event log when the daemon starts. Hooks that ran in the
/// answering agent's place are not among them.
private final class FailureRun: @unchecked Sendable {
    let lock = NSLock()
    var count = 0
    /// When the first of them ended.
    var since: Date?
    /// How many events a hook answered in the answering agent's place since the run began.
    var fallbackAnswered = 0
    /// When the answering agent's hook was last tried for an event that has fallback hooks; nil
    /// until this daemon tries it.
    var triedAt: Date?
    /// The generation of the configuration of that try.
    var triedGeneration: UInt64?
}
