import Darwin
import Foundation
import BlackiceCore

// `blackice run --log -- COMMAND`: the command runs in this terminal, and every connection it, or
// a program it starts, opens is logged with its host to ~/Library/Logs/blackice/runs/ (RunScopes,
// in the extension, decides what belongs to the run). The command starts suspended and is let
// run only once the extension holds its run, so its first connection is in the log. Nothing is
// printed while it runs, since it may draw the whole terminal (claude does): a line before it
// starts, and the hosts summed up after it ends.

/// The extension's side of a run, as `blackice run` uses it. NESystemControl passes one over XPC,
/// tests their own.
public struct RunChannel {
    /// RunRequest.start, with the command's PID, its name and the log's file name.
    public let start: (RunRequest) throws -> RunReply
    /// The run, and the last `seq` read.
    public let read: (UInt64, UInt64) throws -> RunReply
    public let end: (UInt64) -> Void

    public init(start: @escaping (RunRequest) throws -> RunReply, read: @escaping (UInt64, UInt64) throws -> RunReply,
                end: @escaping (UInt64) -> Void) {
        self.start = start
        self.read = read
        self.end = end
    }
}

public enum RunCommand {
    /// How often the records are read while the command runs.
    static let readInterval: TimeInterval = 0.25
    /// After the command ends: how long the records of its last connections may take to come.
    static let drainSeconds: TimeInterval = 1.5

    /// Runs `command` with this terminal attached, as `AgentConnect.runAttached` does: in
    /// blackice's process group, so it stays in the foreground; Control-C and Control-\ reach it
    /// from the terminal while blackice catches them; a SIGTERM or SIGHUP sent to blackice is passed
    /// on; the terminal's settings are put back when it ends. Returns its exit status, or 128 plus
    /// the signal that ended it.
    public static func execute(_ command: [String], mode: Mode, channel: RunChannel, home: URL,
                               output: SystemOutput) -> Int32 {
        guard let program = command.first else { return ExitCode.usage }
        let log: RunLogFile
        do {
            log = try RunLogFile.create(home: home, program: program, now: Date())
        } catch {
            output.stderr("blackice run: cannot write the log: \(error)")
            return ExitCode.cannotCreate
        }
        let variables = ProcessInfo.processInfo.environment.map { "\($0)=\($1)" }
        let argv = command.map { strdup($0) } + [nil]
        let envp = variables.map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) }; envp.forEach { free($0) } }
        var terminal = termios()
        let isTerminal = tcgetattr(STDIN_FILENO, &terminal) == 0
        let release = Interrupts.catchAll()
        defer { release() }
        var attributes: posix_spawnattr_t?
        posix_spawnattr_init(&attributes)
        defer { posix_spawnattr_destroy(&attributes) }
        var none = sigset_t()
        sigemptyset(&none)
        posix_spawnattr_setsigmask(&attributes, &none)
        // Suspended until the extension holds the run: as if it got SIGSTOP before its first
        // instruction, and SIGCONT lets it go (posix_spawnattr_setflags(3)).
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_START_SUSPENDED))
        var pid: pid_t = 0
        let spawned = posix_spawnp(&pid, program, nil, &attributes, argv, envp)
        guard spawned == 0 else {
            log.remove()
            output.stderr("blackice run: cannot run \(Describe.terminalSafe(program)): \(String(cString: strerror(spawned)))")
            return 127
        }
        let scope: UInt64
        do {
            // The name and the file, for `blackice status` and the menu while the run is on.
            let file = (log.path as NSString).lastPathComponent
            let reply = try channel.start(.start(pid: pid, name: RunSummary.name(program: program),
                                                 log: RunSummary.isLogName(file) ? file : nil))
            guard reply.status == .ok, let started = reply.scope else { throw RunStartRefused(message: reply.message) }
            scope = started
        } catch {
            kill(pid, SIGKILL)
            var status: Int32 = 0
            _ = waitpid(pid, &status, 0)
            log.remove()
            let shown = Describe.terminalSafe(program)
            // A refusal is the filter's answer: it is on. Anything else is no answer at all.
            if let refused = error as? RunStartRefused {
                output.stderr("blackice run: the filter refused the run (\(refused)), so \(shown) did not run.")
            } else {
                output.stderr("blackice run: the filter did not start the run (\(error)), so \(shown) did not run. " +
                              "Is blackice on? blackice status")
            }
            return ExitCode.unavailable
        }
        let name = Describe.terminalSafe((program as NSString).lastPathComponent)
        output.stderr("blackice: logging what \(name), and every program it starts, connects to, in " +
                      "\(Describe.path(log.path, home: home.path)). In \(mode.rawValue) mode, as always, \(mode.explanation).")
        kill(pid, SIGCONT)

        var collector = RunCollector(log: log)
        var status: Int32 = 0
        var passedOn = false
        var nextRead = Date().addingTimeInterval(readInterval)
        while true {
            let result = waitpid(pid, &status, WNOHANG)
            if result == pid { break }
            if result == -1, errno != EINTR { status = 127 << 8; break }
            if !passedOn, [SIGTERM, SIGHUP].contains(Interrupts.caught) {
                kill(pid, SIGTERM)
                passedOn = true
            }
            if Date() >= nextRead {
                collector.drain(scope, channel)
                nextRead = Date().addingTimeInterval(readInterval)
            }
            usleep(50_000)
        }
        if isTerminal { tcsetattr(STDIN_FILENO, TCSANOW, &terminal) }
        // The decisions on its last connections come a moment after it ends.
        let quietUntil = Date().addingTimeInterval(drainSeconds)
        repeat {
            usleep(250_000)
            collector.drain(scope, channel)
        } while Date() < quietUntil && collector.failure == nil && collector.logFailure == nil
        channel.end(scope)
        // A command that opened no connection leaves no file: on the Mac on 6 December 2026, 60 of
        // the 104 logs in the folder were empty. A log that is empty because the filter's records
        // stopped coming, or could not be written, stays, and the summary says why it is empty.
        let nothingLogged = log.isEmpty && collector.failure == nil && collector.logFailure == nil
        if nothingLogged { log.remove() } else { log.close() }
        let signal = status & 0x7f
        let code = signal == 0 ? (status >> 8) & 0xff : 128 + signal
        collector.tally.lines(program: name, status: code, signal: signal,
                              logPath: nothingLogged ? nil : Describe.path(log.path, home: home.path),
                              lost: collector.lost, failure: collector.failure, logFailure: collector.logFailure)
            .forEach(output.stderr)
        return code
    }
}

struct RunStartRefused: Error, CustomStringConvertible {
    let message: String
    var description: String { message.isEmpty ? "refused" : message }
}

/// Reads a run's records, writes each to the log and counts it.
struct RunCollector {
    let log: RunLogFile
    private(set) var after: UInt64 = 0
    private(set) var lost = 0
    private(set) var tally = RunTally()
    /// Why the records stopped coming (the filter stopped or restarted); nothing is read after it.
    private(set) var failure: String?
    /// Why the log could not be written (a full disk, an I/O error). Nothing is read after it: a
    /// read tells the filter which records it may forget, and these were not logged.
    private(set) var logFailure: String?

    init(log: RunLogFile) { self.log = log }

    /// Reads until a reply comes short of full, at most 64 replies at a time.
    mutating func drain(_ scope: UInt64, _ channel: RunChannel) {
        guard failure == nil, logFailure == nil else { return }
        for _ in 0..<64 {
            let reply: RunReply
            do {
                reply = try channel.read(scope, after)
            } catch {
                failure = "\(error)"
                return
            }
            guard reply.status == .ok else {
                failure = reply.message.isEmpty ? reply.reason : reply.message
                return
            }
            lost = max(lost, reply.lost)
            for record in reply.records where record.seq > after {
                // Counted and passed only once its whole line is in the log.
                guard log.write(record) else {
                    logFailure = log.failure ?? "the write failed"
                    return
                }
                tally.add(record)
                after = record.seq
            }
            if reply.records.count < RunReply.maximumRecords { return }
        }
    }
}

/// One file per run: ~/Library/Logs/blackice/runs/20261128-221003-claude.jsonl, private (0600 in a
/// 0700 folder), one JSON object per line. Each line is a RunRecord with `ts`, its time in UTC.
final class RunLogFile {
    let path: String
    private var descriptor: Int32
    private let encoder: JSONEncoder
    private let stamp: ISO8601DateFormatter
    /// Why a line could not be written; nothing is written after it.
    private(set) var failure: String?
    /// The bytes of the whole lines written so far.
    private var whole: off_t = 0

    /// Tests pass a descriptor of their own.
    init(path: String, descriptor: Int32) {
        self.path = path
        self.descriptor = descriptor
        encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        stamp = ISO8601DateFormatter()
        stamp.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    }

    static func folder(home: URL) -> URL { DaemonPaths.runLogDirectory(home: home) }

    /// The program's name in the file name: letters, digits, '.', '-' and '_', at most 40.
    static func fileName(program: String, now: Date, attempt: Int) -> String {
        let base = (program as NSString).lastPathComponent
        let kept = base.unicodeScalars.filter { $0.isASCII && (CharacterSet.alphanumerics.contains($0) || "._-".unicodeScalars.contains($0)) }
        var name = String(String.UnicodeScalarView(kept.prefix(40)))
        if name.isEmpty || name.hasPrefix(".") { name = "run" + name }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyyMMdd-HHmmss"
        return formatter.string(from: now) + "-" + name + (attempt > 1 ? "-\(attempt)" : "") + ".jsonl"
    }

    static func create(home: URL, program: String, now: Date) throws -> RunLogFile {
        let logs = DaemonPaths.logDirectory(home: home)
        try FileManager.default.createDirectory(at: logs.deletingLastPathComponent(), withIntermediateDirectories: true)
        try PrivateDirectory.ensure(logs)
        let folder = folder(home: home)
        try PrivateDirectory.ensure(folder)
        for attempt in 1...100 {
            let path = folder.appendingPathComponent(fileName(program: program, now: now, attempt: attempt)).path
            // O_CLOEXEC: the command must not inherit the log.
            let descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            if descriptor >= 0 { return RunLogFile(path: path, descriptor: descriptor) }
            guard errno == EEXIST else { throw FileSafetyError(path, "cannot create the file: \(String(cString: strerror(errno)))") }
        }
        throw FileSafetyError(folder.path, "has 100 logs of this second already")
    }

    /// Writes the record's line. False when it could not (a full disk, an I/O error): `failure`
    /// then says why, the part of the line that got through is cut off, so the file stays whole
    /// lines, and nothing more is written.
    func write(_ record: RunRecord) -> Bool {
        guard descriptor >= 0, failure == nil else { return false }
        guard var data = try? encoder.encode(RunLogLine(ts: stamp.string(from: Date(timeIntervalSince1970: record.time)),
                                                        record: record)) else {
            failure = "a record could not be encoded"
            return false
        }
        data.append(0x0A)
        let error: Int32? = data.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                let written = Darwin.write(descriptor, raw.baseAddress! + offset, raw.count - offset)
                if written < 0, errno == EINTR { continue }
                guard written > 0 else { return written < 0 ? errno : EIO }
                offset += written
            }
            return nil
        }
        if let error {
            failure = String(cString: strerror(error))
            _ = ftruncate(descriptor, whole)
            return false
        }
        whole += off_t(data.count)
        return true
    }

    func close() {
        guard descriptor >= 0 else { return }
        Darwin.close(descriptor)
        descriptor = -1
    }

    /// Whether no record was written.
    var isEmpty: Bool { whole == 0 }

    /// A log nothing was written to: the command never ran, or opened no connection.
    func remove() {
        close()
        unlink(path)
    }

    deinit { close() }
}

/// A line of the log: the record's fields, and `ts`.
struct RunLogLine: Encodable {
    let ts: String
    let record: RunRecord

    private enum Key: String, CodingKey { case ts }

    func encode(to encoder: Encoder) throws {
        try record.encode(to: encoder)
        var container = encoder.container(keyedBy: Key.self)
        try container.encode(ts, forKey: .ts)
    }
}

/// What a run connected to, by host, for the lines after the command ends. A flow counts once,
/// with the last verdict it was logged with.
public struct RunTally: Equatable {
    struct Flow: Equatable {
        var host: String
        var program: String
        var verdict: String
        var loopback: Bool
    }

    private(set) var flows: [String: Flow] = [:]

    public init() {}

    public mutating func add(_ record: RunRecord) {
        // 0 is a socket with no port (traceroute's and ping's raw ones), not a port to show.
        let port = record.port.flatMap { [0, 80, 443].contains($0) ? nil : $0 }
        let host = (record.host ?? record.ip ?? "an unknown host") + (port.map { ":\($0)" } ?? "")
        flows[record.flow] = Flow(host: host, program: Self.program(record), verdict: record.verdict, loopback: record.loopback)
    }

    /// The signing identifier for signed code (com.apple.curl, com.anthropic.claude-code), which a
    /// program cannot pick for itself; the executable's name for the rest.
    static func program(_ record: RunRecord) -> String {
        let parts = record.app.split(separator: "/", maxSplits: 1)
        if parts.count == 2, parts[0] != "cdhash" { return String(parts[1]) }
        if let process = record.process { return (process as NSString).lastPathComponent }
        return record.app
    }

    /// A flow whose last line neither let it through nor dropped it: in ask mode, one that still
    /// waited for an answer when the command ended. On 29 November 2026, on build 69 in ask mode
    /// with no hook answering, curl gave up after 25 s on four connections that all waited, and
    /// the summary said "4 connections to 1 host" as if they had gone through.
    static func waits(_ flow: Flow) -> Bool { flow.verdict != "allow" && flow.verdict != "drop" }

    /// "claude exited with status 0: 42 connections to 11 hosts, 2 dropped, 1 still waiting for an
    /// answer", then a line per host, the most used first, at most `limit`. A command that opened
    /// none: "true exited with status 0: no connections", or "no connections to other hosts" when
    /// it only talked to this Mac.
    public func lines(program: String, status: Int32, signal: Int32, logPath: String?, lost: Int, failure: String?,
                      logFailure: String? = nil, limit: Int = 12) -> [String] {
        let ended = signal == 0 ? "\(program) exited with status \(status)" : "\(program) was ended by signal \(signal)"
        let outside = flows.values.filter { !$0.loopback }
        let local = flows.count - outside.count
        let dropped = outside.filter { $0.verdict == "drop" }.count
        let waiting = outside.filter(Self.waits).count
        var byHost: [String: [Flow]] = [:]
        for flow in outside { byHost[flow.host, default: []].append(flow) }
        let total = outside.isEmpty
            ? (local > 0 ? "no connections to other hosts" : "no connections")
            : Describe.count(outside.count, "connection") + " to " + Describe.count(byHost.count, "host")
        var lines = ["blackice: \(ended): " + total + (dropped > 0 ? ", \(dropped) dropped" : "") +
                     (waiting > 0 ? ", \(waiting) still waiting for an answer" : "")]
        let hosts = byHost.sorted { $0.value.count != $1.value.count ? $0.value.count > $1.value.count : $0.key < $1.key }
        let width = min(40, hosts.prefix(limit).map { $0.key.count }.max() ?? 0)
        for (host, flows) in hosts.prefix(limit) {
            let programs = Dictionary(grouping: flows, by: \.program).sorted {
                $0.value.count != $1.value.count ? $0.value.count > $1.value.count : $0.key < $1.key
            }
            var who = programs.first?.key ?? ""
            if programs.count > 1 { who += " +\(programs.count - 1)" }
            let drops = flows.filter { $0.verdict == "drop" }.count
            let held = flows.filter(Self.waits).count
            let notes = (drops > 0 ? ["\(drops) dropped"] : []) + (held > 0 ? ["\(held) waiting"] : [])
            let shown = Describe.terminalSafe(host)
            let padded = shown.count < width ? shown + String(repeating: " ", count: width - shown.count) : shown
            let count = String(flows.count)
            lines.append("  \(padded)  \(String(repeating: " ", count: max(0, 4 - count.count)))\(count)  " +
                         Describe.terminalSafe(who) + (notes.isEmpty ? "" : "  (" + notes.joined(separator: ", ") + ")"))
        }
        if hosts.count > limit { lines.append("  and " + Describe.count(hosts.count - limit, "more host")) }
        if local > 0 { lines.append("  " + Describe.count(local, "connection") + " to this Mac (loopback)") }
        if lost > 0 {
            lines.append("  \(lost) of the oldest records were lost before they were read; the run keeps \(RunScopes.capacity)")
        }
        if let failure { lines.append("  The filter's records stopped coming (\(Describe.terminalSafe(failure))); the log ends there.") }
        if let logFailure {
            lines.append("  The log could not be written (\(Describe.terminalSafe(logFailure))); it ends there, and the lines above count only what is in it.")
        }
        // No path: there was nothing to log, and the empty file was removed.
        lines.append(logPath.map { "  Log: \($0)" } ?? "  No log was kept: there was nothing to write in it.")
        return lines
    }
}
