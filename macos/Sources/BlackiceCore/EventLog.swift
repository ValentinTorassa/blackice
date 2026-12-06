import Darwin
import Foundation

// The event log: append-only JSON Lines.
//
// Each record is one JSON object encoded by JSONEncoder, which escapes newlines and other
// control characters inside strings, so a host name or a hook's stderr cannot start a new
// line or forge a record. The file is opened with O_APPEND | O_NOFOLLOW, kept at mode 0600,
// and its directory must be a private 0700 directory. A failed write throws: callers decide
// how to make it visible, and nothing is dropped silently. A write that failed part of the way
// (a full disk) leaves a piece of a record with no newline after it, so the next record starts
// with one, and no two records share a line.
//
// The log follows its path: when the file it holds open was deleted or moved away, the next
// record goes to a new file there, opened with the same checks. Up to 1.0.7 the records went on
// into the file that was gone, and nothing said so.
//
// The event token is never written to the log, and neither is a hook's stdout, but for the start
// of one line: an answer is logged as what it means, a last line that is not one only as a short
// printable prefix, with the start of the line before it, and the last line of a hook that failed
// by itself (another exit status, a signal) as a longer one, since a program may say why it
// failed there (`HookAnswer.failedLinePrefix`).
//
// The log does not grow without end: a daemon that starts and finds it past 20 MiB sets it aside
// as events.1.jsonl and goes on in a new file, and three of those are kept (`rotate`). Up to
// 1.2.1 nothing made it shorter: on one Mac it grew to 10 MB in 33 days, from 3 November to 6
// December 2026, tests included. Those who read only the end of the log read the end of
// events.1.jsonl before a file that has just started (`EventLogTail`).

public enum Verdict: String, Codable, Sendable {
    case approved
    case denied
    case timedOut = "timed_out"
    /// The extension dropped the connection without an answer: the configuration changed or the
    /// filter stopped.
    case cancelled
}

public enum LogRecord: Sendable {
    /// The daemon took a configuration from the extension: the hooks of later events come from it.
    case configurationLoaded(DaemonConfiguration)
    case eventReceived(HookEvent)
    case noHooks(eventID: String)
    /// No hook ran for the event: "configuration_unavailable" when the extension could not be asked
    /// for its configuration, "configuration_changed" when it holds a newer one than the event's,
    /// "already_received" when this daemon has the event already, and "already_ran" when the
    /// daemon before it ran the event's hooks to their end.
    case hooksSkipped(eventID: String, reason: String)
    /// No hook slot was free, so the hook waits; `waiting` hooks wait now, this one included.
    case hookQueued(eventID: String, hookLine: Int, waiting: Int)
    /// `waited` is how long it waited for a slot; 0 when one was free.
    case hookStarted(eventID: String, hookLine: Int, pid: Int32, waited: TimeInterval = 0)
    case hookFinished(eventID: String, HookResult)
    /// A hook that ran answered on its stdout; the daemon sends the answer to the extension.
    /// `fallback` for a hook that ran in the answering agent's place (`hookFallback`); written
    /// only when true.
    case hookAnswered(eventID: String, hookLine: Int, HookAnswer, fallback: Bool = false)
    /// A hook that ran gave no answer. An unrecognized line is logged only as a short prefix, and
    /// the line before it, when there is one, as another (`previousPrefix`). `stdoutLine` is the
    /// start of the last line a hook wrote to stdout before it exited with another status or died
    /// of a signal (`HookAnswer.failedLinePrefix`); it is written for those two reasons only.
    /// `fallback` for a hook that ran in the answering agent's place; written only when true.
    case hookNoAnswer(eventID: String, hookLine: Int, HookResult.NoAnswer, previousPrefix: String? = nil,
                      stdoutLine: String? = nil, fallback: Bool = false)
    /// The hook of line `hookLine` gave no answer of its own making (`reason`, as in its
    /// `hook_no_answer`), or was not run because the answering agent has failed
    /// `FailingHooks.threshold` times in a row and was tried less than
    /// `Daemon.retryAnswererAfter` ago (`reason` is "failing"): the hook of line `toHookLine`, the
    /// next connected agent's, runs for the event in its place (`BlackiceConfig.fallbackHooks`).
    case hookFallback(eventID: String, hookLine: Int, toHookLine: Int, reason: String)
    /// The extension did not take a hook's answer: `reason` is its short code (token_spent when
    /// another hook answered first, token_expired, ...), "reply_timeout" when it did not reply in
    /// time, or "unreachable".
    case answerRefused(eventID: String, hookLine: Int, reason: String)
    /// Written when the extension reports how a paused connection ended.
    case verdict(eventID: String, Verdict)
    /// `count` hooks in a row ended with no answer of their own making (`Daemon.failed`), with no
    /// answer between them; written at 3, 10, 30, 100, 300, 1000 and so on. `reason` is the last
    /// one's, `stderrLine` the last line it wrote to stderr with something on it, escape sequences
    /// out (`FailingHooks.lastLine`), `stdoutLine` the start of its last line on stdout when it
    /// exited with another status or died of a signal (as in its `hook_no_answer`), written only
    /// when there is one, `fallbackAnswered` how many events another agent's hook has answered in
    /// the answering agent's place since the run began, written only when there are some, and
    /// `since` is when the first of them ended, also before the daemon last started. `blackice
    /// status` and the menu read it.
    case hooksFailing(count: Int, reason: String, stderrLine: String, stdoutLine: String? = nil, fallbackAnswered: Int = 0,
                      since: Date)
    /// A hook answered after `after` hooks in a row had failed, 3 or more.
    case hooksRecovered(after: Int)
    /// macOS told the daemon about a sleep or a wake (`system_power`), with the hooks that ran
    /// and waited then and the power root domain's capabilities, when it publishes them. A
    /// measurement that may go (SystemPower.swift).
    case systemPower(SystemPowerMessage, hooksRunning: Int, hooksWaiting: Int, capabilities: Int?)
    /// A hook started while the Mac was not in a full wake (`hook_outside_full_wake`), after its
    /// `hook_started`. A measurement that may go, like `systemPower`.
    case hookOutsideFullWake(eventID: String, hookLine: Int, capabilities: Int)
}

public final class EventLog: @unchecked Sendable {
    /// Hook stderr past this many characters is cut in the log: the first
    /// `stderrHeadCharacters` and the last `stderrTailCharacters` are kept, with
    /// `HookResult.cutMarker` between them. An agent says why it failed last.
    public static let maximumStderrCharacters = 2048
    public static let stderrHeadCharacters = 512
    public static let stderrTailCharacters = maximumStderrCharacters - stderrHeadCharacters
    /// The size past which the daemon sets the log aside when it starts (`rotate`): 20 MiB, some
    /// two months of the Mac it was measured on.
    public static let rotationBytes: off_t = 20 << 20
    /// How many logs set aside are kept: events.1.jsonl, the newest, to events.3.jsonl.
    public static let rotatedFiles = 3

    public let url: URL
    private let lock = NSLock()
    private var fd: Int32
    /// A write failed after some of its bytes went in: the file ends inside a record.
    private var lineOpen = false
    /// write(2), unless a test stands in for a disk that fills up.
    var writeBytes: @Sendable (Int32, UnsafeRawBufferPointer) -> Int = { fd, bytes in
        Darwin.write(fd, bytes.baseAddress, bytes.count)
    }

    /// Opens `url` for appending, creating it with mode 0600. Its directory is created with mode
    /// 0700 if missing and refused if anyone else can enter it. The file must be a regular file
    /// owned by the current user with a single link; a symlink is refused.
    public init(url: URL) throws {
        self.url = url
        fd = try Self.open(url)
    }

    deinit {
        if fd >= 0 { close(fd) }
    }

    private static func open(_ url: URL) throws -> Int32 {
        try PrivateDirectory.ensure(url.deletingLastPathComponent())
        let path = url.path
        let fd = Darwin.open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            let code = errno
            throw FileSafetyError(path, code == ELOOP ? "is a symlink" : "cannot open the log: \(errnoText(code))")
        }
        var info = stat()
        guard fstat(fd, &info) == 0 else {
            let code = errno
            close(fd)
            throw FileSafetyError(path, "cannot inspect the log: \(errnoText(code))")
        }
        let problem: String? =
            (info.st_mode & S_IFMT) != S_IFREG ? "is not a regular file"
            : info.st_uid != geteuid() ? "is owned by another user"
            : info.st_nlink != 1 ? "has more than one link"
            : nil
        if let problem {
            close(fd)
            throw FileSafetyError(path, problem)
        }
        if (info.st_mode & 0o777) != 0o600, fchmod(fd, 0o600) != 0 {
            let code = errno
            close(fd)
            throw FileSafetyError(path, "cannot set mode 0600: \(errnoText(code))")
        }
        return fd
    }

    /// Appends one record as one line. Throws when the line could not be written in full.
    public func append(_ record: LogRecord, at date: Date = Date()) throws {
        var line = try Self.encode(record, at: date)
        line.append(0x0A)
        lock.lock()
        defer { lock.unlock() }
        guard fd >= 0 else { throw FileSafetyError(url.path, "the log is closed") }
        try followPath()
        if lineOpen { line.insert(0x0A, at: line.startIndex) }
        let (written, failure) = line.withUnsafeBytes { bytes -> (Int, Int32?) in
            var offset = 0
            while offset < bytes.count {
                let count = writeBytes(fd, UnsafeRawBufferPointer(rebasing: bytes[offset...]))
                if count > 0 {
                    offset += count
                } else if count < 0, errno == EINTR {
                    continue
                } else {
                    return (offset, count < 0 ? errno : EIO)
                }
            }
            return (offset, nil)
        }
        if let failure {
            if written > 0 { lineOpen = true }
            throw FileSafetyError(url.path, "write failed: \(errnoText(failure))")
        }
        lineOpen = false
    }

    /// Opens the path again when the file held open is not there any more: deleted (no link
    /// left), or moved away (the path names another file, or none). The new file is checked as
    /// the first was; one that fails the checks fails the append, and the next append tries again.
    private func followPath() throws {
        var held = stat()
        var named = stat()
        guard fstat(fd, &held) == 0 else { return }
        let moved = lstat(url.path, &named) != 0 || named.st_dev != held.st_dev || named.st_ino != held.st_ino
        guard held.st_nlink == 0 || moved else { return }
        let replacement = try Self.open(url)
        close(fd)
        fd = replacement
        lineOpen = false
    }

    /// The name of the `number`th log set aside for the log at `url`, the newest first:
    /// events.1.jsonl for events.jsonl.
    public static func rotated(_ url: URL, _ number: Int) -> URL {
        let kind = url.pathExtension
        let named = url.deletingPathExtension().appendingPathExtension(String(number))
        return kind.isEmpty ? named : named.appendingPathExtension(kind)
    }

    /// Sets the log aside when it is longer than `limit`: it becomes events.1.jsonl, the file
    /// that had that name events.2.jsonl, that one events.3.jsonl, and what was events.3.jsonl
    /// goes. The next record goes to a new file at the log's path, opened here with the same
    /// checks as the first. Returns whether the log was set aside.
    ///
    /// The daemon does this once, when it starts (`Daemon.rotateLog`): a record is one write to
    /// one file, so none is lost or split, whenever it is done.
    ///
    /// Everything is checked before anything moves. The directory must still be private, and
    /// each name a log set aside would take must be free or hold what the log itself must be: a
    /// regular file of the current user's with a single link, never a symlink. A rotation that
    /// cannot be done throws and changes nothing. Only a move that fails after those checks (a
    /// file made immutable, a disk error) leaves the files moved before it under their new names,
    /// where the next rotation finds them. Every file kept is left at mode 0600.
    @discardableResult
    public func rotate(past limit: off_t = EventLog.rotationBytes) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard fd >= 0 else { throw FileSafetyError(url.path, "the log is closed") }
        try followPath()
        var held = stat()
        guard fstat(fd, &held) == 0 else { throw FileSafetyError(url.path, "cannot inspect the log: \(errnoText(errno))") }
        guard held.st_size > limit else { return false }
        try PrivateDirectory.ensure(url.deletingLastPathComponent())
        let older = (1...Self.rotatedFiles).map { Self.rotated(url, $0) }
        let present = try older.map { try Self.holdsLog($0) }
        // The oldest first. Each takes the next name, and rename(2) puts it in the place of the
        // file that had it, so the oldest of all goes with no step of its own.
        for index in older.indices.dropFirst().reversed() where present[index - 1] {
            try Self.move(older[index - 1], to: older[index])
        }
        try Self.move(url, to: older[0])
        for file in older where (try? Self.holdsLog(file)) == true { _ = chmod(file.path, 0o600) }
        let replacement = try Self.open(url)
        close(fd)
        fd = replacement
        lineOpen = false
        return true
    }

    /// Whether `url` holds a log set aside: false when nothing has that name. Throws for anything
    /// else there than a regular file of the current user's with a single link.
    private static func holdsLog(_ url: URL) throws -> Bool {
        var info = stat()
        guard lstat(url.path, &info) == 0 else {
            if errno == ENOENT { return false }
            throw FileSafetyError(url.path, "cannot inspect the log set aside: \(errnoText(errno))")
        }
        let problem: String? =
            (info.st_mode & S_IFMT) != S_IFREG ? "is not a regular file"
            : info.st_uid != geteuid() ? "is owned by another user"
            : info.st_nlink != 1 ? "has more than one link"
            : nil
        if let problem { throw FileSafetyError(url.path, problem) }
        return true
    }

    private static func move(_ url: URL, to target: URL) throws {
        guard rename(url.path, target.path) == 0 else {
            throw FileSafetyError(url.path, "cannot rename it to \(target.lastPathComponent): \(errnoText(errno))")
        }
    }

    /// For tests: makes every later append fail.
    func closeForTesting() {
        lock.lock()
        if fd >= 0 { close(fd) }
        fd = -1
        lock.unlock()
    }

    /// One record as one line of JSON, without the newline.
    static func encode(_ record: LogRecord, at date: Date) throws -> Data {
        var fields: [String: Field] = ["ts": .string(timestamp(date))]
        switch record {
        case .configurationLoaded(let configuration):
            fields["type"] = .string("configuration_loaded")
            fields["generation"] = .int(Int(clamping: configuration.generation))
            fields["hooks"] = .int(configuration.hooks.count)
            fields["timeout_seconds"] = .int(configuration.timeoutSeconds)
        case .hooksSkipped(let eventID, let reason):
            fields["type"] = .string("hooks_skipped")
            fields["event"] = .string(eventID)
            fields["reason"] = .string(reason)
        case .eventReceived(let event):
            fields["type"] = .string("event_received")
            fields["event"] = .string(event.id)
            fields["app_signing_id"] = event.app.signingID.map(Field.string)
            fields["app_team_id"] = event.app.teamID.map(Field.string)
            fields["app_cdhash"] = event.app.cdhash.map(Field.string)
            fields["app_path"] = event.app.path.map(Field.string)
            // What the agent was shown, never trusted (ProcessArguments): the review of its answers needs it.
            fields["app_script"] = event.app.script.map(Field.string)
            fields["app_title"] = event.app.title.map(Field.string)
            fields["host"] = event.host.map(Field.string)
            fields["ip"] = .string(event.ip)
            fields["port"] = .int(Int(event.port))
            fields["deadline"] = .string(event.deadline.formatted(Date.ISO8601FormatStyle()))
        case .noHooks(let eventID):
            fields["type"] = .string("no_hooks")
            fields["event"] = .string(eventID)
        case .hookQueued(let eventID, let hookLine, let waiting):
            fields["type"] = .string("hook_queued")
            fields["event"] = .string(eventID)
            fields["hook_line"] = .int(hookLine)
            fields["waiting"] = .int(waiting)
        case .hookStarted(let eventID, let hookLine, let pid, let waited):
            fields["type"] = .string("hook_started")
            fields["event"] = .string(eventID)
            fields["hook_line"] = .int(hookLine)
            fields["pid"] = .int(Int(pid))
            if waited > 0 { fields["waited_ms"] = .int(milliseconds(waited)) }
        case .hookFinished(let eventID, let result):
            fields["event"] = .string(eventID)
            fields["hook_line"] = .int(result.hookLine)
            fields["duration_ms"] = .int(milliseconds(result.duration))
            if result.waited > 0 { fields["waited_ms"] = .int(milliseconds(result.waited)) }
            // Over a second: the Mac slept while the hook ran (or the clock was set forward).
            if result.slept > 1 { fields["slept_ms"] = .int(milliseconds(result.slept)) }
            switch result.outcome {
            case .exited(let status):
                fields["type"] = .string("hook_exited")
                fields["status"] = .int(Int(status))
            case .signaled(let signal):
                fields["type"] = .string("hook_signaled")
                fields["signal"] = .int(Int(signal))
            case .timedOut(let signal, let reason):
                fields["type"] = .string("hook_killed")
                fields["reason"] = .string(reason.rawValue)
                fields["signal"] = .int(Int(signal))
            case .dropped(let reason):
                fields["type"] = .string("hook_dropped")
                fields["reason"] = .string(reason.rawValue)
            case .failedToStart(let message):
                fields["type"] = .string("hook_failed")
                fields["error"] = .string(message)
            case .refused(let found):
                fields["type"] = .string("hook_refused")
                fields["reason"] = .string("signature")
                fields["found"] = .string(found)
            case .unsafeHome(let path):
                fields["type"] = .string("hook_refused")
                fields["reason"] = .string("agent_home")
                fields["path"] = .string(path)
            }
            if !result.stderr.isEmpty {
                let cut = result.stderr.count > maximumStderrCharacters
                fields["stderr"] = .string(cut ? String(result.stderr.prefix(stderrHeadCharacters)) + HookResult.cutMarker
                    + String(result.stderr.suffix(stderrTailCharacters)) : result.stderr)
                if cut || result.stderrTruncated { fields["stderr_truncated"] = .bool(true) }
            }
        case .hookAnswered(let eventID, let hookLine, let answer, let fallback):
            fields["type"] = .string("hook_answer")
            fields["event"] = .string(eventID)
            fields["hook_line"] = .int(hookLine)
            if fallback { fields["fallback"] = .bool(true) }
            switch answer {
            case .approve(let seconds):
                fields["answer"] = .string("approve")
                fields["seconds"] = .int(seconds)
            case .deny:
                fields["answer"] = .string("deny")
            }
        case .hookNoAnswer(let eventID, let hookLine, let missing, let previousPrefix, let stdoutLine, let fallback):
            fields["type"] = .string("hook_no_answer")
            fields["event"] = .string(eventID)
            fields["hook_line"] = .int(hookLine)
            fields["reason"] = .string(missing.reason)
            if fallback { fields["fallback"] = .bool(true) }
            let failedLine = stdoutLine.flatMap { $0.isEmpty ? nil : Field.string($0) }
            switch missing {
            case .exitStatus(let status):
                fields["status"] = .int(Int(status))
                fields["stdout_line"] = failedLine
            case .signaled(let signal):
                fields["signal"] = .int(Int(signal))
                fields["stdout_line"] = failedLine
            case .output(.unrecognized(let prefix)):
                fields["line_prefix"] = .string(prefix)
                fields["previous_prefix"] = previousPrefix.map(Field.string)
            case .unsafeHome(let path): fields["path"] = .string(path)
            case .deadline, .output: break
            }
        case .hookFallback(let eventID, let hookLine, let toHookLine, let reason):
            fields["type"] = .string("hook_fallback")
            fields["event"] = .string(eventID)
            fields["hook_line"] = .int(hookLine)
            fields["to_hook_line"] = .int(toHookLine)
            fields["reason"] = .string(reason)
        case .answerRefused(let eventID, let hookLine, let reason):
            fields["type"] = .string("answer_refused")
            fields["event"] = .string(eventID)
            fields["hook_line"] = .int(hookLine)
            fields["reason"] = .string(reason)
        case .verdict(let eventID, let verdict):
            fields["type"] = .string("verdict")
            fields["event"] = .string(eventID)
            fields["verdict"] = .string(verdict.rawValue)
        case .hooksFailing(let count, let reason, let stderrLine, let stdoutLine, let fallbackAnswered, let since):
            fields["type"] = .string("hooks_failing")
            fields["count"] = .int(count)
            fields["reason"] = .string(reason)
            fields["stderr_line"] = .string(stderrLine)
            fields["stdout_line"] = stdoutLine.flatMap { $0.isEmpty ? nil : Field.string($0) }
            if fallbackAnswered > 0 { fields["fallback_answered"] = .int(fallbackAnswered) }
            fields["since"] = .string(timestamp(since))
        case .hooksRecovered(let after):
            fields["type"] = .string("hooks_recovered")
            fields["after"] = .int(after)
        case .systemPower(let message, let hooksRunning, let hooksWaiting, let capabilities):
            fields["type"] = .string("system_power")
            fields["message"] = .string(message.rawValue)
            fields["hooks_running"] = .int(hooksRunning)
            fields["hooks_waiting"] = .int(hooksWaiting)
            fields["capabilities"] = capabilities.map(Field.int)
        case .hookOutsideFullWake(let eventID, let hookLine, let capabilities):
            fields["type"] = .string("hook_outside_full_wake")
            fields["event"] = .string(eventID)
            fields["hook_line"] = .int(hookLine)
            fields["capabilities"] = .int(capabilities)
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(fields)
        // JSONEncoder never emits a raw newline without .prettyPrinted; keep it that way.
        precondition(!data.contains(0x0A) && !data.contains(0x0D), "a log record must be one line")
        return data
    }

    static func milliseconds(_ seconds: TimeInterval) -> Int { Int((seconds * 1000).rounded()) }

    /// A record's time: UTC, to the millisecond (2026-11-14T21:03:04.123Z).
    static func timestamp(_ date: Date) -> String {
        date.formatted(Date.ISO8601FormatStyle(includingFractionalSeconds: true))
    }

    enum Field: Encodable {
        case string(String)
        case int(Int)
        case bool(Bool)

        func encode(to encoder: Encoder) throws {
            var container = encoder.singleValueContainer()
            switch self {
            case .string(let value): try container.encode(value)
            case .int(let value): try container.encode(value)
            case .bool(let value): try container.encode(value)
            }
        }
    }
}
