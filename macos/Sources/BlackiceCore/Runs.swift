import Darwin
import Foundation

// `blackice run --log -- COMMAND`: the connections of one command and of every process it starts,
// logged apart from the rest of the Mac.
//
// The CLI starts the command suspended (POSIX_SPAWN_START_SUSPENDED), asks the extension for a run
// rooted at it (RunRequest.start), and only then lets it run, so its first connection is already
// counted. The extension names each new flow by the process the flow is for (its audit token) and
// walks that process's parents (ProcessTable) up to a root it holds. While a run lasts it also
// scans every process once a second, so a process stays counted after its parent exits, as long
// as it was seen in the tree before. Each logged flow of the run leaves a RunRecord in the
// extension until the CLI reads it (RunRequest.read), and a run ends with the CLI's request or
// with its XPC connection.
//
// A run changes no verdict. Each flow is decided by the mode and the rules, as anywhere else on
// the Mac, and the run keeps a copy of its log line, with the host in the clear for the person
// who started the command. It is not a sandbox: a process whose parents all exited before the
// extension ever saw it (a daemon that detached at once), and work handed to another process
// (launchd, `open`, a service over XPC), is not in the run.

/// A process as the kernel started it: its PID and when it started, so a PID that another process
/// took later is never mistaken for it.
public struct ProcessKey: Hashable, Sendable {
    public let pid: Int32
    public let seconds: UInt64
    public let microseconds: UInt64

    public init(pid: Int32, seconds: UInt64, microseconds: UInt64) {
        self.pid = pid
        self.seconds = seconds
        self.microseconds = microseconds
    }

    /// A parent started before its child. A process found at a parent's PID that started later
    /// took that PID after the parent exited. The times are the clock's when each started, so
    /// a clock set back between the two reads as "later" too, and the child is then left out:
    /// a missing line, never another process's.
    func startedBefore(_ other: ProcessKey) -> Bool {
        seconds != other.seconds ? seconds < other.seconds : microseconds < other.microseconds
    }
}

public struct ProcessEntry: Equatable, Sendable {
    public let key: ProcessKey
    public let parent: Int32

    public init(key: ProcessKey, parent: Int32) {
        self.key = key
        self.parent = parent
    }
}

/// How the extension reads processes. Tests pass a table of their own.
public struct ProcessTable: Sendable {
    public let entry: @Sendable (Int32) -> ProcessEntry?
    public let allPIDs: @Sendable () -> [Int32]
    /// Whether an audit token still names a running process (its PID and the PID's version).
    public let alive: @Sendable (Data) -> Bool

    public init(entry: @escaping @Sendable (Int32) -> ProcessEntry?, allPIDs: @escaping @Sendable () -> [Int32],
                alive: @escaping @Sendable (Data) -> Bool = { _ in true }) {
        self.entry = entry
        self.allPIDs = allPIDs
        self.alive = alive
    }

    /// proc_pidinfo and proc_listallpids. The extension runs as root, so it reads every user's.
    public static let live = ProcessTable(
        entry: { pid in
            guard pid > 0 else { return nil }
            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.size)
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
            return ProcessEntry(key: ProcessKey(pid: pid, seconds: info.pbi_start_tvsec, microseconds: info.pbi_start_tvusec),
                                parent: Int32(bitPattern: info.pbi_ppid))
        },
        allPIDs: {
            let count = proc_listallpids(nil, 0)
            guard count > 0 else { return [] }
            // Room for processes started between the two calls.
            var pids = [pid_t](repeating: 0, count: Int(count) + 256)
            let found = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size))
            guard found > 0 else { return [] }
            return pids.prefix(Int(found)).filter { $0 > 0 }
        },
        alive: { CodeIdentity.kernelKnows(auditToken: $0) })

    /// The PID in an audit token, as NEFilterFlow gives it; nil for anything else.
    public static func pid(auditToken: Data) -> Int32? {
        guard auditToken.count == MemoryLayout<audit_token_t>.size else { return nil }
        var token = audit_token_t()
        _ = withUnsafeMutableBytes(of: &token) { auditToken.copyBytes(to: $0) }
        let pid = pid_t(bitPattern: token.val.5)
        return pid > 0 ? pid : nil
    }
}

/// Who sent a run request: the process at the other end of the XPC connection, and the
/// connection, which owns the runs it starts.
public struct RunPeer: Sendable {
    public let pid: Int32
    public let uid: UInt32
    public let owner: ObjectIdentifier

    public init(pid: Int32, uid: UInt32, owner: ObjectIdentifier) {
        self.pid = pid
        self.uid = uid
        self.owner = owner
    }
}

/// The run a flow belongs to, set when the flow starts (FlowFacts.run).
public struct RunTag: Equatable, Sendable {
    public let scope: UInt64
    public let pid: Int32
    public let flow: UUID
    /// The executable of the process the flow is for, as the kernel has it.
    public let process: String?

    public init(scope: UInt64, pid: Int32, flow: UUID, process: String?) {
        self.scope = scope
        self.pid = pid
        self.flow = flow
        self.process = process
    }
}

/// One line of a run's log: a decision the extension made for a flow of the run, as the extension
/// logs it, with the host in the clear. A flow can have several, as in ask mode, where it is first
/// held (`ask`) and then let through or dropped; `flow` ties them together.
public struct RunRecord: Codable, Equatable, Sendable {
    public static let maximumBytes = 8_192
    public static let maximumNames = 8
    static let verdicts: Set = ["allow", "drop", "hold", "resolve", "ask"]
    static let protocols: Set = ["tcp", "udp", "other"]
    static let modes: Set = ["accept-all", "ask", "block-all", "none"]

    /// Counts up from 1 within a run.
    public let seq: UInt64
    /// Seconds since 1970.
    public let time: Double
    public let flow: String
    public let pid: Int32
    public let process: String?
    /// The code signature, as `blackice pending` names it: `apple/com.apple.curl`,
    /// `Q6L2SF6YDW/com.anthropic.claude-code`, `cdhash/…`, `unknown` or `invalid_signature`.
    public let app: String
    public let verdict: String
    public let reason: String
    /// The TLS server name, the name the app connected to, or the one name a DNS answer gave the
    /// address, in that order; nil when none is known.
    public let host: String?
    /// Every name DNS answers gave the address (several for a shared address), at most 8.
    public let names: [String]
    public let ip: String?
    public let port: UInt16?
    public let proto: String
    public let loopback: Bool
    public let mode: String

    public init(seq: UInt64, time: Double, flow: String, pid: Int32, process: String?, app: String, verdict: String,
                reason: String, host: String?, names: [String], ip: String?, port: UInt16?, proto: String,
                loopback: Bool, mode: String) {
        self.seq = seq
        self.time = time
        self.flow = flow
        self.pid = pid
        self.process = process
        self.app = app
        self.verdict = verdict
        self.reason = reason
        self.host = host
        self.names = names
        self.ip = ip
        self.port = port
        self.proto = proto
        self.loopback = loopback
        self.mode = mode
    }

    /// What the extension logs for a flow of `tag`'s run.
    public init(seq: UInt64, time: Double, tag: RunTag, flow facts: FlowFacts, verdict: FlowVerdict,
                snapshot: ProviderConfiguration?, serverName: String?) {
        let line = FlowLogLine(flow: facts, verdict: verdict, snapshot: snapshot, serverName: serverName)
        self.init(seq: seq, time: time, flow: tag.flow.uuidString, pid: tag.pid,
                  process: tag.process.map { Self.printable($0, bytes: 1024) },
                  app: line.app, verdict: line.verdict, reason: Self.code(line.reason),
                  host: line.host.map { Self.visible($0) },
                  names: facts.dnsNames.sorted().prefix(Self.maximumNames).map { Self.visible($0) },
                  ip: facts.remoteAddress?.destination, port: facts.port,
                  proto: facts.internetSocket ? (facts.tcp ? "tcp" : "udp") : "other",
                  loopback: facts.remoteAddress?.isLoopback ?? false, mode: line.mode)
    }

    /// Whether a flow goes in its run's log: outbound, and not the system resolver's own. The
    /// resolver looks names up for an app under the app's audit token, so those DNS flows come
    /// tagged with the app's run; the app's connection to the address follows, and that one counts.
    public static func counts(_ facts: FlowFacts) -> Bool {
        facts.direction != .inbound
            && facts.identity != .verified(FilterPolicy.systemResolver)
            && facts.process != .verified(FilterPolicy.systemResolver)
    }

    public func validate() throws {
        guard seq > 0, time.isFinite, time >= 0 else { throw MessageError("seq", "must count up from 1, with a time") }
        guard UUID(uuidString: flow) != nil else { throw MessageError("flow", "must be a UUID") }
        guard pid > 0 else { throw MessageError("pid", "must be a process") }
        if let process {
            guard process.utf8.count <= 1024, !process.unicodeScalars.contains(where: Self.isControl) else {
                throw MessageError("process", "is too long or has control characters")
            }
        }
        guard !app.isEmpty, app.utf8.count <= 300, app.utf8.allSatisfy(Self.isLabelByte) else {
            throw MessageError("app", "must be an identity label")
        }
        guard Self.verdicts.contains(verdict) else { throw MessageError("verdict", "is not one the filter logs") }
        guard !reason.isEmpty, reason.utf8.count <= 128, reason.utf8.allSatisfy(Self.isCodeByte) else {
            throw MessageError("reason", "must be a short code")
        }
        if let host { guard Self.isVisible(host) else { throw MessageError("host", "must be a host name") } }
        guard names.count <= Self.maximumNames, names.allSatisfy(Self.isVisible) else {
            throw MessageError("names", "must be at most \(Self.maximumNames) host names")
        }
        if let ip { guard IPAddress(ip) != nil else { throw MessageError("ip", "must be an IP address") } }
        guard Self.protocols.contains(proto) else { throw MessageError("proto", "must be tcp, udp or other") }
        guard Self.modes.contains(mode) else { throw MessageError("mode", "must be a mode") }
    }

    private static func isControl(_ scalar: Unicode.Scalar) -> Bool { scalar.value < 0x20 || scalar.value == 0x7F }

    private static func isLabelByte(_ byte: UInt8) -> Bool {
        (65...90).contains(byte) || (97...122).contains(byte) || (48...57).contains(byte) || [45, 46, 47, 95].contains(byte)
    }

    private static func isCodeByte(_ byte: UInt8) -> Bool {
        (65...90).contains(byte) || (97...122).contains(byte) || (48...57).contains(byte) || [45, 46, 58, 59, 95].contains(byte)
    }

    /// 1 to 253 bytes of visible ASCII: a host name, written as the app or a DNS answer gave it.
    private static func isVisible(_ text: String) -> Bool {
        !text.isEmpty && text.utf8.count <= 253 && text.utf8.allSatisfy { (0x21...0x7E).contains($0) }
    }

    /// `text` with every byte outside visible ASCII as "?", cut to 253 bytes.
    static func visible(_ text: String) -> String {
        let bytes = text.utf8.prefix(253).map { (0x21...0x7E).contains($0) ? $0 : UInt8(ascii: "?") }
        return bytes.isEmpty ? "?" : String(decoding: bytes, as: UTF8.self)
    }

    /// A reason code as the filter writes it, with anything else as "_".
    static func code(_ text: String) -> String {
        let bytes = text.utf8.prefix(128).map { isCodeByte($0) ? $0 : UInt8(ascii: "_") }
        return bytes.isEmpty ? "unknown" : String(decoding: bytes, as: UTF8.self)
    }

    /// `text` with control characters as "?", cut to `bytes` UTF-8 bytes on a character boundary.
    static func printable(_ text: String, bytes limit: Int) -> String {
        var out = ""
        var used = 0
        for character in text {
            let safe = character.unicodeScalars.contains(where: isControl) ? "?" : String(character)
            let size = safe.utf8.count
            guard used + size <= limit else { break }
            out += safe
            used += size
        }
        return out
    }
}

/// `blackice run`: start a run rooted at the CLI's suspended child, read its records, end it.
public struct RunRequest: CheckedMessage, Equatable {
    public enum Action: String, Codable, Sendable { case start, read, end }

    public let version: Int
    public let action: Action
    /// start: the command's PID, a child of the process that sends the request.
    public let pid: Int32?
    /// start: the command's name as it was typed ("claude"), which `blackice status` and the menu
    /// show while the run is on (RunSummary).
    public let name: String?
    /// start: the name of the file in ~/Library/Logs/blackice/runs/ the CLI writes the run to.
    public let log: String?
    /// read and end: the run that start returned.
    public let scope: UInt64?
    /// read: the last `seq` the CLI has; the records after it come back, and those up to it are
    /// let go.
    public let after: UInt64?

    private init(action: Action, pid: Int32?, name: String? = nil, log: String? = nil, scope: UInt64?, after: UInt64?) {
        version = Messages.version
        self.action = action
        self.pid = pid
        self.name = name
        self.log = log
        self.scope = scope
        self.after = after
    }

    public static func start(pid: Int32, name: String? = nil, log: String? = nil) -> RunRequest {
        RunRequest(action: .start, pid: pid, name: name, log: log, scope: nil, after: nil)
    }
    public static func read(scope: UInt64, after: UInt64) -> RunRequest { RunRequest(action: .read, pid: nil, scope: scope, after: after) }
    public static func end(scope: UInt64) -> RunRequest { RunRequest(action: .end, pid: nil, scope: scope, after: nil) }

    public func validate(now: Date) throws {
        switch action {
        case .start:
            guard let pid, pid > 1, scope == nil, after == nil else { throw MessageError("start", "takes one pid") }
            guard name.map(RunSummary.isName) ?? true else { throw MessageError("name", "must be a short name with no control characters") }
            guard log.map(RunSummary.isLogName) ?? true else { throw MessageError("log", "must be the name of a run's log file") }
        case .read:
            guard pid == nil, name == nil, log == nil, scope != nil, after != nil else {
                throw MessageError("read", "takes a scope and after")
            }
        case .end:
            guard pid == nil, name == nil, log == nil, scope != nil, after == nil else { throw MessageError("end", "takes a scope") }
        }
    }
}

/// A run that is on, as the pending reply lists it for `blackice status` and the menu. The name and
/// the log's file name are the CLI's, checked; the rest is the extension's own.
public struct RunSummary: Codable, Equatable, Sendable {
    /// The most bytes one summary takes once encoded: the name at most 64, escaped, the log's file
    /// name at most 96, and the numbers and keys.
    public static let maximumBytes = 1024

    /// The command's PID.
    public let pid: Int32
    /// The user who started it, whose CLI writes the log: status and the menu show a person their
    /// own runs, whose logs are in their home. The command itself may run as another (sudo).
    public let uid: UInt32
    /// The command's name as it was typed; nil when the CLI sent none.
    public let name: String?
    /// The log's file name in ~/Library/Logs/blackice/runs/; nil when the CLI sent none.
    public let log: String?
    /// When the run started, in seconds since 1970.
    public let started: Double
    /// Its connections let through or dropped, to hosts other than this Mac, as the CLI's summary
    /// counts them at the end; one that waits for an answer counts once it is answered.
    public let connections: Int

    public init(pid: Int32, uid: UInt32, name: String?, log: String?, started: Double, connections: Int) {
        self.pid = pid
        self.uid = uid
        self.name = name
        self.log = log
        self.started = started
        self.connections = connections
    }

    /// A command's name as a run carries it: at most 64 bytes, no control character and no '/'.
    /// Shown, it is made safe for the terminal or the menu like any other name.
    public static func isName(_ text: String) -> Bool {
        !text.isEmpty && text.utf8.count <= 64 && !text.contains("/")
            && !text.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F })
    }

    /// The name a run carries for the command `program`: its last path component, with control
    /// characters as '?', cut to 64 bytes; nil when nothing is left.
    public static func name(program: String) -> String? {
        let base = (program as NSString).lastPathComponent.replacingOccurrences(of: "/", with: "")
        let name = RunRecord.printable(base, bytes: 64)
        return isName(name) ? name : nil
    }

    /// A run's log file name, as the CLI makes them ("20261129-001931-claude.jsonl"): ASCII letters,
    /// digits, '.', '-' and '_', at most 96 bytes, ending in .jsonl and not starting with a dot.
    public static func isLogName(_ text: String) -> Bool {
        text.utf8.count <= 96 && text.hasSuffix(".jsonl") && !text.hasPrefix(".")
            && text.utf8.allSatisfy { byte in
                (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte) || [45, 46, 95].contains(byte)
            }
    }

    func validate() throws {
        guard pid > 1, started.isFinite, started >= 0, connections >= 0,
              name.map(Self.isName) ?? true, log.map(Self.isLogName) ?? true else {
            throw MessageError("runs", "has an invalid entry")
        }
    }
}

public struct RunReply: CheckedMessage, Equatable {
    public enum Status: String, Codable, Sendable { case ok, refused }

    /// Records in one reply; the CLI reads again at once while replies come full.
    public static let maximumRecords = 128
    public static var maximumBytes: Int { maximumRecords * RunRecord.maximumBytes + 4096 }

    public let version: Int
    public let status: Status
    /// A short code: started, read, ended, no_process, not_your_child, too_many_runs,
    /// already_running, no_run, unavailable, invalid_request.
    public let reason: String
    public let message: String
    public let scope: UInt64?
    public let records: [RunRecord]
    /// Records the run let go before anyone read them: the oldest, once it held RunScopes.capacity.
    public let lost: Int

    public init(status: Status, reason: String, message: String = "", scope: UInt64? = nil,
                records: [RunRecord] = [], lost: Int = 0) {
        version = Messages.version
        self.status = status
        self.reason = reason
        self.message = message
        self.scope = scope
        self.records = records
        self.lost = lost
    }

    public static func refused(_ reason: String, _ message: String) -> RunReply {
        RunReply(status: .refused, reason: reason, message: message)
    }

    public func validate(now: Date) throws {
        guard reason.utf8.count <= 64, !reason.isEmpty, reason.utf8.allSatisfy({ (97...122).contains($0) || $0 == 95 }) else {
            throw MessageError("reason", "must be a short code")
        }
        guard message.utf8.count <= 1024, !message.unicodeScalars.contains(where: { $0.value < 0x20 }) else {
            throw MessageError("message", "is too long or has control characters")
        }
        guard records.count <= Self.maximumRecords, lost >= 0 else { throw MessageError("records", "are too many") }
        var last: UInt64 = 0
        for record in records {
            try record.validate()
            guard record.seq > last else { throw MessageError("records", "must come in order") }
            last = record.seq
        }
    }
}

/// The runs the extension holds: their roots, the processes known to be in them, and their
/// records until read. Every method takes the lock; the process table is read outside it.
public final class RunScopes: @unchecked Sendable {
    /// Records one run keeps until they are read. Past it the oldest go, and `lost` counts them.
    public static let capacity = 20_000
    public static let maximumRuns = 8
    /// The parents read for one flow, at most: far more than any real chain from a process to launchd.
    public static let maximumDepth = 64

    private struct Scope {
        let id: UInt64
        let owner: ObjectIdentifier
        let root: ProcessKey
        let uid: UInt32
        /// The command's name and the log's file name, from the CLI, for RunSummary.
        let name: String?
        let log: String?
        let started: Double
        /// Processes seen in the tree under `root`, kept while they live, so that a process whose
        /// parent exited (and that launchd took over) stays in the run.
        var members: Set<ProcessKey> = []
        var records: [RunRecord] = []
        var nextSeq: UInt64 = 1
        var lost = 0
        /// RunSummary.connections.
        var connections = 0
        /// The flows counted in `connections`, the last `Scope.remembered` of them and at most
        /// twice as many: a flow can be logged as let through or dropped twice. One approved
        /// before its TLS hello is logged as let through (`approved`), held, and logged again with
        /// what the hello decided, seconds later. Up to 1.2.0 it counted twice here, so `status`
        /// and the menu showed more connections than the summary at the end, which counts a flow
        /// once (RunTally).
        private var counted: Set<String> = []
        private var countedOrder: [String] = []
        static let remembered = 4096

        /// True the first time `flow` is counted.
        mutating func firstCount(_ flow: String) -> Bool {
            guard counted.insert(flow).inserted else { return false }
            countedOrder.append(flow)
            // Forgotten in steps, not one flow at a time: removeFirst moves the whole array.
            if countedOrder.count > Self.remembered * 2 {
                let over = countedOrder.count - Self.remembered
                for old in countedOrder.prefix(over) { counted.remove(old) }
                countedOrder.removeFirst(over)
            }
            return true
        }
    }

    private let lock = NSLock()
    private var scopes: [UInt64: Scope] = [:]
    private var nextID: UInt64 = 1

    public init() {}

    /// Whether any run is on. Read for every new flow, so the walk costs nothing without one.
    public var isActive: Bool {
        lock.lock(); defer { lock.unlock() }
        return !scopes.isEmpty
    }

    public var count: Int {
        lock.lock(); defer { lock.unlock() }
        return scopes.count
    }

    /// A request from the CLI, checked against who sent it.
    public func handle(_ request: RunRequest, peer: RunPeer, table: ProcessTable, now: Date = Date()) -> RunReply {
        switch request.action {
        case .start:
            return start(pid: request.pid ?? 0, name: request.name, log: request.log, peer: peer, table: table, now: now)
        case .read:
            return read(request.scope ?? 0, owner: peer.owner, after: request.after ?? 0)
        case .end:
            let ended = end(request.scope ?? 0, owner: peer.owner)
            return ended ? RunReply(status: .ok, reason: "ended", scope: request.scope)
                         : .refused("no_run", "there is no such run on this connection")
        }
    }

    /// A run rooted at `pid`, which must be the sender's own child: a process cannot have another's
    /// connections logged. The CLI starts the command suspended and asks before it lets it run.
    /// The user the command runs as is not asked: `sudo` and other programs that change it are the
    /// person's own command too, and so is whatever runs as another user further down the run,
    /// which follows parents whatever the user.
    func start(pid: Int32, name: String? = nil, log: String? = nil, peer: RunPeer, table: ProcessTable,
               now: Date = Date()) -> RunReply {
        guard let entry = table.entry(pid) else { return .refused("no_process", "process \(pid) is not running") }
        guard entry.parent == peer.pid else {
            return .refused("not_your_child", "process \(pid) was not started by the process asking")
        }
        lock.lock(); defer { lock.unlock() }
        guard !scopes.values.contains(where: { $0.root == entry.key }) else {
            return .refused("already_running", "process \(pid) has a run already")
        }
        guard scopes.count < Self.maximumRuns else {
            return .refused("too_many_runs", "\(Self.maximumRuns) runs are on already; one must end first")
        }
        let id = nextID
        nextID += 1
        scopes[id] = Scope(id: id, owner: peer.owner, root: entry.key, uid: peer.uid, name: name, log: log,
                           started: now.timeIntervalSince1970)
        return RunReply(status: .ok, reason: "started", scope: id)
    }

    /// The runs that are on, the earliest first, for the pending reply.
    public func summaries() -> [RunSummary] {
        lock.lock(); defer { lock.unlock() }
        return scopes.keys.sorted().compactMap { id in
            guard let scope = scopes[id] else { return nil }
            return RunSummary(pid: scope.root.pid, uid: scope.uid, name: scope.name, log: scope.log, started: scope.started,
                              connections: scope.connections)
        }
    }

    /// The records after `after`, at most RunReply.maximumRecords; those up to `after` are let go.
    func read(_ id: UInt64, owner: ObjectIdentifier, after: UInt64) -> RunReply {
        lock.lock(); defer { lock.unlock() }
        // Fields one at a time, never the whole Scope: a copy held across the removal below would
        // make Swift copy the records array.
        guard scopes[id]?.owner == owner, let lost = scopes[id]?.lost else {
            return .refused("no_run", "there is no such run on this connection")
        }
        let delivered = scopes[id]?.records.prefix(while: { $0.seq <= after }).count ?? 0
        if delivered > 0 { scopes[id]?.records.removeFirst(delivered) }
        let records = scopes[id]?.records.prefix(RunReply.maximumRecords) ?? []
        return RunReply(status: .ok, reason: "read", scope: id, records: Array(records), lost: lost)
    }

    @discardableResult
    func end(_ id: UInt64, owner: ObjectIdentifier) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard scopes[id]?.owner == owner else { return false }
        scopes[id] = nil
        return true
    }

    /// The connection that started them is gone: the CLI ended or was killed.
    public func end(owner: ObjectIdentifier) {
        lock.lock(); defer { lock.unlock() }
        scopes = scopes.filter { $0.value.owner != owner }
    }

    /// The filter stopped.
    public func removeAll() {
        lock.lock(); defer { lock.unlock() }
        scopes.removeAll()
    }

    /// The run of the process a flow's audit token names. A flow can reach the filter after its
    /// process ended, and another process may hold that PID by then: the token carries the PID's
    /// version, so the kernel must still know it once the parents are read. If it does, that
    /// process held the PID all the while and the parents read are its own; if not, the flow is
    /// in no run.
    public func attribute(auditToken: Data, flow: UUID, process: String?, table: ProcessTable) -> RunTag? {
        guard isActive, let pid = ProcessTable.pid(auditToken: auditToken) else { return nil }
        return attribute(pid: pid, flow: flow, process: process, table: table) { table.alive(auditToken) }
    }

    /// The run of the process `pid` names, through its parents; nil when it is in none. The
    /// innermost run counts when one runs inside another. `stillTheSame` is asked once the
    /// parents are read, and nothing is attributed when it says no.
    public func attribute(pid: Int32, flow: UUID, process: String?, table: ProcessTable,
                          stillTheSame: () -> Bool = { true }) -> RunTag? {
        guard isActive else { return nil }
        var chain: [ProcessKey] = []
        var current = pid
        while chain.count < Self.maximumDepth, current > 0, let entry = table.entry(current) {
            // What sits at a parent's PID and started after the child is not the parent.
            if let child = chain.last, !entry.key.startedBefore(child) { break }
            chain.append(entry.key)
            guard entry.parent > 0, entry.parent != current else { break }
            current = entry.parent
        }
        guard !chain.isEmpty, stillTheSame() else { return nil }
        lock.lock(); defer { lock.unlock() }
        for (index, key) in chain.enumerated() {
            guard let id = scopeHolding(key) else { continue }
            // The processes below the match are in the run too: remembered, they stay in it after
            // their parents exit.
            for below in chain[..<index] { scopes[id]?.members.insert(below) }
            return RunTag(scope: id, pid: pid, flow: flow, process: process)
        }
        return nil
    }

    /// Once a second while a run is on: every process whose parents lead to a run joins it, and
    /// the members that exited leave. A process started and gone between two scans, with no flow
    /// of its own, is never seen, and needs not be.
    public func refresh(table: ProcessTable) {
        guard isActive else { return }
        var entries: [Int32: ProcessEntry] = [:]
        for pid in table.allPIDs() {
            if let entry = table.entry(pid) { entries[pid] = entry }
        }
        lock.lock(); defer { lock.unlock() }
        let living = Set(entries.values.map(\.key))
        for id in Array(scopes.keys) { scopes[id]?.members.formIntersection(living) }
        var known: [Int32: UInt64?] = [:]
        for pid in entries.keys {
            var path: [Int32] = []
            var current = pid
            var found: UInt64?
            while path.count < Self.maximumDepth {
                if let cached = known[current] { found = cached; break }
                guard let entry = entries[current] else { break }
                path.append(current)
                if let id = scopeHolding(entry.key) { found = id; break }
                guard entry.parent > 0, entry.parent != current else { break }
                // As in attribute: what started after the child is not its parent.
                if let parent = entries[entry.parent], !parent.key.startedBefore(entry.key) { break }
                current = entry.parent
            }
            for step in path {
                known[step] = .some(found)
                if let found, let entry = entries[step] { scopes[found]?.members.insert(entry.key) }
            }
        }
    }

    /// Appends a record to `tag`'s run, numbered next; nothing when the run has ended.
    public func record(_ tag: RunTag, _ make: (UInt64) -> RunRecord) {
        lock.lock(); defer { lock.unlock() }
        guard let seq = scopes[tag.scope]?.nextSeq else { return }
        scopes[tag.scope]?.nextSeq = seq + 1
        let record = make(seq)
        scopes[tag.scope]?.records.append(record)
        // A flow's last line is the one that lets it through or drops it; a held flow's earlier
        // lines (hold, resolve, ask) do not count it, and a second such line does not count it again.
        if record.verdict == "allow" || record.verdict == "drop", !record.loopback,
           scopes[tag.scope]?.firstCount(record.flow) == true {
            scopes[tag.scope]?.connections += 1
        }
        // Cut in steps, not one record at a time: removeFirst moves the whole array.
        if let count = scopes[tag.scope]?.records.count, count > Self.capacity + 1_000 {
            let over = count - Self.capacity
            scopes[tag.scope]?.records.removeFirst(over)
            scopes[tag.scope]?.lost += over
        }
    }

    /// Under the lock: the run whose root is `key`, or that has it as a member.
    private func scopeHolding(_ key: ProcessKey) -> UInt64? {
        var best: UInt64?
        for scope in scopes.values where scope.root == key || scope.members.contains(key) {
            // A run started inside another is the later one; it is the one that counts.
            if best.map({ scope.id > $0 }) ?? true { best = scope.id }
        }
        return best
    }
}
