import Darwin
import Foundation
import Testing
@testable import BlackiceCLI
@testable import BlackiceCore

// `blackice run --log -- COMMAND`: the arguments, which processes a run holds (RunScopes), its
// records and messages, the lines after the command ends, and the command itself against a fake
// extension.

/// A process table that tests change as they go.
private final class FakeProcesses: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [Int32: ProcessEntry] = [:]
    private var ended: Set<Int32> = []

    /// A process started at second `start`: its PID when none is given, so in these trees a
    /// parent, whose PID is the lower one, started before its child.
    func add(_ pid: Int32, parent: Int32, start: UInt64? = nil) {
        lock.lock(); defer { lock.unlock() }
        entries[pid] = ProcessEntry(key: key(pid, start ?? UInt64(pid)), parent: parent)
    }

    /// The process an audit token for this PID named has ended: the kernel no longer knows that
    /// token, whatever holds the PID now.
    func end(tokenOf pid: Int32) {
        lock.lock(); defer { lock.unlock() }
        ended.insert(pid)
    }

    func remove(_ pid: Int32) {
        lock.lock(); defer { lock.unlock() }
        entries[pid] = nil
    }

    /// The process's parent exited and launchd took it over.
    func reparent(_ pid: Int32, to parent: Int32 = 1) {
        lock.lock(); defer { lock.unlock() }
        guard let entry = entries[pid] else { return }
        entries[pid] = ProcessEntry(key: entry.key, parent: parent)
    }

    var table: ProcessTable {
        ProcessTable(entry: { [self] pid in
            lock.lock(); defer { lock.unlock() }
            return entries[pid]
        }, allPIDs: { [self] in
            lock.lock(); defer { lock.unlock() }
            return Array(entries.keys)
        }, alive: { [self] token in
            lock.lock(); defer { lock.unlock() }
            return ProcessTable.pid(auditToken: token).map { !ended.contains($0) } ?? false
        })
    }
}

private func key(_ pid: Int32, _ start: UInt64) -> ProcessKey { ProcessKey(pid: pid, seconds: start, microseconds: 0) }

/// An audit token as a flow carries it: the PID is its sixth word and the PID's version its eighth.
private func token(pid: Int32) -> Data {
    var token = audit_token_t()
    token.val.5 = UInt32(bitPattern: pid)
    token.val.7 = 1
    return withUnsafeBytes(of: &token) { Data($0) }
}

/// launchd, a terminal's shell (100), blackice (200) and its command (300).
private func tree() -> FakeProcesses {
    let processes = FakeProcesses()
    processes.add(1, parent: 0)
    processes.add(100, parent: 1)
    processes.add(200, parent: 100)
    processes.add(300, parent: 200)
    return processes
}

private func record(_ seq: UInt64, flow: String = UUID().uuidString, host: String? = "example.com", ip: String? = "203.0.113.7",
                    port: UInt16? = 443, verdict: String = "allow", app: String = "apple/com.apple.curl",
                    loopback: Bool = false) -> RunRecord {
    RunRecord(seq: seq, time: 1_795_900_000 + Double(seq), flow: flow, pid: 300, process: "/usr/bin/curl", app: app,
              verdict: verdict, reason: verdict == "drop" ? "no_rule" : "accept_all", host: host, names: [], ip: ip,
              port: port, proto: "tcp", loopback: loopback, mode: "accept-all")
}

struct RunArgumentsTests {
    @Test func theCommandComesAfterTheDashes() throws {
        #expect(try CLI.parse(["run", "--log", "--", "claude"]) == .run(command: ["claude"]))
        #expect(try CLI.parse(["run", "--log", "--", "npm", "install", "--", "x"]) == .run(command: ["npm", "install", "--", "x"]))
        // The command's own --help is the command's.
        #expect(try CLI.parse(["run", "--log", "--", "claude", "--help"]) == .run(command: ["claude", "--help"]))
        #expect(try CLI.parse(["run", "--help"]) == .help("run"))
        #expect(try CLI.parse(["help", "run"]) == .help("run"))
    }

    @Test func refusesWhatItCannotRun() {
        #expect(throws: UsageError.self) { try CLI.parse(["run", "--log", "claude"]) }
        #expect(throws: UsageError.self) { try CLI.parse(["run", "--", "claude"]) }
        #expect(throws: UsageError.self) { try CLI.parse(["run", "--log", "--"]) }
        #expect(throws: UsageError.self) { try CLI.parse(["run", "--log", "--", ""]) }
        #expect(throws: UsageError.self) { try CLI.parse(["run", "--log", "--quiet", "--", "claude"]) }
        #expect(CLI.usage.contains("  run --log -- CMD "))
    }

    @Test func anUnsignedBuildSaysWhy() {
        var errors: [String] = []
        let status = CLI.run(["run", "--log", "--", "true"], stdout: { _ in }, stderr: { errors.append($0) })
        #expect(status == ExitCode.unavailable)
        #expect(errors.first?.hasPrefix("blackice run works only from the signed Blackice.app") == true)
    }
}

struct RunScopesTests {
    private let connection = NSObject()
    private var peer: RunPeer { RunPeer(pid: 200, uid: 501, owner: ObjectIdentifier(connection)) }

    @Test func aRunIsRootedAtTheSendersOwnChild() {
        let processes = tree()
        let runs = RunScopes()
        #expect(runs.handle(.start(pid: 300), peer: RunPeer(pid: 100, uid: 501, owner: peer.owner),
                            table: processes.table).reason == "not_your_child")
        #expect(runs.handle(.start(pid: 999), peer: peer, table: processes.table).reason == "no_process")
        let started = runs.handle(.start(pid: 300), peer: peer, table: processes.table)
        #expect(started.status == .ok && started.scope != nil)
        #expect(runs.handle(.start(pid: 300), peer: peer, table: processes.table).reason == "already_running")
        #expect(runs.isActive && runs.count == 1)
        // A command that runs as another user, as sudo does from its first instruction, is the
        // person's own child like any other: the run is theirs, and so is its log.
        processes.add(301, parent: 200)
        #expect(runs.handle(.start(pid: 301, name: "sudo"), peer: peer, table: processes.table).status == .ok)
        #expect(runs.summaries().map(\.uid) == [501, 501] && runs.summaries().last?.name == "sudo")
    }

    @Test func itsFlowsAreThoseOfTheRootAndAllBelowIt() throws {
        let processes = tree()
        processes.add(400, parent: 300)          // the shell claude starts
        processes.add(500, parent: 400)          // curl
        processes.add(600, parent: 100)          // another program in another terminal tab
        let runs = RunScopes()
        let scope = try #require(runs.handle(.start(pid: 300), peer: peer, table: processes.table).scope)
        let flow = UUID()
        #expect(runs.attribute(pid: 300, flow: flow, process: "/c", table: processes.table) ==
                RunTag(scope: scope, pid: 300, flow: flow, process: "/c"))
        #expect(runs.attribute(pid: 500, flow: flow, process: nil, table: processes.table)?.scope == scope)
        #expect(runs.attribute(pid: 600, flow: flow, process: nil, table: processes.table) == nil)
        #expect(runs.attribute(pid: 200, flow: flow, process: nil, table: processes.table) == nil)
        #expect(runs.attribute(pid: 12345, flow: flow, process: nil, table: processes.table) == nil)
    }

    @Test func aRunIsSummedUpForStatusAndTheMenu() throws {
        let processes = tree()
        let runs = RunScopes()
        let started = Date(timeIntervalSince1970: 1_795_900_000)
        let scope = try #require(runs.handle(.start(pid: 300, name: "claude", log: "20261129-001931-claude.jsonl"), peer: peer,
                                             table: processes.table, now: started).scope)
        let tag = RunTag(scope: scope, pid: 300, flow: UUID(), process: nil)
        let held = UUID().uuidString
        // A held flow counts once, when it is answered; one to this Mac is not counted, as the
        // summary at the end counts neither.
        runs.record(tag) { record($0, flow: held, verdict: "hold") }
        runs.record(tag) { record($0, flow: held, verdict: "ask") }
        runs.record(tag) { record($0, flow: held, verdict: "drop") }
        runs.record(tag) { record($0) }
        runs.record(tag) { record($0, host: nil, ip: "127.0.0.1", loopback: true) }
        #expect(runs.summaries() == [RunSummary(pid: 300, uid: 501, name: "claude", log: "20261129-001931-claude.jsonl",
                                                started: 1_795_900_000, connections: 2)])
        // Read records stay counted.
        _ = runs.handle(.read(scope: scope, after: 5), peer: peer, table: processes.table)
        #expect(runs.summaries().first?.connections == 2)
        // A flow approved before its TLS hello is logged as let through, held, and logged again
        // with what the hello decided: one connection, as the summary at the end counts it.
        let approved = UUID().uuidString
        runs.record(tag) { record($0, flow: approved, verdict: "ask") }
        runs.record(tag) { record($0, flow: approved, verdict: "allow") }
        runs.record(tag) { record($0, flow: approved, verdict: "hold") }
        runs.record(tag) { record($0, flow: approved, verdict: "drop") }
        #expect(runs.summaries().first?.connections == 3)
        // Its four lines, the ones not read yet, are one connection for the summary at the end too.
        var tally = RunTally()
        let unread = runs.handle(.read(scope: scope, after: 5), peer: peer, table: processes.table).records
        for line in unread { tally.add(line) }
        #expect(unread.count == 4)
        #expect(tally.lines(program: "claude", status: 0, signal: 0, logPath: "x", lost: 0, failure: nil).first
            == "blackice: claude exited with status 0: 1 connection to 1 host, 1 dropped")
        runs.end(owner: peer.owner)
        #expect(runs.summaries().isEmpty)
    }

    @Test func aPIDTakenAgainIsAnotherProcess() throws {
        let processes = tree()
        let runs = RunScopes()
        _ = try #require(runs.handle(.start(pid: 300), peer: peer, table: processes.table).scope)
        // The command exited and another process got its PID.
        processes.add(300, parent: 1, start: 2)
        #expect(runs.attribute(pid: 300, flow: UUID(), process: nil, table: processes.table) == nil)
    }

    @Test func aFlowWhoseProcessEndedIsInNoRun() throws {
        let processes = tree()
        processes.add(400, parent: 300)
        let runs = RunScopes()
        let scope = try #require(runs.handle(.start(pid: 300), peer: peer, table: processes.table).scope)
        let flow = UUID()
        #expect(runs.attribute(auditToken: token(pid: 400), flow: flow, process: "/c", table: processes.table) ==
                RunTag(scope: scope, pid: 400, flow: flow, process: "/c"))
        // Another program's process ended before its flow reached the filter, and a process of the
        // run holds its PID by then. The token is the first one's, which the kernel no longer
        // knows, so the flow is not the run's: its host must not reach the run's log.
        processes.add(600, parent: 300)
        processes.end(tokenOf: 600)
        #expect(runs.attribute(pid: 600, flow: UUID(), process: nil, table: processes.table)?.scope == scope)
        #expect(runs.attribute(auditToken: token(pid: 600), flow: UUID(), process: nil, table: processes.table) == nil)
        // Not an audit token.
        #expect(runs.attribute(auditToken: Data([1, 2, 3]), flow: UUID(), process: nil, table: processes.table) == nil)
    }

    @Test func whatTookAParentsPIDIsNotTheParent() throws {
        let processes = tree()
        let runs = RunScopes()
        let scope = try #require(runs.handle(.start(pid: 300), peer: peer, table: processes.table).scope)
        // 900 is another program's, started at 400. Its parent, 850, exited, and a process of the
        // run took PID 850 before 900's parent was read: it started after 900, so it is not 900's
        // parent, and 900 is not in the run.
        processes.add(900, parent: 850, start: 400)
        processes.add(850, parent: 300)
        #expect(runs.attribute(pid: 850, flow: UUID(), process: nil, table: processes.table)?.scope == scope)
        #expect(runs.attribute(pid: 900, flow: UUID(), process: nil, table: processes.table) == nil)
        // The scan reads parents the same way: 900 did not join, so it is not in once launchd has it.
        runs.refresh(table: processes.table)
        processes.reparent(900)
        #expect(runs.attribute(pid: 900, flow: UUID(), process: nil, table: processes.table) == nil)
    }

    @Test func aProcessStaysInOnceItWasSeen() throws {
        let processes = tree()
        processes.add(400, parent: 300)
        processes.add(500, parent: 400)
        let runs = RunScopes()
        let scope = try #require(runs.handle(.start(pid: 300), peer: peer, table: processes.table).scope)
        // Seen at a flow while its parents lived.
        #expect(runs.attribute(pid: 500, flow: UUID(), process: nil, table: processes.table)?.scope == scope)
        processes.remove(400)
        processes.reparent(500)
        #expect(runs.attribute(pid: 500, flow: UUID(), process: nil, table: processes.table)?.scope == scope)
        // Seen only by the scan, before its parent exited and before its first connection.
        processes.add(700, parent: 300)
        processes.add(701, parent: 700)
        runs.refresh(table: processes.table)
        processes.remove(700)
        processes.reparent(701)
        #expect(runs.attribute(pid: 701, flow: UUID(), process: nil, table: processes.table)?.scope == scope)
        // Never seen in the tree: not in the run.
        processes.add(800, parent: 1)
        #expect(runs.attribute(pid: 800, flow: UUID(), process: nil, table: processes.table) == nil)
        // A member that exited leaves at the next scan, and its PID taken again is not in.
        processes.remove(701)
        runs.refresh(table: processes.table)
        processes.add(701, parent: 1, start: 9)
        #expect(runs.attribute(pid: 701, flow: UUID(), process: nil, table: processes.table) == nil)
    }

    @Test func theInnermostRunCounts() throws {
        let processes = tree()
        processes.add(400, parent: 300)  // a blackice run inside the command
        processes.add(500, parent: 400)
        let runs = RunScopes()
        let outer = try #require(runs.handle(.start(pid: 300), peer: peer, table: processes.table).scope)
        runs.refresh(table: processes.table)
        let inner = try #require(runs.handle(.start(pid: 500), peer: RunPeer(pid: 400, uid: 501, owner: peer.owner),
                                             table: processes.table).scope)
        processes.add(600, parent: 500)
        #expect(runs.attribute(pid: 600, flow: UUID(), process: nil, table: processes.table)?.scope == inner)
        #expect(runs.attribute(pid: 400, flow: UUID(), process: nil, table: processes.table)?.scope == outer)
    }

    @Test func recordsWaitUntilReadAndOnlyTheOwnerReadsThem() throws {
        let processes = tree()
        let runs = RunScopes()
        let scope = try #require(runs.handle(.start(pid: 300), peer: peer, table: processes.table).scope)
        let tag = RunTag(scope: scope, pid: 300, flow: UUID(), process: nil)
        for _ in 0..<(RunReply.maximumRecords + 2) { runs.record(tag) { record($0) } }
        let first = runs.handle(.read(scope: scope, after: 0), peer: peer, table: processes.table)
        #expect(first.records.count == RunReply.maximumRecords && first.records.first?.seq == 1)
        let second = runs.handle(.read(scope: scope, after: first.records.last?.seq ?? 0), peer: peer, table: processes.table)
        #expect(second.records.map(\.seq) == [129, 130])
        let stranger = NSObject()
        #expect(runs.handle(.read(scope: scope, after: 0), peer: RunPeer(pid: 200, uid: 501, owner: ObjectIdentifier(stranger)),
                            table: processes.table).reason == "no_run")
        #expect(runs.handle(.end(scope: scope), peer: peer, table: processes.table).reason == "ended")
        #expect(!runs.isActive)
        // A record for a run that has ended goes nowhere.
        runs.record(tag) { record($0) }
        #expect(runs.handle(.read(scope: scope, after: 0), peer: peer, table: processes.table).reason == "no_run")
    }

    @Test func aRunEndsWithItsConnection() throws {
        let processes = tree()
        let runs = RunScopes()
        _ = try #require(runs.handle(.start(pid: 300), peer: peer, table: processes.table).scope)
        runs.end(owner: ObjectIdentifier(NSObject()))
        #expect(runs.isActive)
        runs.end(owner: peer.owner)
        #expect(!runs.isActive)
    }

    @Test func noRunReadsNothing() {
        let runs = RunScopes()
        #expect(runs.attribute(pid: 300, flow: UUID(), process: nil, table: tree().table) == nil)
    }
}

struct RunRecordTests {
    private let curl = IdentityResolution.verified(SigningIdentity(signingID: "com.apple.curl", teamID: nil))

    private func facts(hostname: String? = nil, address: String = "203.0.113.7", names: Set<String> = [],
                       direction: FlowDirection = .outbound, identity: IdentityResolution? = nil,
                       process: IdentityResolution? = nil) -> FlowFacts {
        FlowFacts(direction: direction, identity: identity ?? curl, internetSocket: true, tcp: true, hostname: hostname,
                  port: 443, remoteAddress: IPAddress(address), process: process, dnsNames: names)
    }

    @Test func aRecordHasTheHostInTheClear() throws {
        let tag = RunTag(scope: 1, pid: 300, flow: UUID(), process: "/usr/bin/curl")
        let named = RunRecord(seq: 1, time: 1, tag: tag, flow: facts(names: ["example.com"]), verdict: .allow(reason: "accept_all"),
                              snapshot: nil, serverName: nil)
        #expect(named.host == "example.com" && named.names == ["example.com"] && named.ip == "203.0.113.7")
        #expect(named.verdict == "allow" && named.reason == "accept_all" && named.app == "apple/com.apple.curl")
        #expect(named.proto == "tcp" && !named.loopback && named.mode == "none" && named.process == "/usr/bin/curl")
        try named.validate()
        // A shared address names no one host, and keeps every name.
        let shared = RunRecord(seq: 2, time: 1, tag: tag, flow: facts(names: ["b.example", "a.example"]),
                               verdict: .drop(reason: "no_rule"), snapshot: nil, serverName: nil)
        #expect(shared.host == nil && shared.names == ["a.example", "b.example"] && shared.verdict == "drop")
        // The TLS server name first.
        let hello = RunRecord(seq: 3, time: 1, tag: tag, flow: facts(hostname: "api.example"), verdict: .allow(reason: "rule_line_3"),
                              snapshot: nil, serverName: "cdn.example")
        #expect(hello.host == "cdn.example")
        let local = RunRecord(seq: 4, time: 1, tag: tag, flow: facts(address: "127.0.0.1"), verdict: .allow(reason: "loopback"),
                              snapshot: nil, serverName: nil)
        #expect(local.loopback)
    }

    @Test func whatAnAppWroteIsMadeSafe() throws {
        let tag = RunTag(scope: 1, pid: 300, flow: UUID(), process: "/tmp/evil\nname\u{1B}[2J")
        let made = RunRecord(seq: 1, time: 1, tag: tag, flow: facts(hostname: "bad host\u{1B}.example"),
                             verdict: .allow(reason: "accept_all"), snapshot: nil, serverName: nil)
        #expect(made.process == "/tmp/evil?name?[2J" && made.host == "bad?host?.example")
        try made.validate()
    }

    @Test func theResolversOwnFlowsAndInboundOnesStayOut() {
        let resolver = IdentityResolution.verified(FilterPolicy.systemResolver)
        #expect(RunRecord.counts(facts()))
        #expect(!RunRecord.counts(facts(direction: .inbound)))
        #expect(!RunRecord.counts(facts(identity: resolver)))
        #expect(!RunRecord.counts(facts(process: resolver)))
    }
}

struct RunMessagesTests {
    @Test func requestsCarryOnlyWhatTheirActionTakes() throws {
        for request in [RunRequest.start(pid: 300), .read(scope: 1, after: 0), .end(scope: 1)] {
            #expect(try Messages.decode(RunRequest.self, from: Messages.encode(request)) == request)
        }
        let bad = try JSONSerialization.data(withJSONObject: ["version": Messages.version, "action": "start", "pid": 1])
        #expect(throws: (any Error).self) { try Messages.decode(RunRequest.self, from: bad) }
        let mixed = try JSONSerialization.data(withJSONObject: ["version": Messages.version, "action": "read", "scope": 1])
        #expect(throws: (any Error).self) { try Messages.decode(RunRequest.self, from: mixed) }
    }

    @Test func aStartNamesTheCommandAndItsLogAndNothingElseDoes() throws {
        let start = RunRequest.start(pid: 300, name: "claude", log: "20261129-001931-claude.jsonl")
        #expect(try Messages.decode(RunRequest.self, from: Messages.encode(start)) == start)
        for bad in [["name": "a/b"], ["name": ""], ["name": "x\u{1B}[2J"], ["name": String(repeating: "n", count: 65)],
                    ["log": "../events.jsonl"], ["log": ".hidden.jsonl"], ["log": "run.txt"], ["log": "a b.jsonl"]] {
            var object: [String: Any] = ["version": Messages.version, "action": "start", "pid": 300]
            object.merge(bad) { $1 }
            let data = try JSONSerialization.data(withJSONObject: object)
            #expect(throws: (any Error).self) { try Messages.decode(RunRequest.self, from: data) }
        }
        let named = try JSONSerialization.data(withJSONObject: ["version": Messages.version, "action": "read", "scope": 1,
                                                                "after": 0, "name": "claude"])
        #expect(throws: (any Error).self) { try Messages.decode(RunRequest.self, from: named) }
    }

    @Test func theNameIsTheCommandsLastPathComponentMadeSafe() {
        #expect(RunSummary.name(program: "claude") == "claude")
        #expect(RunSummary.name(program: "/opt/homebrew/bin/npm") == "npm")
        #expect(RunSummary.name(program: "./x\u{1B}y") == "x?y")
        #expect(RunSummary.name(program: "/") == nil)
        #expect(RunSummary.name(program: String(repeating: "é", count: 40))?.utf8.count == 64)
    }

    @Test func thePendingReplyListsTheRuns() throws {
        let run = RunSummary(pid: 300, uid: 501, name: "claude", log: "20261129-001931-claude.jsonl", started: 1_795_900_000,
                             connections: 68)
        let reply = PendingReply(events: [], approvals: [], runs: [run])
        #expect(try Messages.decode(PendingReply.self, from: Messages.encode(reply)) == reply)
        #expect(reply.deciding(with: nil).runs == [run])
        let many = PendingReply(events: [], approvals: [], runs: Array(repeating: run, count: RunScopes.maximumRuns + 1))
        #expect(throws: (any Error).self) { try Messages.decode(PendingReply.self, from: Messages.encode(many)) }
        let odd = PendingReply(events: [], approvals: [], runs: [RunSummary(pid: 300, uid: 501, name: nil, log: "../x.jsonl",
                                                                            started: 0, connections: 0)])
        #expect(throws: (any Error).self) { try Messages.decode(PendingReply.self, from: Messages.encode(odd)) }
        // The longest summaries fit.
        let long = RunSummary(pid: Int32.max, uid: UInt32.max, name: String(repeating: "\"", count: 64),
                              log: String(repeating: "9", count: 90) + ".jsonl", started: 1e12, connections: Int.max)
        #expect(try JSONEncoder().encode(long).count <= RunSummary.maximumBytes)
    }

    @Test func repliesAreChecked() throws {
        let reply = RunReply(status: .ok, reason: "read", scope: 1, records: [record(1), record(2)], lost: 0)
        #expect(try Messages.decode(RunReply.self, from: Messages.encode(reply)) == reply)
        let full = RunReply(status: .ok, reason: "read", scope: 1,
                            records: (1...UInt64(RunReply.maximumRecords)).map { record($0) })
        #expect(try Messages.decode(RunReply.self, from: Messages.encode(full)).records.count == RunReply.maximumRecords)
        let unordered = RunReply(status: .ok, reason: "read", scope: 1, records: [record(2), record(1)])
        #expect(throws: (any Error).self) { try Messages.decode(RunReply.self, from: Messages.encode(unordered)) }
        let strange = RunReply(status: .ok, reason: "read", scope: 1, records: [record(1, verdict: "maybe")])
        #expect(throws: (any Error).self) { try Messages.decode(RunReply.self, from: Messages.encode(strange)) }
        let noIP = RunReply(status: .ok, reason: "read", scope: 1, records: [record(1, ip: "not an ip")])
        #expect(throws: (any Error).self) { try Messages.decode(RunReply.self, from: Messages.encode(noIP)) }
    }
}

struct RunTallyTests {
    @Test func aFlowCountsOnceWithItsLastVerdict() {
        var tally = RunTally()
        let asked = UUID().uuidString
        tally.add(record(1, flow: asked, host: "api.example", verdict: "ask"))
        tally.add(record(2, flow: asked, host: "api.example", verdict: "drop"))
        tally.add(record(3, host: "api.example"))
        tally.add(record(4, host: "registry.example", app: "HX7739G8FX/node"))
        tally.add(record(5, host: nil, ip: "198.51.100.4", port: 22, app: "cdhash/" + testCDHash))
        tally.add(record(6, host: nil, ip: "127.0.0.1", port: 8080, loopback: true))
        // A raw socket, as traceroute's, has no port.
        tally.add(record(7, host: nil, ip: "1.1.1.1", port: 0, app: "apple/com.apple.traceroute"))
        let lines = tally.lines(program: "claude", status: 0, signal: 0, logPath: "~/Library/Logs/blackice/runs/x.jsonl",
                                lost: 0, failure: nil)
        #expect(lines.first == "blackice: claude exited with status 0: 5 connections to 4 hosts, 1 dropped")
        #expect(lines.contains { $0.hasPrefix("  1.1.1.1 ") && $0.hasSuffix("com.apple.traceroute") })
        #expect(lines[1].hasPrefix("  api.example") && lines[1].contains(" 2  com.apple.curl  (1 dropped)"))
        #expect(lines.contains { $0.hasPrefix("  198.51.100.4:22") && $0.hasSuffix("curl") })
        #expect(lines.contains { $0.hasPrefix("  registry.example") && $0.hasSuffix("node") })
        #expect(lines.contains("  1 connection to this Mac (loopback)"))
        #expect(lines.last == "  Log: ~/Library/Logs/blackice/runs/x.jsonl")
    }

    @Test func aFlowStillHeldWhenTheCommandEndsIsSaidToWait() {
        var tally = RunTally()
        // Ask mode with no answer in time: the command gave up while its connections waited.
        for index in 1...4 { tally.add(record(UInt64(index), host: "www.ietf.org", verdict: "ask")) }
        let answered = UUID().uuidString
        tally.add(record(5, flow: answered, host: "api.example", verdict: "ask"))
        tally.add(record(6, flow: answered, host: "api.example", verdict: "allow"))
        let denied = UUID().uuidString
        tally.add(record(7, flow: denied, host: "www.ietf.org", verdict: "hold"))
        tally.add(record(8, flow: denied, host: "www.ietf.org", verdict: "drop"))
        let lines = tally.lines(program: "curl", status: 28, signal: 0, logPath: "x", lost: 0, failure: nil)
        #expect(lines.first == "blackice: curl exited with status 28: 6 connections to 2 hosts, 1 dropped, " +
                               "4 still waiting for an answer")
        #expect(lines[1].hasPrefix("  www.ietf.org") && lines[1].hasSuffix("5  com.apple.curl  (1 dropped, 4 waiting)"))
        #expect(lines[2].hasPrefix("  api.example") && lines[2].hasSuffix("1  com.apple.curl"))
    }

    @Test func itSaysWhenTheCommandWasKilledOrRecordsWentMissing() {
        let lines = RunTally().lines(program: "make", status: 130, signal: 2, logPath: "x", lost: 7, failure: "the filter stopped")
        #expect(lines.first == "blackice: make was ended by signal 2: no connections")
        #expect(lines.contains { $0.contains("7 of the oldest records were lost") })
        #expect(lines.contains { $0.contains("stopped coming (the filter stopped)") })
        // A full disk: the summary counts what the log holds, and says that it stops short.
        let short = RunTally().lines(program: "make", status: 0, signal: 0, logPath: "x", lost: 0, failure: nil,
                                     logFailure: "No space left on device")
        #expect(short == ["blackice: make exited with status 0: no connections",
                          "  The log could not be written (No space left on device); it ends there, and the lines above " +
                          "count only what is in it.", "  Log: x"])
    }

    @Test func aCommandThatOpenedNothingSaysSoOnce() {
        let none = RunTally().lines(program: "true", status: 0, signal: 0, logPath: "x", lost: 0, failure: nil)
        #expect(none == ["blackice: true exited with status 0: no connections", "  Log: x"])
        // With nothing to log the empty file is removed, and the summary names no path.
        let noLog = RunTally().lines(program: "true", status: 0, signal: 0, logPath: nil, lost: 0, failure: nil)
        #expect(noLog == ["blackice: true exited with status 0: no connections",
                          "  No log was kept: there was nothing to write in it."])
        // Only this Mac: the loopback line below says what there was.
        var tally = RunTally()
        tally.add(record(1, host: nil, ip: "127.0.0.1", port: 8080, loopback: true))
        let local = tally.lines(program: "node", status: 0, signal: 0, logPath: "x", lost: 0, failure: nil)
        #expect(local == ["blackice: node exited with status 0: no connections to other hosts",
                          "  1 connection to this Mac (loopback)", "  Log: x"])
    }

    @Test func manyHostsAreCut() {
        var tally = RunTally()
        for index in 1...20 { tally.add(record(UInt64(index), host: "h\(index).example")) }
        let lines = tally.lines(program: "x", status: 0, signal: 0, logPath: "x", lost: 0, failure: nil, limit: 5)
        #expect(lines.contains("  and 15 more hosts"))
    }
}

struct RunCommandTests {
    @Test func theLogFileNameIsSafe() {
        let now = Date(timeIntervalSince1970: 0)
        let name = RunLogFile.fileName(program: "/usr/local/bin/clau de;rm -rf", now: now, attempt: 1)
        #expect(name.hasSuffix("-clauderm-rf.jsonl"))
        #expect(!name.contains("/") && !name.contains(" ") && !name.contains(";"))
        #expect(RunLogFile.fileName(program: "..", now: now, attempt: 2).hasSuffix("-run..-2.jsonl"))
    }

    @Test func aLogThatCannotBeWrittenStopsTheReadsAndIsSaid() throws {
        let home = try temporaryHome()
        defer { try? FileManager.default.removeItem(at: home) }
        let path = home.appendingPathComponent("log.jsonl").path
        #expect(FileManager.default.createFile(atPath: path, contents: nil))
        // Open for reading only, so every write fails, as it would on a full disk.
        let log = RunLogFile(path: path, descriptor: open(path, O_RDONLY))
        var reads = 0
        let channel = RunChannel(start: { _ in RunReply(status: .ok, reason: "started", scope: 7) },
                                 read: { scope, _ in
                                     reads += 1
                                     return RunReply(status: .ok, reason: "read", scope: scope, records: [record(1), record(2)])
                                 }, end: { _ in })
        var collector = RunCollector(log: log)
        collector.drain(7, channel)
        #expect(collector.logFailure == "Bad file descriptor" && collector.failure == nil)
        // Neither record was counted or passed: a read after 0 is what tells the filter it may
        // forget them, and they are not in the log.
        #expect(collector.after == 0)
        #expect(collector.tally.lines(program: "x", status: 0, signal: 0, logPath: "x", lost: 0, failure: nil).first ==
                "blackice: x exited with status 0: no connections")
        collector.drain(7, channel)
        #expect(reads == 1)
        #expect(try Data(contentsOf: URL(fileURLWithPath: path)).isEmpty)
    }

    @Test func aWrittenLogHoldsWholeLinesAndSaysNothing() throws {
        let home = try temporaryHome()
        defer { try? FileManager.default.removeItem(at: home) }
        let log = try RunLogFile.create(home: home, program: "curl", now: Date(timeIntervalSince1970: 0))
        #expect(log.write(record(1)) && log.write(record(2, host: "b.example")))
        #expect(log.failure == nil)
        log.close()
        // Closed: nothing more goes in, and the caller is told so.
        #expect(!log.write(record(3)))
        let text = try String(contentsOfFile: log.path, encoding: .utf8)
        #expect(text.hasSuffix("\n") && text.split(separator: "\n").count == 2)
    }

    /// A log is empty until its first record, and an empty one is removed when the command ends:
    /// on the Mac, 60 of 104 logs were files with nothing in them.
    @Test func aLogWithNoRecordIsEmptyAndCanGo() throws {
        let home = try temporaryHome()
        defer { try? FileManager.default.removeItem(at: home) }
        let empty = try RunLogFile.create(home: home, program: "true", now: Date(timeIntervalSince1970: 0))
        #expect(empty.isEmpty && FileManager.default.fileExists(atPath: empty.path))
        empty.remove()
        #expect(!FileManager.default.fileExists(atPath: empty.path))
        let used = try RunLogFile.create(home: home, program: "curl", now: Date(timeIntervalSince1970: 1))
        #expect(used.write(record(1)) && !used.isEmpty)
        used.close()
        #expect(FileManager.default.fileExists(atPath: used.path))
    }
}

struct RunStatusTests {
    private let run = RunSummary(pid: 4242, uid: 501, name: "claude", log: "20261129-140210-claude.jsonl",
                                 started: 1_795_900_000, connections: 68)

    @Test func statusSaysWhichRunsAreOnAndHowToFollowThem() throws {
        let configuration = try ProviderConfiguration(generation: 1, mode: .acceptAll, configText: "mode = 'accept-all'\n")
        let other = RunSummary(pid: 5000, uid: 502, name: "npm", log: nil, started: 1_795_900_000, connections: 1)
        let anonymous = RunSummary(pid: 4300, uid: 501, name: nil, log: nil, started: 1_795_900_000, connections: 1)
        let report = StatusReport(filter: .on(configuration), daemonRunning: true,
                                  pending: PendingReply(events: [], approvals: [], runs: [run, other, anonymous]))
        let utc = try #require(TimeZone(identifier: "UTC"))
        let lines = CLI.statusLines(report, now: Date(timeIntervalSince1970: 1_795_900_600), timeZone: utc, uid: 501)
        #expect(lines.contains("  logging    claude (pid 4242) since 21:06, 68 connections: " +
                               "tail -f ~/Library/Logs/blackice/runs/20261129-140210-claude.jsonl"))
        #expect(lines.contains("  logging    a command (pid 4300) since 21:06, 1 connection"))
        // Another user's run is in their home, not this one's.
        #expect(!lines.contains { $0.contains("npm") })
    }

    @Test func theFirstStartOffersARunInEveryMode() throws {
        for mode in [Mode.acceptAll, .ask, .blockAll] {
            let lines = CLI.nextLines(mode: mode, config: try BlackiceConfig(text: "mode = '\(mode.rawValue)'\n"), daemonRunning: true)
            #expect(lines.contains("  blackice run --log -- claude see what one command, and all it starts, connects to"))
            #expect(lines.last == "  Docs: https://blackice-macos.vercel.app/docs")
        }
        // After an agent's setup, with the agent's own command, and the rows still line up.
        let opencode = CLI.nextLines(mode: .ask, config: try BlackiceConfig(text: "mode = 'ask'\n"), daemonRunning: true,
                                     example: "opencode")
        #expect(opencode.contains("  blackice status                what blackice is doing"))
        #expect(opencode.contains("  blackice run --log -- opencode see what one command, and all it starts, connects to"))
    }
}

/// A temporary home for the log.
private func temporaryHome() throws -> URL {
    let url = FileManager.default.temporaryDirectory.appendingPathComponent("blackice-run-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
}

// The command itself, run for real. In InterruptsTests, which runs one test at a time: execute
// catches the signals (Interrupts), whose state those tests check, and the two must not overlap.
extension InterruptsTests {
    @Test func aRunsCommandRunsOnlyOnceTheRunIsOnAndItsRecordsAreLogged() throws {
        let home = try temporaryHome()
        defer { try? FileManager.default.removeItem(at: home) }
        let marker = home.appendingPathComponent("ran")
        let state = ChannelState()
        let channel = RunChannel(start: { request in
            let pid = request.pid ?? 0
            state.set(name: request.name, log: request.log)
            // Still suspended, and blackice's own child.
            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.size)
            if proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size {
                state.set(stopped: info.pbi_status == UInt32(SSTOP), parent: Int32(bitPattern: info.pbi_ppid))
            }
            state.set(markerBefore: FileManager.default.fileExists(atPath: marker.path))
            return RunReply(status: .ok, reason: "started", scope: 7)
        }, read: { scope, after in
            guard scope == 7, after == 0 else { return RunReply(status: .ok, reason: "read", scope: scope) }
            return RunReply(status: .ok, reason: "read", scope: scope, records: [record(1), record(2, host: "b.example")])
        }, end: { state.set(ended: $0) })
        var errors: [String] = []
        let status = RunCommand.execute(["/bin/sh", "-c", "touch '\(marker.path)'; exit 3"], mode: .acceptAll, channel: channel,
                                        home: home, output: SystemOutput(stdout: { _ in }, stderr: { errors.append($0) }))
        #expect(status == 3)
        #expect(state.stopped && state.parent == getpid() && !state.markerBefore && state.ended == 7)
        #expect(FileManager.default.fileExists(atPath: marker.path))
        #expect(errors.first?.hasPrefix("blackice: logging what sh, and every program it starts, connects to") == true)
        #expect(errors.contains("blackice: sh exited with status 3: 2 connections to 2 hosts"))
        let folder = RunLogFile.folder(home: home)
        let files = try FileManager.default.contentsOfDirectory(atPath: folder.path)
        #expect(files.count == 1 && files.first?.hasSuffix("-sh.jsonl") == true)
        // The run carries the command's name and the log's file name, for status and the menu.
        #expect(state.name == "sh" && state.log == files.first)
        let text = try String(contentsOf: folder.appendingPathComponent(files[0]), encoding: .utf8)
        let lines = text.split(separator: "\n")
        #expect(lines.count == 2)
        let first = try #require(JSONSerialization.jsonObject(with: Data(lines[0].utf8)) as? [String: Any])
        #expect(first["host"] as? String == "example.com" && first["ts"] as? String != nil && first["seq"] as? Int == 1)
        var info = stat()
        #expect(stat(folder.appendingPathComponent(files[0]).path, &info) == 0 && info.st_mode & 0o777 == 0o600)
    }

    @Test func aRefusedRunRunsNothingAtAll() throws {
        let home = try temporaryHome()
        defer { try? FileManager.default.removeItem(at: home) }
        let marker = home.appendingPathComponent("ran")
        let channel = RunChannel(start: { _ in .refused("too_many_runs", "8 runs are on already") },
                                 read: { _, _ in RunReply(status: .ok, reason: "read") }, end: { _ in })
        var errors: [String] = []
        let status = RunCommand.execute(["/bin/sh", "-c", "touch '\(marker.path)'"], mode: .ask, channel: channel, home: home,
                                        output: SystemOutput(stdout: { _ in }, stderr: { errors.append($0) }))
        #expect(status == ExitCode.unavailable)
        #expect(!FileManager.default.fileExists(atPath: marker.path))
        // The filter answered, so the line does not ask whether blackice is on.
        #expect(errors == ["blackice run: the filter refused the run (8 runs are on already), so /bin/sh did not run."])
        #expect((try? FileManager.default.contentsOfDirectory(atPath: RunLogFile.folder(home: home).path))?.isEmpty == true)
    }

    @Test func aRunsMissingProgramSaysSo() throws {
        let home = try temporaryHome()
        defer { try? FileManager.default.removeItem(at: home) }
        let channel = RunChannel(start: { _ in RunReply(status: .ok, reason: "started", scope: 1) },
                                 read: { _, _ in RunReply(status: .ok, reason: "read") }, end: { _ in })
        var errors: [String] = []
        let status = RunCommand.execute(["blackice-no-such-program-\(UUID().uuidString)"], mode: .ask, channel: channel,
                                        home: home, output: SystemOutput(stdout: { _ in }, stderr: { errors.append($0) }))
        #expect(status == 127)
        #expect(errors.first?.contains("cannot run blackice-no-such-program") == true)
    }
}

/// What the fake channel saw, from whichever thread.
private final class ChannelState: @unchecked Sendable {
    private let lock = NSLock()
    private var _stopped = false
    private var _parent: Int32 = 0
    private var _markerBefore = true
    private var _ended: UInt64?
    private var _name: String?
    private var _log: String?

    func set(stopped: Bool, parent: Int32) { lock.lock(); _stopped = stopped; _parent = parent; lock.unlock() }
    func set(name: String?, log: String?) { lock.lock(); _name = name; _log = log; lock.unlock() }
    var name: String? { lock.lock(); defer { lock.unlock() }; return _name }
    var log: String? { lock.lock(); defer { lock.unlock() }; return _log }
    func set(markerBefore: Bool) { lock.lock(); _markerBefore = markerBefore; lock.unlock() }
    func set(ended: UInt64) { lock.lock(); _ended = ended; lock.unlock() }
    var stopped: Bool { lock.lock(); defer { lock.unlock() }; return _stopped }
    var parent: Int32 { lock.lock(); defer { lock.unlock() }; return _parent }
    var markerBefore: Bool { lock.lock(); defer { lock.unlock() }; return _markerBefore }
    var ended: UInt64? { lock.lock(); defer { lock.unlock() }; return _ended }
}
