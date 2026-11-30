import Foundation
import Testing
@testable import BlackiceCore

// The UDP destinations a run let through on a host's name, kept for the next run (VerifiedFlows).
// Rule lines: 3 lets the VPN client reach *.vpn.example.com, 8 lets ssh reach a range and a name,
// 12 lets the tunnel reach anything.
private let rules = """
mode = "block-all"

[[allow]]
app = "com.example.vpn"
team = "ABCDE12345"
hosts = ["*.vpn.example.com"]

[[allow]]
app = "com.apple.ssh"
hosts = ["100.64.0.0/10", "*.ts.net"]

[[allow]]
app = "com.example.tunnel"
team = "ABCDE12345"
hosts = ["*"]

"""

private func snapshot(_ mode: Mode) throws -> ProviderConfiguration {
    try ProviderConfiguration(generation: 7, mode: mode, configText: rules)
}

private func signed(_ id: String, _ team: String?) -> IdentityResolution {
    .verified(SigningIdentity(signingID: id, teamID: team))
}

private let vpn = signed("com.example.vpn", "ABCDE12345")
private let ssh = signed("com.apple.ssh", nil)
private let tunnel = signed("com.example.tunnel", "ABCDE12345")
private let probe = signed("com.valentorassa.blackice.probe", "ABCDE12345")
private let endpoint = "edge.vpn.example.com"
private let there = "203.0.113.7"

private func flow(_ identity: IdentityResolution, host: String? = endpoint, address: String? = there, port: UInt16? = 443,
                  tcp: Bool = false, direction: FlowDirection = .outbound, names: Set<String> = []) -> FlowFacts {
    FlowFacts(direction: direction, identity: identity, internetSocket: true, tcp: tcp, hostname: host, port: port,
              remoteAddress: address.flatMap(IPAddress.init), dnsNames: names)
}

private func destination(_ host: String, _ address: String, _ port: UInt16 = 443) -> VerifiedFlows.Destination {
    VerifiedFlows.Destination(host: host, address: IPAddress(address)!, port: port)
}

private func app(_ identity: IdentityResolution) -> AppIdentity { identity.appIdentity! }

/// No lookup has answered: a host whose address no DNS answer gave waits for one.
private var unresolved: PolicyContext { PolicyContext(approved: { _, _ in false }, address: { _, _ in .unknown }) }

/// An audit token as a flow carries it: the PID is its sixth word.
private func token(pid: Int32) -> Data {
    var token = audit_token_t()
    token.val.5 = UInt32(bitPattern: pid)
    return withUnsafeBytes(of: &token) { Data($0) }
}

struct VerifiedFlowsTests {
    /// A socket open before the filter started is held by a process that ran then. A program
    /// started since, in the 120 s the last run's destinations name flows, is looked up as ever.
    @Test func onlyAProcessThatRanBeforeTheStartHoldsASocketOpenBeforeIt() {
        // The filter started at 1000. 40 ran since 900, 41 started at the same second after it, 42 later.
        let starts: [Int32: (UInt64, UInt64)] = [40: (900, 0), 41: (1000, 500_000), 42: (1060, 0), 43: (999, 999_999)]
        let table = ProcessTable(entry: { pid in
            starts[pid].map { ProcessEntry(key: ProcessKey(pid: pid, seconds: $0.0, microseconds: $0.1), parent: 1) }
        }, allPIDs: { Array(starts.keys) })
        let held = { (pid: Int32) in VerifiedFlows.heldBefore(1000.25, auditToken: token(pid: pid), table: table) }
        #expect(held(40) && held(43))
        #expect(!held(41) && !held(42))
        // A process that has exited, a flow with no process and a token that is not one name none.
        #expect(!held(77))
        #expect(!VerifiedFlows.heldBefore(1000.25, auditToken: nil, table: table))
        #expect(!VerifiedFlows.heldBefore(1000.25, auditToken: token(pid: 0), table: table))
        #expect(!VerifiedFlows.heldBefore(1000.25, auditToken: Data([1, 2, 3]), table: table))
        // This test's own process started before now, and not before 1970.
        let own = getpid()
        #expect(VerifiedFlows.heldBefore(Date().timeIntervalSince1970, auditToken: token(pid: own), table: .live))
        #expect(!VerifiedFlows.heldBefore(0, auditToken: token(pid: own), table: .live))
    }

    // 10 November 2026: an upgrade paused the AWS VPN Client's flow for a lookup that had to go
    // through that flow's own tunnel; 30 s later it was dropped, and DNS went with the tunnel.
    @Test func aRestartedFilterDoesNotLookUpWhatTheLastRunChecked() throws {
        let ask = try snapshot(.ask)
        // The last run: the VPN client's UDP flow, let through by rule 3 once the address checked out.
        let checked = PolicyContext(approved: { _, _ in false }, address: { _, _ in .match })
        let first = FilterPolicy.decide(flow(vpn), snapshot: ask, context: checked)
        #expect(first == .allow(reason: "rule_line_3"))
        var lastRun = VerifiedFlows()
        let kept = try #require(FilterPolicy.verified(flow(vpn), first, snapshot: ask))
        lastRun.record(app: kept.app, kept.destination, timeOfDay: 1000)
        // The next run reads what it saved.
        let file = try #require(lastRun.saved())
        let restored = try #require(VerifiedFlows(saved: file, timeOfDay: 1500))
        // Without it, the same flow waits for a lookup, which for a VPN's own flow never answers.
        #expect(FilterPolicy.decide(flow(vpn), snapshot: ask, context: unresolved) == .resolveHost(endpoint))
        // With it, the flow carries the name the last run checked, and passes with no lookup.
        let names = restored.names(app: app(vpn), address: IPAddress(there)!, port: 443)
        #expect(names == [endpoint])
        #expect(FilterPolicy.decide(flow(vpn, names: names), snapshot: ask, context: unresolved) == .allow(reason: "rule_line_3"))
        // A socket connected with no host name is named the same way.
        #expect(FilterPolicy.decide(flow(vpn, host: nil, names: names), snapshot: ask, context: unresolved)
                == .allow(reason: "rule_line_3;dns_name"))
        // The rule still decides: another host for the same address is looked up, and so is this
        // host at another address or port, or for another app.
        #expect(FilterPolicy.decide(flow(vpn, host: "other.vpn.example.com", names: names), snapshot: ask, context: unresolved)
                == .resolveHost("other.vpn.example.com"))
        #expect(restored.names(app: app(vpn), address: IPAddress("203.0.113.8")!, port: 443).isEmpty)
        #expect(restored.names(app: app(vpn), address: IPAddress(there)!, port: 1194).isEmpty)
        #expect(restored.names(app: app(probe), address: IPAddress(there)!, port: 443).isEmpty)
        // A name the rules no longer cover gets the flow nothing: ask mode asks about it.
        let other = FilterPolicy.decide(flow(probe, names: names), snapshot: ask, context: unresolved)
        #expect(other == .ask(reason: "no_rule", addressMatches: true))
    }

    // A flow that passes on a name the last run supplied was not checked by this run: its
    // destination keeps the date of the check, so the 30 days are not renewed by each restart.
    @Test func aRestoredNameKeepsTheDateOfItsCheck() throws {
        let ask = try snapshot(.ask)
        let day = 86_400.0
        var run = VerifiedFlows()
        run.record(app: app(vpn), destination(endpoint, there), timeOfDay: 0)
        // Restarts on days 10, 20 and 29, the app sending within the window each time, and no
        // lookup or DNS answer in between.
        for restart in [10.0, 20.0, 29.0] {
            let file = try #require(run.saved())
            let restored = try #require(VerifiedFlows(saved: file, timeOfDay: restart * day))
            let facts = restored.facts(app: app(vpn), address: IPAddress(there)!, port: 443, names: [], aliases: [])
            #expect(facts.names == [endpoint] && facts.restored == [endpoint: 0])
            let resumed = FlowFacts(direction: .outbound, identity: vpn, internetSocket: true, tcp: false, hostname: endpoint,
                                    port: 443, remoteAddress: IPAddress(there), dnsNames: facts.names, dnsAliases: facts.aliases,
                                    restored: facts.restored)
            let verdict = FilterPolicy.decide(resumed, snapshot: ask, context: unresolved)
            #expect(verdict == .allow(reason: "rule_line_3"))
            let kept = try #require(FilterPolicy.verified(resumed, verdict, snapshot: ask))
            #expect(kept.checkedAt == 0)
            run = VerifiedFlows()
            run.carry(app: kept.app, kept.destination, checkedAt: kept.checkedAt ?? -1, timeOfDay: restart * day)
            #expect(run.checked(app: app(vpn), address: IPAddress(there)!, port: 443) == [endpoint: 0])
        }
        // 31 days after the check it is not read back, whatever restarts came between.
        let lastFile = try #require(run.saved())
        let late = try #require(VerifiedFlows(saved: lastFile, timeOfDay: 31 * day))
        #expect(late.count == 0)
        // A flow this run checked itself is dated now, and a carried date never replaces that.
        let fresh = try #require(FilterPolicy.verified(flow(vpn), .allow(reason: "rule_line_3"), snapshot: ask))
        #expect(fresh.checkedAt == nil)
        var both = VerifiedFlows()
        both.record(app: fresh.app, fresh.destination, timeOfDay: 29 * day)
        both.carry(app: fresh.app, fresh.destination, checkedAt: 0, timeOfDay: 29 * day)
        #expect(both.checked(app: app(vpn), address: IPAddress(there)!, port: 443) == [endpoint: 29 * day])
        // The other way round, the check replaces the carried date.
        var carried = VerifiedFlows()
        carried.carry(app: fresh.app, fresh.destination, checkedAt: 0, timeOfDay: 29 * day)
        carried.record(app: fresh.app, fresh.destination, timeOfDay: 29 * day)
        #expect(carried.checked(app: app(vpn), address: IPAddress(there)!, port: 443) == [endpoint: 29 * day])
    }

    // With no room, the destination used longest ago goes, not the one checked longest ago: the
    // tunnel that is open now was checked first of all, and must be the last to go.
    @Test func aDestinationInUseOutlastsOnesCheckedLaterAndNotUsed() throws {
        let day = 86_400.0
        func other(_ index: Int) -> VerifiedFlows.Destination { destination(endpoint, "203.0.113.\(index + 100)") }
        // The last run: the tunnel, checked on day 0, and 15 more destinations on days 1 to 15.
        var lastRun = VerifiedFlows()
        lastRun.record(app: app(vpn), destination(endpoint, there), timeOfDay: 0)
        for index in 1..<VerifiedFlows.limitPerApp { lastRun.record(app: app(vpn), other(index), timeOfDay: Double(index) * day) }
        let file = try #require(lastRun.saved())
        let restored = try #require(VerifiedFlows(saved: file, timeOfDay: 20 * day))
        #expect(restored.count == VerifiedFlows.limitPerApp)
        // This run, day 20: the tunnel's socket passes on its restored name, and one new flow is checked.
        var thisRun = VerifiedFlows()
        thisRun.carry(app: app(vpn), destination(endpoint, there), checkedAt: 0, timeOfDay: 20 * day)
        thisRun.record(app: app(vpn), other(50), timeOfDay: 20 * day)
        // What a save inside the window writes: the last run's with this run's on top.
        var merged = restored
        merged.merge(thisRun)
        #expect(merged.count == VerifiedFlows.limitPerApp)
        #expect(merged.checked(app: app(vpn), address: IPAddress(there)!, port: 443) == [endpoint: 0])
        #expect(merged.names(app: app(vpn), address: other(50).address, port: 443) == [endpoint])
        // The one that went is the last run's that was used longest ago and not since.
        #expect(merged.names(app: app(vpn), address: other(1).address, port: 443).isEmpty)
        #expect(merged.names(app: app(vpn), address: other(2).address, port: 443) == [endpoint])
        // The next run reads the tunnel back, with the date of its check.
        let saved = try #require(merged.saved())
        let next = try #require(VerifiedFlows(saved: saved, timeOfDay: 21 * day))
        #expect(next.checked(app: app(vpn), address: IPAddress(there)!, port: 443) == [endpoint: 0])
        // Inside one run too: carried into a full table, the tunnel stays over later checks.
        var full = VerifiedFlows()
        for index in 0..<VerifiedFlows.limitPerApp { full.record(app: app(vpn), other(index), timeOfDay: 19 * day + Double(index)) }
        full.carry(app: app(vpn), destination(endpoint, there), checkedAt: 0, timeOfDay: 20 * day)
        full.record(app: app(vpn), other(60), timeOfDay: 20 * day + 1)
        full.record(app: app(vpn), other(61), timeOfDay: 20 * day + 2)
        #expect(full.count == VerifiedFlows.limitPerApp)
        #expect(full.checked(app: app(vpn), address: IPAddress(there)!, port: 443) == [endpoint: 0])
        // The same with a restart half an hour after the last run's flows, as an upgrade is: the
        // last run carried the tunnel at 5 s and checked 15 others up to 510 s; this run starts at
        // 1800 s, carries the tunnel and checks one more.
        var before = VerifiedFlows()
        before.carry(app: app(vpn), destination(endpoint, there), checkedAt: -5 * day, timeOfDay: 5)
        for index in 1..<VerifiedFlows.limitPerApp { before.record(app: app(vpn), other(index), timeOfDay: 60 + Double(index) * 30) }
        let soonFile = try #require(before.saved())
        var soon = try #require(VerifiedFlows(saved: soonFile, timeOfDay: 1800))
        var after = VerifiedFlows()
        after.carry(app: app(vpn), destination(endpoint, there), checkedAt: -5 * day, timeOfDay: 1805)
        after.record(app: app(vpn), other(70), timeOfDay: 1810)
        soon.merge(after)
        #expect(soon.count == VerifiedFlows.limitPerApp)
        #expect(soon.checked(app: app(vpn), address: IPAddress(there)!, port: 443) == [endpoint: -5 * day])
        #expect(soon.names(app: app(vpn), address: other(1).address, port: 443).isEmpty)
        // And inside one run: a tunnel dialled again every 10 s is used now, not when it first was.
        var dialled = VerifiedFlows()
        dialled.record(app: app(vpn), destination(endpoint, there), timeOfDay: 0)
        for index in 1..<VerifiedFlows.limitPerApp { dialled.record(app: app(vpn), other(index), timeOfDay: Double(index)) }
        for second in stride(from: 10.0, through: 3000, by: 10) { dialled.record(app: app(vpn), destination(endpoint, there), timeOfDay: second) }
        dialled.record(app: app(vpn), other(80), timeOfDay: 3200)
        #expect(dialled.names(app: app(vpn), address: IPAddress(there)!, port: 443) == [endpoint])
        #expect(dialled.names(app: app(vpn), address: other(1).address, port: 443).isEmpty)
        // A use is saved, and one dated after now reads back as now.
        let ahead = try #require(VerifiedFlows(saved: saved, timeOfDay: 16 * day))
        #expect(ahead.checked(app: app(vpn), address: IPAddress(there)!, port: 443) == [endpoint: 0])
        #expect(ahead.names(app: app(vpn), address: other(50).address, port: 443).isEmpty)
    }

    // macOS does not give a new filter every socket open before it: a run in which the VPN's tunnel
    // passed no flow saved only its own destinations, and the restart after it paused the tunnel
    // for a lookup that went into it. The last run's are saved for as long as the run lasts.
    @Test func aRunThatSawNoFlowOfTheTunnelStillSavesIt() throws {
        let day = 86_400.0
        var first = VerifiedFlows()
        first.record(app: app(vpn), destination(endpoint, there), timeOfDay: 0)
        let firstFile = try #require(first.saved())
        let lastRun = try #require(VerifiedFlows(saved: firstFile, timeOfDay: 10))
        // The next run lets another app's flow through, long after its first 120 s.
        var thisRun = VerifiedFlows()
        thisRun.record(app: app(ssh), destination("host.ts.net", "100.66.32.75", 22), timeOfDay: day)
        let saved = VerifiedFlows.toSave(lastRun: lastRun, thisRun: thisRun, timeOfDay: day)
        #expect(saved.count == 2)
        let file = try #require(saved.saved())
        let next = try #require(VerifiedFlows(saved: file, timeOfDay: day + 60))
        #expect(next.checked(app: app(vpn), address: IPAddress(there)!, port: 443) == [endpoint: 0])
        #expect(next.names(app: app(ssh), address: IPAddress("100.66.32.75")!, port: 22) == ["host.ts.net"])
        // A run that saw nothing new at all saves the last run's as they were.
        #expect(VerifiedFlows.toSave(lastRun: lastRun, thisRun: VerifiedFlows(), timeOfDay: day).saved() == lastRun.saved())
        // This run's times win, as in a merge.
        var carried = VerifiedFlows()
        carried.carry(app: app(vpn), destination(endpoint, there), checkedAt: 0, timeOfDay: 2 * day)
        let both = VerifiedFlows.toSave(lastRun: lastRun, thisRun: carried, timeOfDay: 2 * day)
        #expect(both.count == 1 && both.checked(app: app(vpn), address: IPAddress(there)!, port: 443) == [endpoint: 0])
        // Kept for no more than 30 days after their check: past that they are not saved again.
        let late = VerifiedFlows.toSave(lastRun: lastRun, thisRun: thisRun, timeOfDay: VerifiedFlows.maximumAge + 1)
        #expect(late.count == 1 && late.names(app: app(vpn), address: IPAddress(there)!, port: 443).isEmpty)
        #expect(late.names(app: app(ssh), address: IPAddress("100.66.32.75")!, port: 22) == ["host.ts.net"])
        #expect(VerifiedFlows.toSave(lastRun: lastRun, thisRun: VerifiedFlows(), timeOfDay: VerifiedFlows.maximumAge).count == 1)
    }

    // A restored host must not take the name away from a flow that DNS answers of this run name:
    // a flow with no host name is decided on exactly one name.
    @Test func aRestoredHostDoesNotUnnameAFlowThatDNSNames() throws {
        let ask = try snapshot(.ask)
        var lastRun = VerifiedFlows()
        lastRun.record(app: app(vpn), destination(endpoint, there), timeOfDay: 1000)
        let other = "cdn.vpn.example.com"
        func facts(names: Set<String>, aliases: Set<String> = [], host: String?) -> FlowFacts {
            let added = lastRun.facts(app: app(vpn), address: IPAddress(there)!, port: 443, names: names, aliases: aliases)
            return FlowFacts(direction: .outbound, identity: vpn, internetSocket: true, tcp: false, hostname: host, port: 443,
                             remoteAddress: IPAddress(there), dnsNames: added.names, dnsAliases: added.aliases, restored: added.restored)
        }
        // DNS gave the address another name in this run: a flow with no host name is decided on
        // that one, as before, and the restored host only passes the check for a flow that names it.
        let nameless = facts(names: [other], host: nil)
        #expect(nameless.dnsNames == [other] && nameless.dnsAliases == [endpoint] && nameless.restored == [endpoint: 1000])
        #expect(FilterPolicy.decide(nameless, snapshot: ask, context: unresolved) == .allow(reason: "rule_line_3;dns_name"))
        #expect(FilterPolicy.verified(nameless, .allow(reason: "rule_line_3;dns_name"), snapshot: ask)?.checkedAt == nil)
        let named = facts(names: [other], host: endpoint)
        #expect(FilterPolicy.decide(named, snapshot: ask, context: unresolved) == .allow(reason: "rule_line_3"))
        #expect(FilterPolicy.verified(named, .allow(reason: "rule_line_3"), snapshot: ask)?.checkedAt == 1000)
        // DNS gave it no name: the restored host names the flow.
        let alone = facts(names: [], host: nil)
        #expect(alone.dnsNames == [endpoint] && alone.dnsAliases.isEmpty)
        #expect(FilterPolicy.decide(alone, snapshot: ask, context: unresolved) == .allow(reason: "rule_line_3;dns_name"))
        // DNS gave the same host, as a name or as an alias: nothing is restored, and the flow
        // counts as checked by this run.
        #expect(facts(names: [endpoint], host: endpoint).restored.isEmpty)
        let aliased = facts(names: [other], aliases: [endpoint], host: endpoint)
        #expect(aliased.restored.isEmpty && aliased.dnsAliases == [endpoint])
        // Another app, address or port gets nothing.
        let none = lastRun.facts(app: app(probe), address: IPAddress(there)!, port: 443, names: [other], aliases: [])
        #expect(none.names == [other] && none.aliases.isEmpty && none.restored.isEmpty)
    }

    @Test func onlyAUDPFlowLetThroughOnACheckedNameIsKept() throws {
        let ask = try snapshot(.ask), block = try snapshot(.blockAll), all = try snapshot(.acceptAll)
        let kept = FilterPolicy.verified(flow(vpn), .allow(reason: "rule_line_3"), snapshot: ask)
        #expect(kept?.app == app(vpn) && kept?.destination == destination(endpoint, there))
        #expect(FilterPolicy.verified(flow(vpn), .allow(reason: "rule_line_3"), snapshot: block) != nil)
        // The name a DNS answer gave the address, for a flow with no host name.
        #expect(FilterPolicy.verified(flow(vpn, host: nil, names: [endpoint]), .allow(reason: "rule_line_3;dns_name"), snapshot: ask)?
            .destination == destination(endpoint, there))
        // An approval, at once or once the agent answered.
        #expect(FilterPolicy.verified(flow(probe), .allow(reason: "approval"), snapshot: ask) != nil)
        #expect(FilterPolicy.verified(flow(probe), .allow(reason: "approved"), snapshot: ask) != nil)
        // Not kept: TCP, a drop, accept-all, an inbound flow, a flow with no port or no address.
        #expect(FilterPolicy.verified(flow(vpn, tcp: true), .allow(reason: "rule_line_3"), snapshot: ask) == nil)
        #expect(FilterPolicy.verified(flow(vpn), .drop(reason: "address_mismatch"), snapshot: ask) == nil)
        #expect(FilterPolicy.verified(flow(vpn), .allow(reason: "accept_all"), snapshot: all) == nil)
        #expect(FilterPolicy.verified(flow(vpn), .allow(reason: "rule_line_3"), snapshot: all) == nil)
        #expect(FilterPolicy.verified(flow(vpn), .allow(reason: "rule_line_3"), snapshot: nil) == nil)
        #expect(FilterPolicy.verified(flow(vpn, direction: .inbound), .allow(reason: "inbound_not_filtered"), snapshot: ask) == nil)
        #expect(FilterPolicy.verified(flow(vpn, port: nil), .allow(reason: "rule_line_3"), snapshot: ask) == nil)
        #expect(FilterPolicy.verified(flow(vpn, address: nil), .allow(reason: "rule_line_3"), snapshot: ask) == nil)
        // Not kept: no name at all, several names, loopback, an address asked about by itself.
        #expect(FilterPolicy.verified(flow(vpn, host: nil), .allow(reason: "approval;address"), snapshot: ask) == nil)
        #expect(FilterPolicy.verified(flow(vpn, host: nil, names: ["a.example.com", "b.example.com"]),
                                      .allow(reason: "approved"), snapshot: ask) == nil)
        #expect(FilterPolicy.verified(flow(vpn, address: "127.0.0.1"), .allow(reason: "loopback"), snapshot: ask) == nil)
        // Not kept: a link-local address, with or without its interface. A saved one has none,
        // and such an entry in a file is left out.
        #expect(FilterPolicy.verified(flow(vpn, address: "fe80::1"), .allow(reason: "rule_line_3"), snapshot: ask) == nil)
        #expect(FilterPolicy.verified(flow(vpn, address: "fe80::1%1"), .allow(reason: "rule_line_3"), snapshot: ask) == nil)
        // Not kept: a flow that a `*` rule or an address rule covers, whose name nothing checked.
        #expect(FilterPolicy.verified(flow(tunnel), .allow(reason: "rule_line_12"), snapshot: ask) == nil)
        #expect(FilterPolicy.verified(flow(ssh, host: "host.ts.net", address: "100.66.32.75", port: 22),
                                      .allow(reason: "rule_line_8;address"), snapshot: ask) == nil)
        #expect(FilterPolicy.verified(flow(ssh, host: "host.ts.net", address: "100.66.32.75", port: 22),
                                      .allow(reason: "rule_line_8"), snapshot: ask) == nil)
        // A name of the same rule at an address outside its ranges was checked, and is kept.
        #expect(FilterPolicy.verified(flow(ssh, host: "host.ts.net", address: there, port: 22),
                                      .allow(reason: "rule_line_8"), snapshot: ask) != nil)
    }

    @Test func keepsTheLatestOfEachAppAndStaysBounded() {
        var flows = VerifiedFlows()
        #expect(flows.count == 0 && flows.revision == 0)
        for index in 0..<VerifiedFlows.limitPerApp {
            flows.record(app: app(vpn), destination(endpoint, "203.0.113.\(index + 1)"), timeOfDay: Double(index))
        }
        #expect(flows.count == VerifiedFlows.limitPerApp && flows.revision == VerifiedFlows.limitPerApp)
        // One more takes the place of the one let through longest ago.
        flows.record(app: app(vpn), destination(endpoint, "203.0.113.200"), timeOfDay: 100)
        #expect(flows.count == VerifiedFlows.limitPerApp)
        #expect(flows.names(app: app(vpn), address: IPAddress("203.0.113.1")!, port: 443).isEmpty)
        #expect(flows.names(app: app(vpn), address: IPAddress("203.0.113.2")!, port: 443) == [endpoint])
        #expect(flows.names(app: app(vpn), address: IPAddress("203.0.113.200")!, port: 443) == [endpoint])
        // The same destination at the same time is nothing new to save. At a later time it is,
        // and so it is with the clock set back: a time written while the clock was ahead does not
        // stay ahead.
        let revision = flows.revision
        flows.record(app: app(vpn), destination(endpoint, "203.0.113.200"), timeOfDay: 100)
        #expect(flows.revision == revision && flows.count == VerifiedFlows.limitPerApp)
        flows.record(app: app(vpn), destination(endpoint, "203.0.113.200"), timeOfDay: 3700)
        #expect(flows.revision == revision + 1)
        flows.record(app: app(vpn), destination(endpoint, "203.0.113.200"), timeOfDay: 50)
        #expect(flows.revision == revision + 2)
        #expect(flows.checked(app: app(vpn), address: IPAddress("203.0.113.200")!, port: 443) == [endpoint: 50])
        // Two hosts at one address and port are both that destination's names; another app has none.
        flows.record(app: app(vpn), destination("b.vpn.example.com", "203.0.113.200"), timeOfDay: 4000)
        #expect(flows.names(app: app(vpn), address: IPAddress("203.0.113.200")!, port: 443) == [endpoint, "b.vpn.example.com"])
        #expect(flows.names(app: app(probe), address: IPAddress("203.0.113.200")!, port: 443).isEmpty)
        // An IPv4-mapped address is the same address.
        #expect(flows.names(app: app(vpn), address: IPAddress("::ffff:203.0.113.200")!, port: 443).count == 2)

        // One app more than the limit: the app whose latest is oldest goes.
        var many = VerifiedFlows()
        for index in 0..<VerifiedFlows.appLimit {
            many.record(app: .signed(SigningIdentity(signingID: "com.example.app\(index)", teamID: "ABCDE12345")),
                        destination(endpoint, there), timeOfDay: Double(index + 10))
        }
        many.record(app: app(vpn), destination(endpoint, there), timeOfDay: 5000)
        #expect(many.count == VerifiedFlows.appLimit)
        let first = AppIdentity.signed(SigningIdentity(signingID: "com.example.app0", teamID: "ABCDE12345"))
        let second = AppIdentity.signed(SigningIdentity(signingID: "com.example.app1", teamID: "ABCDE12345"))
        #expect(many.names(app: first, address: IPAddress(there)!, port: 443).isEmpty)
        #expect(many.names(app: second, address: IPAddress(there)!, port: 443) == [endpoint])
        #expect(many.names(app: app(vpn), address: IPAddress(there)!, port: 443) == [endpoint])
    }

    @Test func savesAndReadsBack() throws {
        var flows = VerifiedFlows()
        flows.record(app: app(vpn), destination(endpoint, there), timeOfDay: 1000)
        flows.record(app: app(vpn), destination(endpoint, "2001:db8::7", 1194), timeOfDay: 2000)
        flows.record(app: .cdhash(testCDHash), destination("time.example.org", "198.51.100.4", 123), timeOfDay: 3000)
        let data = try #require(flows.saved())
        let restored = try #require(VerifiedFlows(saved: data, timeOfDay: 4000))
        #expect(restored.count == 3 && restored.revision == 0)
        #expect(restored.names(app: app(vpn), address: IPAddress(there)!, port: 443) == [endpoint])
        #expect(restored.names(app: app(vpn), address: IPAddress("2001:db8::7")!, port: 1194) == [endpoint])
        #expect(restored.names(app: .cdhash(testCDHash), address: IPAddress("198.51.100.4")!, port: 123) == ["time.example.org"])
        // Saved again, it is the same file.
        #expect(restored.saved() == data)
        // A destination older than 30 days is not read back, nor one dated after now.
        let later = try #require(VerifiedFlows(saved: data, timeOfDay: 1000 + VerifiedFlows.maximumAge + 1))
        #expect(later.count == 2 && later.names(app: app(vpn), address: IPAddress(there)!, port: 443).isEmpty)
        let earlier = try #require(VerifiedFlows(saved: data, timeOfDay: 2500))
        #expect(earlier.count == 2 && earlier.names(app: .cdhash(testCDHash), address: IPAddress("198.51.100.4")!, port: 123).isEmpty)
        // What a merge adds: this run's own, and the last run's that it has not seen again.
        var thisRun = VerifiedFlows()
        thisRun.record(app: app(vpn), destination(endpoint, there), timeOfDay: 5000)
        var merged = restored
        merged.merge(thisRun)
        #expect(merged.count == 3)
        let both = try #require(merged.saved())
        let again = try #require(VerifiedFlows(saved: both, timeOfDay: 5000 + VerifiedFlows.maximumAge - 1000))
        #expect(again.count == 1 && again.names(app: app(vpn), address: IPAddress(there)!, port: 443) == [endpoint])
    }

    @Test func refusesAFileItDidNotWrite() throws {
        func file(_ flows: String, version: Int = 1) -> Data {
            Data(#"{"flows":[\#(flows)],"version":\#(version)}"#.utf8)
        }
        let good = #"{"app":{"signing_id":"com.example.vpn","team_id":"ABCDE12345"},"at":1000,"host":"edge.vpn.example.com","ip":"203.0.113.7","port":443,"used":1500}"#
        #expect(VerifiedFlows(saved: file(good), timeOfDay: 2000)?.count == 1)
        // A file with no time of use counts the time of the check.
        let unused = good.replacingOccurrences(of: ",\"used\":1500", with: "")
        #expect(VerifiedFlows(saved: file(unused), timeOfDay: 2000)?.checked(app: app(vpn), address: IPAddress(there)!, port: 443)
                == [endpoint: 1000])
        #expect(VerifiedFlows(saved: file(""), timeOfDay: 2000)?.count == 0)
        #expect(VerifiedFlows(saved: file(good, version: 2), timeOfDay: 2000) == nil)
        #expect(VerifiedFlows(saved: Data("not json".utf8), timeOfDay: 2000) == nil)
        #expect(VerifiedFlows.read(Data(#"{"flows":{},"version":1}"#.utf8), timeOfDay: 2000) == nil)
        // An entry that is not valid is left out and counted, and the others are read: a host that
        // is not normalized, an address written another way or with an interface, port 0, an app
        // with both forms or neither, and entries this build cannot decode at all. A check made
        // stricter in a later build must not lose every destination at the upgrade.
        let other = good.replacingOccurrences(of: "203.0.113.7", with: "198.51.100.4")
        let bad = [good.replacingOccurrences(of: "edge.vpn.example.com", with: "Edge.VPN.example.com"),
                   good.replacingOccurrences(of: "edge.vpn.example.com", with: "203.0.113.9"),
                   good.replacingOccurrences(of: "203.0.113.7", with: "203.000.113.7"),
                   good.replacingOccurrences(of: "203.0.113.7", with: "fe80::1%4"),
                   good.replacingOccurrences(of: "203.0.113.7", with: "fe80::1"),
                   good.replacingOccurrences(of: "\"port\":443", with: "\"port\":0"),
                   good.replacingOccurrences(of: "\"port\":443", with: "\"port\":70000"),
                   good.replacingOccurrences(of: "\"at\":1000", with: "\"at\":\"1000\""),
                   good.replacingOccurrences(of: "\"team_id\":\"ABCDE12345\"", with: "\"team_id\":\"ABCDE12345\",\"cdhash\":\"\(testCDHash)\""),
                   good.replacingOccurrences(of: "\"signing_id\":\"com.example.vpn\",", with: ""),
                   good.replacingOccurrences(of: "\"host\":\"edge.vpn.example.com\",", with: ""),
                   "null", "[]", "443"]
        for entry in bad {
            let read = VerifiedFlows.read(file(good + "," + entry + "," + other), timeOfDay: 2000)
            #expect(read?.skipped == 1 && read?.flows.count == 2, "\(entry)")
            #expect(read?.flows.names(app: app(vpn), address: IPAddress("198.51.100.4")!, port: 443) == [endpoint], "\(entry)")
        }
        let mixed = VerifiedFlows.read(file(([good] + bad + [other]).joined(separator: ",")), timeOfDay: 2000)
        #expect(mixed?.skipped == bad.count && mixed?.flows.count == 2)
        // One too old or dated after now is not read back, and is no entry left out.
        #expect(VerifiedFlows.read(file(good + "," + other), timeOfDay: 999)?.skipped == 0)
        // More entries than the limits allow.
        let entries = (0...(VerifiedFlows.limitPerApp * VerifiedFlows.appLimit)).map { _ in good }.joined(separator: ",")
        #expect(VerifiedFlows(saved: file(entries), timeOfDay: 2000) == nil)
    }
}
