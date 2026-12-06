import Foundation
import Testing
@testable import BlackiceCLI
@testable import BlackiceCore

// [[deny]] rules: the owner's lasting refusals, which beat the [[allow]] rules, the Apple services
// table and the approvals in ask and block-all, and never count in accept-all.
// Rule lines: 3 the agent's allow pattern, 8 the deny by name, 13 the deny by address, 17 the deny
// of every host, 21 the deny for uv's python by cdhash, 25 the deny for an Apple service, 29 the
// allow for that python's cdhash, which an interpreter sets aside.
private let python = "1d0c9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d"

private let denyRules = """
mode = "ask"

[[allow]]
app = "com.example.agent"
team = "ABCDE12345"
hosts = ["*.example.com", "api.example.net"]

[[deny]]
app = "com.example.agent"
team = "ABCDE12345"
hosts = ["telemetry.example.com", "*.ads.example.org"]

[[deny]]
app = "com.example.tunnel"
hosts = ["198.51.100.0/24", "2001:db8::/32"]

[[deny]]
app = "com.example.noisy"
hosts = ["*"]

[[deny]]
cdhash = "\(python)"
hosts = ["metrics.example.io"]

[[deny]]
app = "com.apple.timed"
hosts = ["time.apple.com"]

[[allow]]
cdhash = "\(python)"
hosts = ["oauth2.googleapis.com"]

"""

private func snapshot(_ mode: Mode, _ text: String = denyRules) throws -> ProviderConfiguration {
    try ProviderConfiguration(generation: 7, mode: mode, configText: text)
}

private func signed(_ id: String, _ team: String? = nil) -> IdentityResolution {
    .verified(SigningIdentity(signingID: id, teamID: team))
}

private let agent = signed("com.example.agent", "ABCDE12345")
private let tunnel = signed("com.example.tunnel")
private let noisy = signed("com.example.noisy")
private let timed = signed("com.apple.timed")
private let other = signed("com.example.other", "ABCDE12345")
private let pythonPath = "/Users/me/.local/share/uv/python/cpython-3.14.0-macos-aarch64-none/bin/python3.14"
private let flowAddress = "203.0.113.7"

private func flow(_ identity: IdentityResolution, _ host: String?, port: UInt16? = 443, tcp: Bool = true,
                  address: String? = flowAddress, dnsNames: Set<String> = [], path: String? = nil) -> FlowFacts {
    FlowFacts(direction: .outbound, identity: identity, internetSocket: true, tcp: tcp, hostname: host, port: port,
              remoteAddress: address.flatMap(IPAddress.init), dnsNames: dnsNames, executablePath: path)
}

/// Every host resolves to the flow's address; `approved` and `denied` name the pairs an answer covers.
private func context(approved: Set<ApprovalKey> = [], denied: Set<ApprovalKey> = []) -> PolicyContext {
    PolicyContext(approved: { approved.contains(ApprovalKey(identity: $0, host: $1)) }, address: { _, _ in .match },
                  denied: { denied.contains(ApprovalKey(identity: $0, host: $1)) })
}

private func decide(_ facts: FlowFacts, _ snapshot: ProviderConfiguration,
                    _ context: PolicyContext = context()) -> FlowVerdict {
    FilterPolicy.decide(facts, snapshot: snapshot, context: context)
}

private func hello(_ name: String, _ facts: FlowFacts, _ snapshot: ProviderConfiguration, ech: Bool = false,
                   _ context: PolicyContext = context()) -> FlowVerdict {
    FilterPolicy.decide(facts, serverName: .serverName(name, echPresent: ech), snapshot: snapshot, context: context)
}

private func configError(_ text: String) -> ConfigError? {
    do {
        _ = try BlackiceConfig(text: text)
        return nil
    } catch let error as ConfigError {
        return error
    } catch {
        return ConfigError(line: nil, "\(error)")
    }
}

struct DenyRuleConfigTests {
    @Test func aDenyRuleIsReadAsAnAllowRuleIs() throws {
        let config = try BlackiceConfig(text: denyRules)
        #expect(config.allow.count == 2 && config.deny.count == 5)
        #expect(config.deny.map(\.line) == [8, 13, 17, 21, 25])
        let agent = AppIdentity.signed(SigningIdentity(signingID: "com.example.agent", teamID: "ABCDE12345"))
        #expect(config.denyRule(for: agent, host: "telemetry.example.com")?.line == 8)
        #expect(config.denyRule(for: agent, host: "Telemetry.Example.COM.")?.line == 8)
        #expect(config.denyRule(for: agent, host: "a.ads.example.org")?.line == 8)
        // "*.ads.example.org" does not name ads.example.org itself, as in [[allow]].
        #expect(config.denyRule(for: agent, host: "ads.example.org") == nil)
        #expect(config.denyRule(for: agent, host: "api.example.com") == nil)
        // The code is the whole identity: another team, or none, is other code.
        #expect(config.denyRule(for: .signed(SigningIdentity(signingID: "com.example.agent", teamID: nil)),
                                host: "telemetry.example.com") == nil)
        let tunnel = AppIdentity.signed(SigningIdentity(signingID: "com.example.tunnel", teamID: nil))
        #expect(config.denyRule(for: tunnel, address: try #require(IPAddress("198.51.100.9")))?.line == 13)
        #expect(config.denyRule(for: tunnel, address: try #require(IPAddress("203.0.113.7"))) == nil)
        // A host that is an address written out is looked for among the address entries.
        #expect(config.denyRule(for: tunnel, host: "198.51.100.9")?.line == 13)
        #expect(config.denyRule(for: tunnel, host: "2001:db8::1")?.line == 13)
        #expect(config.denyRule(for: tunnel, host: "example.com") == nil)
        let noisy = AppIdentity.signed(SigningIdentity(signingID: "com.example.noisy", teamID: nil))
        #expect(config.anyHostDenyRule(for: noisy)?.line == 17)
        #expect(config.denyRule(for: noisy, host: "anything.example")?.line == 17)
        #expect(config.denyRule(for: noisy, address: try #require(IPAddress("192.0.2.1")))?.line == 17)
        #expect(config.anyHostDenyRule(for: agent) == nil)
        #expect(config.denyRule(for: .cdhash(python), host: "metrics.example.io")?.line == 21)
        // A deny rule is no rule that lets code through: block-all still takes ad hoc code only by an [[allow]].
        #expect(!config.hasRule(for: noisy) && config.allowRule(for: agent, host: "telemetry.example.com") != nil)
    }

    @Test func denyRulesAreCountedApart() throws {
        let config = try BlackiceConfig(text: denyRules)
        #expect(config.summary == "mode ask, timeout 10 s, 2 allow rules, 5 deny rules, 0 hooks")
        #expect(config.overview == "ask mode, 2 rules, 5 deny rules, no hooks, 10 s to answer")
        #expect(try snapshot(.blockAll).summary == "mode block-all, 2 allow rules, 5 deny rules, 0 hooks, generation 7")
        #expect(try snapshot(.blockAll).overview == "block-all mode, 2 rules, 5 deny rules, no hooks")
        let one = try BlackiceConfig(text: "mode = 'ask'\n[[deny]]\napp = 'com.example.a'\nhosts = ['a.example']\n")
        #expect(one.summary == "mode ask, timeout 10 s, 0 allow rules, 1 deny rule, 0 hooks")
        #expect(one.overview == "ask mode, no rules, 1 deny rule, no hooks, 10 s to answer")
        // With none, every line reads as before.
        let none = try BlackiceConfig(text: "mode = 'ask'")
        #expect(none.deny.isEmpty && none.summary == "mode ask, timeout 10 s, 0 allow rules, 0 hooks")
        #expect(none.overview == "ask mode, no rules, no hooks, 10 s to answer")
    }

    @Test func statusCountsThem() throws {
        let installed = try snapshot(.ask)
        let lines = CLI.statusLines(StatusReport(filter: .on(installed), daemonRunning: false,
                                                 pending: PendingReply(events: [], approvals: []).deciding(with: installed)))
        #expect(lines.contains("  rules      2, and 5 deny rules"))
        let only = try snapshot(.ask, "mode = 'ask'\n[[deny]]\napp = 'com.example.a'\nhosts = ['*']\n")
        let alone = CLI.statusLines(StatusReport(filter: .on(only), daemonRunning: false,
                                                 pending: PendingReply(events: [], approvals: []).deciding(with: only)))
        #expect(alone.contains("  rules      none, and 1 deny rule"))
    }

    @Test func aDenyTableIsAsStrictAsAnAllowTable() {
        let cases: [(String, Int?, String)] = [
            ("mode = 'ask'\n[[deny]]\nhosts = ['a.example']", 2, "[[deny]] needs an 'app' or a 'cdhash' key"),
            ("mode = 'ask'\n[[deny]]\napp = 'com.example.a'", 2, "[[deny]] needs a 'hosts' key"),
            ("mode = 'ask'\n[[deny]]\napp = 'com.example.a'\ncdhash = '\(python)'\nhosts = ['a.example']", 4,
             "[[deny]] takes 'app' or 'cdhash', not both"),
            ("mode = 'ask'\n[[deny]]\ncdhash = '\(python)'\nteam = 'ABCDE12345'\nhosts = ['a.example']", 4, "team goes with app"),
            ("mode = 'ask'\n[[deny]]\napp = 'com.example.a'\nhosts = []", 4, "hosts must not be empty"),
            ("mode = 'ask'\n[[deny]]\napp = 'com.example.a'\nhosts = ['*', 'a.example']", 4, "\"*\" must be the only entry"),
            ("mode = 'ask'\n[[deny]]\napp = 'com.example.a'\nhosts = ['a.example', 'A.Example']", 4, "appears twice"),
            ("mode = 'ask'\n[[deny]]\napp = 'com.example.a'\nhosts = ['10.0.0.1/8']", 4, "has bits set after its prefix"),
            ("mode = 'ask'\n[[deny]]\napp = 'com.example.a'\nhosts = ['a.example']\nfor = '1h'", 5, "unknown key 'for' in [[deny]]"),
            ("mode = 'ask'\n[deny]\napp = 'com.example.a'", 2, "[deny] needs double brackets: [[deny]]"),
            ("mode = 'ask'\n[[denies]]", 2, "only [agent], [[allow]], [[deny]] and [[hook]] are supported"),
            ("mode = 'ask'\n[rules]", 2, "only [agent], [[allow]], [[deny]] and [[hook]] are supported"),
        ]
        for (text, line, message) in cases {
            let error = configError(text)
            #expect(error?.line == line, "\(text)")
            #expect(error?.message.contains(message) == true, "\(error?.message ?? "no error") for \(text)")
        }
        let many = "mode = 'ask'\n" + (0...BlackiceConfig.maximumDenyRules).map {
            "[[deny]]\napp = 'com.example.a\($0)'\nhosts = ['a.example']\n"
        }.joined()
        #expect(configError(many)?.message == "more than 256 [[deny]] rules")
    }

    /// A [[deny]] and an [[allow]] that say two things about one destination are refused, and so is
    /// a deny by name under a `*` rule, which lets a flow through before any host is known.
    @Test func aDenyThatContradictsAnAllowIsRefused() {
        let allow = "mode = 'ask'\n[[allow]]\napp = 'com.example.a'\nteam = 'ABCDE12345'\nhosts = [%@]\n"
        let deny = "[[deny]]\napp = 'com.example.a'\nteam = 'ABCDE12345'\nhosts = [%@]\n"
        func file(_ allowed: String, _ denied: String) -> String {
            allow.replacingOccurrences(of: "%@", with: allowed) + deny.replacingOccurrences(of: "%@", with: denied)
        }
        let same = configError(file("'api.example.com', 'b.example.com'", "'B.Example.com'"))
        #expect(same?.line == 6)
        #expect(same?.message == "the [[deny]] on line 6 and the [[allow]] on line 2 both name \"b.example.com\" for the same code; keep one")
        #expect(configError(file("'*.example.com'", "'*.example.com'"))?.message.contains("both name \"*.example.com\"") == true)
        #expect(configError(file("'100.64.0.0/10'", "'100.64.0.0/10'"))?.message.contains("both name \"100.64.0.0/10\"") == true)
        #expect(configError(file("'*'", "'*'"))?.message.contains("both name every host for the same code") == true)
        let star = configError(file("'*'", "'telemetry.example.com'"))
        #expect(star?.line == 6)
        #expect(star?.message.contains("lets a connection through before its host is known, so the deny could not be kept") == true)
        // The deny first in the file: the error still names both lines, and points at the later one.
        let reversed = configError(deny.replacingOccurrences(of: "%@", with: "'a.example'").replacingOccurrences(of: "[[deny]]", with: "mode = 'ask'\n[[deny]]")
            + allow.replacingOccurrences(of: "mode = 'ask'\n", with: "").replacingOccurrences(of: "%@", with: "'a.example'"))
        #expect(reversed?.line == 6 && reversed?.message.contains("the [[deny]] on line 2 and the [[allow]] on line 6") == true)

        // What is kept: a narrower deny inside an allow pattern, an address under `*` (the address is
        // known from the start), `*` beside narrower allows, and the same entry for other code.
        #expect(configError(file("'*.example.com'", "'telemetry.example.com'")) == nil)
        #expect(configError(file("'*'", "'198.51.100.0/24'")) == nil)
        #expect(configError(file("'api.example.com'", "'*'")) == nil)
        #expect(configError(file("'api.example.com'", "'api.example.com'").replacingOccurrences(of: "[[deny]]\napp = 'com.example.a'",
                                                                                                    with: "[[deny]]\napp = 'com.example.b'")) == nil)
        // The same signing identifier with no Team ID is Apple's code, not this team's.
        #expect(configError(file("'api.example.com'", "'api.example.com'").replacingOccurrences(of: "team = 'ABCDE12345'\nhosts = ['api.example.com']\n[[deny]]",
                                                                                                    with: "hosts = ['api.example.com']\n[[deny]]")) == nil)
    }

    @Test func theExampleFileHasOne() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Examples/blackice.toml")
        let config = try BlackiceConfig(data: Data(contentsOf: url))
        let agent = AppIdentity.signed(SigningIdentity(signingID: "com.example.agent", teamID: "ABCDE12345"))
        #expect(config.deny.count == 1 && config.denyRule(for: agent, host: "telemetry.example.com") != nil)
    }

    @Test func theWizardsFileShowsOne() throws {
        let curl = ConfigWizard.Rule(identity: SigningIdentity(signingID: "com.apple.curl", teamID: nil), hosts: ["pypi.org"])
        for rules in [[], [curl]] {
            let text = ConfigWizard.render(ConfigWizard.Answers(mode: .ask, timeoutSeconds: 60, rules: rules))
            #expect(text.contains("# [[deny]]\n# app = \"com.example.app\"\n# team = \"ABCDE12345\"\n# hosts = [\"telemetry.example.com\"]\n"))
            let config = try BlackiceConfig(text: text)
            #expect(config.deny.isEmpty && config.allow.count == rules.count)
            // Taken out of its comment, the example is a rule.
            let live = try BlackiceConfig(text: text.replacingOccurrences(of: "# [[deny]]\n# app = ", with: "[[deny]]\napp = ")
                .replacingOccurrences(of: "\n# team = \"ABCDE12345\"\n# hosts = [\"telemetry", with: "\nteam = \"ABCDE12345\"\nhosts = [\"telemetry"))
            #expect(live.deny.count == 1)
        }
    }
}

struct DenyRulePolicyTests {
    /// The deny beats the [[allow]] pattern that also matches, in ask and in block-all, with no
    /// event and no lookup: the verdict is a drop, never an ask, a hold or a lookup.
    @Test func aDenyByNameBeatsTheAllowPattern() throws {
        for mode in [Mode.ask, .blockAll] {
            let installed = try snapshot(mode)
            let dropped = FlowVerdict.drop(reason: "deny_rule_line_8")
            #expect(decide(flow(agent, "telemetry.example.com"), installed) == dropped)
            #expect(decide(flow(agent, "Telemetry.Example.COM."), installed) == dropped)
            #expect(decide(flow(agent, "telemetry.example.com", port: 8443), installed) == dropped)
            #expect(decide(flow(agent, "telemetry.example.com", tcp: false), installed) == dropped)
            #expect(decide(flow(agent, "x.ads.example.org", port: 80), installed) == dropped)
            // Nothing is looked up for it: an address not yet known does not make it wait.
            let unknown = PolicyContext(approved: { _, _ in false }, address: { _, _ in .unknown })
            #expect(decide(flow(agent, "telemetry.example.com"), installed, unknown) == dropped)
            // The rest of the pattern is as before.
            #expect(decide(flow(agent, "api.example.com"), installed) == .readServerName)
            #expect(decide(flow(agent, "api.example.com", port: 8443), installed) == .allow(reason: "rule_line_3"))
            // Other code is not named by it.
            #expect(decide(flow(signed("com.example.agent", "ZZZZZ99999"), "telemetry.example.com", port: 80), installed)
                == (mode == .ask ? .ask(reason: "no_rule", addressMatches: true) : .drop(reason: "no_rule")))
        }
    }

    @Test func aDenyBeatsAnApprovalAndARememberedDenialSaysNothing() throws {
        let ask = try snapshot(.ask)
        let identity = try #require(agent.appIdentity)
        let approved = context(approved: [ApprovalKey(identity: identity, host: "telemetry.example.com"),
                                          ApprovalKey(identity: identity, host: "x.ads.example.org")])
        #expect(decide(flow(agent, "telemetry.example.com", port: 80), ask, approved) == .drop(reason: "deny_rule_line_8"))
        #expect(decide(flow(agent, "x.ads.example.org", port: 80), ask, approved) == .drop(reason: "deny_rule_line_8"))
        // The reason is the rule's, not the remembered denial's.
        let denied = context(denied: [ApprovalKey(identity: identity, host: "telemetry.example.com")])
        #expect(decide(flow(agent, "telemetry.example.com", port: 80), ask, denied) == .drop(reason: "deny_rule_line_8"))
    }

    @Test func aDenyBeatsTheAppleServicesTable() throws {
        for mode in [Mode.ask, .blockAll] {
            let installed = try snapshot(mode)
            #expect(decide(flow(timed, "time.apple.com", port: 123, tcp: false), installed) == .drop(reason: "deny_rule_line_25"))
            // The table still covers the service's other hosts.
            #expect(decide(flow(timed, "time-macos.apple.com", port: 123, tcp: false), installed) == .allow(reason: "apple_service"))
        }
    }

    /// The name can come from the system, from the one name DNS answers gave the address, or from
    /// the ClientHello, which names the site the connection reaches.
    @Test func everyNameOfTheFlowIsLookedAt() throws {
        for mode in [Mode.ask, .blockAll] {
            let installed = try snapshot(mode)
            let dropped = FlowVerdict.drop(reason: "deny_rule_line_8")
            #expect(decide(flow(agent, nil, dnsNames: ["telemetry.example.com"]), installed) == dropped)
            #expect(decide(flow(agent, nil, port: 8443, dnsNames: ["telemetry.example.com"]), installed) == dropped)
            // Two names for one address name nothing, as for any rule: the hello decides.
            let shared = flow(agent, nil, dnsNames: ["telemetry.example.com", "api.example.com"])
            #expect(decide(shared, installed) == .readServerName)
            #expect(hello("telemetry.example.com", shared, installed) == dropped)
            #expect(hello("api.example.com", shared, installed) == .allow(reason: "rule_line_3;server_name"))
            // No name before the hello.
            #expect(hello("telemetry.example.com", flow(agent, nil), installed) == dropped)
            #expect(hello("telemetry.example.com", flow(agent, nil), installed, ech: true) == dropped)
            // The app named a host its rule covers, and its hello names the denied one.
            #expect(hello("telemetry.example.com", flow(agent, "api.example.com"), installed) == dropped)
            // And the other way round, the flow never got as far as its hello.
            #expect(decide(flow(agent, "telemetry.example.com"), installed) == dropped)
        }
    }

    @Test func aDenyByAddressDropsWhateverTheFlowIsNamed() throws {
        for mode in [Mode.ask, .blockAll] {
            let installed = try snapshot(mode)
            let dropped = FlowVerdict.drop(reason: "deny_rule_line_13")
            #expect(decide(flow(tunnel, nil, port: 22, address: "198.51.100.9"), installed) == dropped)
            #expect(decide(flow(tunnel, nil, address: "198.51.100.9"), installed) == dropped)
            #expect(decide(flow(tunnel, nil, port: 41641, tcp: false, address: "198.51.100.9"), installed) == dropped)
            #expect(decide(flow(tunnel, "relay.example.com", address: "198.51.100.9"), installed) == dropped)
            #expect(decide(flow(tunnel, nil, port: 22, address: "2001:db8::22"), installed) == dropped)
            #expect(hello("relay.example.com", flow(tunnel, nil, address: "198.51.100.9"), installed) == dropped)
        }
        // Outside the range ask mode asks about the address, as before.
        let ask = try snapshot(.ask)
        #expect(decide(flow(tunnel, nil, port: 22, address: "198.51.101.9"), ask) == .ask(reason: "no_rule;address", addressMatches: true))
        // An approval of the address does not undo the rule.
        let identity = try #require(tunnel.appIdentity)
        let approved = context(approved: [ApprovalKey(identity: identity, host: "198.51.100.9")])
        #expect(decide(flow(tunnel, nil, port: 22, address: "198.51.100.9"), ask, approved) == .drop(reason: "deny_rule_line_13"))
    }

    @Test func aDenyOfEveryHostDropsAllButWhatPassesBeforeRules() throws {
        for mode in [Mode.ask, .blockAll] {
            let installed = try snapshot(mode)
            let dropped = FlowVerdict.drop(reason: "deny_rule_line_17")
            #expect(decide(flow(noisy, "anything.example"), installed) == dropped)
            #expect(decide(flow(noisy, nil, port: 22), installed) == dropped)
            #expect(decide(flow(noisy, nil, port: 5000, tcp: false), installed) == dropped)
            #expect(hello("anything.example", flow(noisy, nil), installed) == dropped)
            // Loopback passes before any rule, unless blackice.toml says loopback = false.
            #expect(decide(flow(noisy, nil, port: 8080, address: "127.0.0.1"), installed) == .allow(reason: "loopback"))
            let filtered = try snapshot(mode, denyRules.replacingOccurrences(of: "mode = \"ask\"\n", with: "mode = \"ask\"\nloopback = false\n"))
            #expect(decide(flow(noisy, nil, port: 8080, address: "127.0.0.1"), filtered) == .drop(reason: "deny_rule_line_18"))
            // Inbound is not filtered.
            let inbound = FlowFacts(direction: .inbound, identity: noisy, internetSocket: true, tcp: true, hostname: nil, port: 8080,
                                    remoteAddress: IPAddress(flowAddress))
            #expect(decide(inbound, installed) == .allow(reason: "inbound_not_filtered"))
        }
    }

    /// A deny rule counts for an interpreter, whose [[allow]] rules never do: refusing it every
    /// script lets nothing through.
    @Test func aDenyCountsForAnInterpreter() throws {
        let ask = try snapshot(.ask)
        let interpreter = flow(.adHoc(cdhash: python), "metrics.example.io", port: 8443, path: pythonPath)
        // Its cdhash also has an [[allow]] rule, set aside: the reason says so, as every reason of such a flow does.
        #expect(decide(interpreter, ask) == .drop(reason: "deny_rule_line_21;interpreter"))
        #expect(hello("metrics.example.io", flow(.adHoc(cdhash: python), nil, path: pythonPath), ask)
            == .drop(reason: "deny_rule_line_21;interpreter"))
        // Its other hosts are asked about one by one, as before.
        #expect(decide(flow(.adHoc(cdhash: python), "oauth2.googleapis.com", port: 8443, path: pythonPath), ask)
            == .ask(reason: "no_rule;interpreter", addressMatches: true))
        // With no [[allow]] for the cdhash nothing is set aside.
        let alone = try snapshot(.ask, "mode = 'ask'\n[[deny]]\ncdhash = '\(python)'\nhosts = ['metrics.example.io']\n")
        #expect(decide(interpreter, alone) == .drop(reason: "deny_rule_line_2"))
    }

    /// Accept-all allows everything, as its name says; its dry run of ask mode labels the flow.
    @Test func acceptAllNeverCountsThem() throws {
        let acceptAll = try snapshot(.acceptAll)
        let cases: [(FlowFacts, String)] = [
            (flow(agent, "telemetry.example.com"), "drop:deny_rule_line_8"),
            (flow(tunnel, nil, port: 22, address: "198.51.100.9"), "drop:deny_rule_line_13"),
            (flow(noisy, "anything.example"), "drop:deny_rule_line_17"),
            (flow(timed, "time.apple.com", port: 123, tcp: false), "drop:deny_rule_line_25"),
            (flow(agent, "api.example.com", port: 8443), "rule_line_3"),
        ]
        for (facts, label) in cases {
            #expect(decide(facts, acceptAll) == .allow(reason: "accept_all"), "\(facts)")
            #expect(FilterPolicy.dryRun(facts, snapshot: acceptAll) == label, "\(facts)")
        }
        #expect(hello("telemetry.example.com", flow(agent, nil), acceptAll) == .allow(reason: "accept_all"))
    }

    /// A flow that waited when a configuration with a deny for it was installed is dropped like any
    /// flow the new configuration does not let through.
    @Test func aWaitingFlowIsDroppedWhenTheRuleIsInstalled() throws {
        let installed = try snapshot(.ask)
        let waiting = flow(agent, "telemetry.example.com", port: 80)
        #expect(FilterPolicy.afterChange(waiting, serverName: nil, echPresent: false, snapshot: installed,
                                         address: { _, _ in .match }) == .drop(reason: "configuration_changed"))
    }
}

struct DenyRuleAnswerTests {
    private func approve(_ identity: AppIdentity, _ host: String, token: String? = nil) -> AnswerRequest {
        AnswerRequest(kind: .approve, app: identity, host: host, seconds: 3600, token: token)
    }

    /// An approval the rule would go on overruling is refused, with the rule's line, instead of
    /// answering "Approved" for connections that stay dropped.
    @Test func anApprovalOfADeniedPairIsRefused() throws {
        let installed = try snapshot(.ask)
        let agent = try #require(agent.appIdentity)
        let refusal = try #require(FilterPolicy.denyRuleRefusal(approve(agent, "telemetry.example.com"), snapshot: installed))
        #expect(refusal.status == .refused && refusal.reason == "deny_rule" && refusal.events.isEmpty && refusal.released == 0)
        #expect(refusal.message == "line 8 of blackice.toml denies com.example.agent (ABCDE12345) → telemetry.example.com: "
            + "take that [[deny]] rule out and run blackice start")
        try refusal.validate(now: Date())
        #expect(CLI.answerStatus(refusal) == ExitCode.noPermission)
        // By address, and for code denied every host.
        let tunnel = try #require(tunnel.appIdentity), noisy = try #require(noisy.appIdentity)
        #expect(FilterPolicy.denyRuleRefusal(approve(tunnel, "198.51.100.9"), snapshot: installed)?.message.hasPrefix("line 13 ") == true)
        #expect(FilterPolicy.denyRuleRefusal(approve(noisy, "anything.example"), snapshot: installed)?.message.hasPrefix("line 17 ") == true)
        #expect(FilterPolicy.denyRuleRefusal(approve(noisy, "192.0.2.1"), snapshot: installed)?.message.hasPrefix("line 17 ") == true)
        // An agent's answer for such a pair, were one ever to come, is refused the same way.
        #expect(FilterPolicy.denyRuleRefusal(approve(agent, "telemetry.example.com", token: testToken), snapshot: installed)?.reason == "deny_rule")
        // In every mode: the approval would outlast accept-all.
        #expect(FilterPolicy.denyRuleRefusal(approve(agent, "telemetry.example.com"), snapshot: try snapshot(.acceptAll)) != nil)
    }

    @Test func otherAnswersGoThrough() throws {
        let installed = try snapshot(.ask)
        let agent = try #require(agent.appIdentity)
        #expect(FilterPolicy.denyRuleRefusal(approve(agent, "api.example.com"), snapshot: installed) == nil)
        #expect(FilterPolicy.denyRuleRefusal(approve(try #require(other.appIdentity), "telemetry.example.com"), snapshot: installed) == nil)
        #expect(FilterPolicy.denyRuleRefusal(approve(try #require(tunnel.appIdentity), "203.0.113.7"), snapshot: installed) == nil)
        let deny = AnswerRequest(kind: .deny, app: agent, host: "telemetry.example.com", seconds: nil, token: nil)
        #expect(FilterPolicy.denyRuleRefusal(deny, snapshot: installed) == nil)
        #expect(FilterPolicy.denyRuleRefusal(approve(agent, "telemetry.example.com"), snapshot: nil) == nil)
        // The ask state itself is as before: an approval of a pair no rule denies is recorded.
        var state = AskState<Int>()
        #expect(state.answer(approve(agent, "api.example.com"), now: 0).reply.status == .done)
    }
}

// MARK: - blackice deny --save

private struct Run {
    let status: Int32
    let stdout: String
    let stderr: String
}

/// Stands in for NESystemControl: records each answer and gives a fixed status.
private final class AnsweringSystem: SystemControlling {
    var calls: [String] = []
    let result: Int32

    init(status: Int32 = 0) { result = status }

    func start(configText: String, output: SystemOutput) -> Int32 { result }
    func stop(output: SystemOutput) -> Int32 { result }
    func status(output: SystemOutput) -> Int32 { result }
    func setMode(_ mode: Mode, output: SystemOutput) -> Int32 { result }
    func pending(output: SystemOutput) -> Int32 { result }
    func answer(_ request: AnswerRequest, output: SystemOutput) -> Int32 {
        calls.append("\(request.kind.rawValue) \(request.app.identity?.label ?? "?") \(request.host)")
        return result
    }
    func forgetApprovals(output: SystemOutput) -> Int32 { result }
    func runDaemon(output: SystemOutput) -> Int32 { result }
    func installAgent(output: SystemOutput) -> Int32 { result }
    func uninstallAgent(output: SystemOutput) -> Int32 { result }
}

private func run(_ arguments: [String], files: [String: Data] = [:], system: SystemControlling = UnsignedSystem()) -> Run {
    let out = Recorder<String>(), err = Recorder<String>()
    let status = CLI.run(arguments, stdout: { out.append($0) }, stderr: { err.append($0) }, readFile: { path in
        guard let data = files[path] else { throw CocoaError(.fileReadNoSuchFile) }
        return data
    }, system: system)
    return Run(status: status, stdout: out.items.joined(separator: "\n"), stderr: err.items.joined(separator: "\n"))
}

private func usageError(_ arguments: [String]) -> String? {
    do {
        _ = try CLI.parse(arguments)
        return nil
    } catch {
        return "\(error)"
    }
}

struct DenySaveTests {
    @Test func denyTakesSaveAndAConfigPath() throws {
        let tool = AppIdentity.signed(SigningIdentity(signingID: "com.example.tool", teamID: "ABCDE12345"))
        #expect(try CLI.parse(["deny", "--app", "com.example.tool", "--team", "ABCDE12345", "--host", "Telemetry.Example.com", "--save"])
            == .deny(Denial(identity: tool, host: "telemetry.example.com", save: true)))
        #expect(try CLI.parse(["deny", "--save", "--cdhash", python, "--host", "a.example", "--config=/tmp/b.toml"])
            == .deny(Denial(identity: .cdhash(python), host: "a.example", save: true, configPath: "/tmp/b.toml")))
        // Without it, a denial is as before.
        #expect(try CLI.parse(["deny", "--app", "com.example.tool", "--host", "a.example"])
            == .deny(Denial(identity: .signed(SigningIdentity(signingID: "com.example.tool", teamID: nil)), host: "a.example")))
        #expect(usageError(["deny", "--app", "com.a", "--host", "a.example", "--config", "/tmp/b.toml"])?
            .contains("--config goes with --save") == true)
        #expect(usageError(["deny", "--app", "com.a", "--host", "a.example", "--save", "--config", "--x"]) != nil)
        // A rule names code and hosts, never one script.
        #expect(usageError(["deny", "--cdhash", python, "--host", "a.example", "--script", "/a.py", "--save"])?
            .contains("--script and --save do not go together") == true)
        #expect(usageError(["deny", "--all", "--save"])?.contains("--all takes nothing else") == true)
        #expect(CLI.commandHelp["deny"]?.contains { $0.contains("--save") && $0.contains("[[deny]]") } == true)
    }

    /// `deny --save` adds a [[deny]] rule after the denial went through, the way `approve --save`
    /// adds its [[allow]].
    @Test func saveAddsALastingRuleAfterTheDenial() throws {
        let folder = try makePrivateDirectory()
        defer { removeTree(folder) }
        let path = folder.appendingPathComponent("blackice.toml").path
        let text = "mode = \"ask\"\n\n[[allow]]\napp = \"com.example.tool\"\nteam = \"ABCDE12345\"\nhosts = [\"*.example.com\"]"
        try Data(text.utf8).write(to: URL(fileURLWithPath: path))
        let arguments = ["deny", "--app", "com.example.tool", "--team", "ABCDE12345", "--host", "telemetry.example.com",
                         "--save", "--config", path]
        let system = AnsweringSystem()
        let saved = run(arguments, files: [path: Data(text.utf8)], system: system)
        #expect(saved.status == 0 && saved.stderr.isEmpty)
        #expect(system.calls == ["deny ABCDE12345/com.example.tool telemetry.example.com"])
        let written = try String(contentsOfFile: path, encoding: .utf8)
        #expect(written.hasPrefix(text + "\n"))
        #expect(written.hasSuffix("\n# Added by blackice deny --save for com.example.tool (ABCDE12345).\n[[deny]]\n"
            + "app = \"com.example.tool\"\nteam = \"ABCDE12345\"\nhosts = [\"telemetry.example.com\"]\n"))
        let tool = AppIdentity.signed(SigningIdentity(signingID: "com.example.tool", teamID: "ABCDE12345"))
        let config = try BlackiceConfig(text: written)
        #expect(config.denyRule(for: tool, host: "telemetry.example.com")?.line == 9)
        #expect(saved.stdout.contains("Saved a deny rule for"))
        #expect(saved.stdout.contains("; it counts from the next blackice start, which also loads the file's own mode and answerer"))
        #expect(!saved.stdout.contains("interpreter"))

        // A refused denial saves nothing, and neither does one the file already has a rule for.
        let refused = run(arguments, files: [path: Data(written.utf8)], system: AnsweringSystem(status: ExitCode.noPermission))
        #expect(refused.status == 77)
        let again = run(arguments, files: [path: Data(written.utf8)], system: AnsweringSystem())
        #expect(again.status == 0 && again.stdout.contains("already has a deny rule"))
        #expect(try String(contentsOfFile: path, encoding: .utf8) == written)
        // Without --save nothing is read or written.
        let plain = run(Array(arguments.prefix(7)), system: AnsweringSystem())
        #expect(plain.status == 0 && plain.stdout.isEmpty)
        // A file that cannot be read: denied, not saved.
        let missing = run(arguments, files: [:], system: AnsweringSystem())
        #expect(missing.status == ExitCode.unreadable && missing.stderr.contains("denied, but not saved"))
    }

    @Test func saveNamesAdHocCodeByItsCDHash() throws {
        let folder = try makePrivateDirectory()
        defer { removeTree(folder) }
        let path = folder.appendingPathComponent("blackice.toml").path
        let text = "mode = \"ask\"\n"
        try Data(text.utf8).write(to: URL(fileURLWithPath: path))
        let saved = run(["deny", "--cdhash", python, "--host", "metrics.example.io", "--save", "--config", path],
                        files: [path: Data(text.utf8)], system: AnsweringSystem())
        #expect(saved.status == 0)
        let written = try String(contentsOfFile: path, encoding: .utf8)
        #expect(written.contains("That build only: an upgrade changes its cdhash.\n[[deny]]\ncdhash = \"\(python)\"\nhosts = [\"metrics.example.io\"]\n"))
        #expect(try BlackiceConfig(text: written).denyRule(for: .cdhash(python), host: "metrics.example.io") != nil)
        // For an interpreter the rule counts, and says what it then refuses.
        #expect(saved.stdout.contains("refuses every script it runs"))
        // An address is saved as an address entry.
        let address = run(["deny", "--cdhash", python, "--host", "198.51.100.9", "--save", "--config", path],
                          files: [path: Data(written.utf8)], system: AnsweringSystem())
        #expect(address.status == 0)
        let both = try BlackiceConfig(text: try String(contentsOfFile: path, encoding: .utf8))
        #expect(both.denyRule(for: .cdhash(python), address: try #require(IPAddress("198.51.100.9"))) != nil)
    }

    /// The file would say two things about one destination: nothing is written, and the error
    /// names both lines.
    @Test func saveWritesNoFileBlackiceWouldRefuse() throws {
        let folder = try makePrivateDirectory()
        defer { removeTree(folder) }
        let path = folder.appendingPathComponent("blackice.toml").path
        let text = "mode = \"ask\"\n[[allow]]\napp = \"com.example.tool\"\nhosts = [\"api.example.com\"]\n"
        try Data(text.utf8).write(to: URL(fileURLWithPath: path))
        let result = run(["deny", "--app", "com.example.tool", "--host", "api.example.com", "--save", "--config", path],
                         files: [path: Data(text.utf8)], system: AnsweringSystem())
        #expect(result.status == ExitCode.cannotCreate)
        #expect(result.stderr.contains("denied, but not saved"))
        #expect(result.stderr.contains("the [[deny]] on line 7 and the [[allow]] on line 2 both name \"api.example.com\""))
        #expect(try String(contentsOfFile: path, encoding: .utf8) == text)
    }
}

struct DenyRuleReportTests {
    @Test func theReportSaysARulesDropsInWords() {
        #expect(FlowReport.words("deny_rule_line_12") == "a deny rule (line 12 of blackice.toml)")
        #expect(FlowReport.words("deny_rule_line_12;interpreter") == "a deny rule (line 12 of blackice.toml) (interpreter)")
        // Anything else that starts the same way shows as logged.
        #expect(FlowReport.words("deny_rule_line_") == "deny_rule_line_")
        #expect(FlowReport.words("deny_rule_line_x") == "deny_rule_line_x")
        #expect(FlowReport.words("deny_rule_line_12x") == "deny_rule_line_12x")
    }

    @Test func theSummaryListsThemByRule() {
        // A flow line as `log show --style compact` prints it.
        func line(_ text: String) -> String {
            "2026-12-06 10:12:01.123 Df com.valentorassa.blackice.filter[13097:c678b] "
                + "[com.valentorassa.blackice.filter:flows] flow " + text
        }
        let tool = "ABCDE12345/com.example.tool"
        let report = FlowReport(logText: [
            line("drop deny_rule_line_12 app=\(tool) <private>"),
            line("drop deny_rule_line_12 app=\(tool) <private>"),
            line("drop deny_rule_line_30 app=\(tool) <private>"),
            line("allow accept_all app=\(tool) would=drop:deny_rule_line_12 <private>"),
        ].joined(separator: "\n"))
        #expect(report.total == 4 && report.decided == 4)
        #expect(report.dropped["deny_rule_line_12"]?[tool] == 2 && report.dropped["deny_rule_line_30"]?[tool] == 1)
        #expect(report.wouldDrop["deny_rule_line_12"]?[tool] == 1)
        let summary = report.summary(last: "1h").joined(separator: "\n")
        #expect(summary.contains("2  a deny rule (line 12 of blackice.toml)"))
        #expect(summary.contains("1  a deny rule (line 30 of blackice.toml)"))
    }
}
