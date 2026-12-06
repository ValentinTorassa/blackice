import Foundation
import Testing
@testable import BlackiceCLI
@testable import BlackiceCore

// Apple's daemons that talk to the owner's other devices (AppleServices.peers): their flows to a
// link-local address pass with no rule, in ask and block-all, and nothing else of theirs does.

/// Line 2 is free for `apple_services`. The one rule names another app.
private func peerRules(_ line2: String = "") -> String {
    """
    mode = "ask"
    \(line2)
    [[allow]]
    app = "com.example.agent"
    team = "ABCDE12345"
    hosts = ["api.example.com"]
    """
}

private func snapshot(_ mode: Mode, _ line2: String = "") throws -> ProviderConfiguration {
    try ProviderConfiguration(generation: 3, mode: mode, configText: peerRules(line2))
}

private func signed(_ id: String, _ team: String?) -> IdentityResolution {
    .verified(SigningIdentity(signingID: id, teamID: team))
}

private let peers = ["com.apple.identityservicesd", "com.apple.rapportd", "com.apple.universalcontrol"]
private let cloudd = signed("com.apple.cloudd", nil)
private let linkLocal = "fe80::1c2d:3e4f:5a6b:7c8d"
private let passes = FlowVerdict.allow(reason: "apple_service;link_local")
private let asksByAddress = FlowVerdict.ask(reason: "no_rule;address", addressMatches: true)

private func flow(_ identity: IdentityResolution, _ host: String? = nil, port: UInt16? = 1024, tcp: Bool = true,
                  address: String = linkLocal) -> FlowFacts {
    FlowFacts(direction: .outbound, identity: identity, internetSocket: true, tcp: tcp, hostname: host, port: port,
              remoteAddress: IPAddress(address))
}

private func answering(_ check: AddressCheck) -> PolicyContext {
    PolicyContext(approved: { _, _ in false }, address: { _, _ in check })
}

private func decide(_ facts: FlowFacts, _ snapshot: ProviderConfiguration,
                    _ context: PolicyContext = answering(.match)) -> FlowVerdict {
    FilterPolicy.decide(facts, snapshot: snapshot, context: context)
}

/// What block-all says of a flow with no host name off the TLS port that nothing lets through:
/// `no_host` for code a rule or the table names for some host, `no_rule` for any other.
private func droppedInBlockAll(_ id: String) -> FlowVerdict {
    .drop(reason: AppleServices.covers(SigningIdentity(signingID: id, teamID: nil)) ? "no_host" : "no_rule")
}

struct ApplePeersTests {
    @Test func theListIsTheThreeDaemons() {
        #expect(AppleServices.peers == Set(peers))
        for id in peers {
            #expect(validSigningID(id) && id.hasPrefix("com.apple."), "\(id)")
            #expect(AppleServices.reachesPeers(SigningIdentity(signingID: id, teamID: nil)), "\(id)")
            // The same identifier with a Team ID is someone else's code.
            #expect(!AppleServices.reachesPeers(SigningIdentity(signingID: id, teamID: "ABCDE12345")), "\(id)")
            // None of them runs commands or fetches URLs for someone else.
            #expect(!generalPurpose.contains(id), "\(id)")
        }
        for id in generalPurpose {
            #expect(!AppleServices.reachesPeers(SigningIdentity(signingID: id, teamID: nil)), "\(id)")
        }
        #expect(!AppleServices.reachesPeers(SigningIdentity(signingID: "com.apple.cloudd", teamID: nil)))
    }

    @Test func aPeerReachesALinkLocalAddressInAskAndBlockAll() throws {
        for mode in [Mode.ask, .blockAll] {
            let held = try snapshot(mode)
            for id in peers {
                let peer = signed(id, nil)
                // TCP with no host name, as identityservicesd's link to the iPhone on port 1024.
                #expect(decide(flow(peer), held) == passes, "\(id) \(mode)")
                // UDP with no host name, which is otherwise dropped with no event.
                #expect(decide(flow(peer, tcp: false), held) == passes, "\(id) \(mode)")
                // With a host name: nothing is looked up, the address is the destination.
                #expect(decide(flow(peer, "iphone.local", port: 49_152), held, answering(.unknown)) == passes, "\(id) \(mode)")
                #expect(decide(flow(peer, "iphone.local", port: 49_152), held, answering(.mismatch)) == passes, "\(id) \(mode)")
                // On the TLS port no server name is read first.
                #expect(decide(flow(peer, port: 443), held) == passes, "\(id) \(mode)")
                #expect(decide(flow(peer, "iphone.local", port: 443), held) == passes, "\(id) \(mode)")
                // The whole of fe80::/10, with or without an interface.
                #expect(decide(flow(peer, address: "febf::1"), held) == passes, "\(id) \(mode)")
                #expect(decide(flow(peer, address: "fe80::1%4"), held) == passes, "\(id) \(mode)")
            }
        }
    }

    @Test func aHeldFlowOfAPeerPassesAtItsHello() throws {
        // Held under a configuration with the table off, decided again once it is on.
        for mode in [Mode.ask, .blockAll] {
            let verdict = FilterPolicy.decide(flow(signed(peers[0], nil), port: 443), serverName: .serverName("example.org"),
                                              snapshot: try snapshot(mode), context: answering(.match))
            #expect(verdict == passes, "\(mode)")
        }
        let changed = FilterPolicy.afterChange(flow(signed(peers[0], nil)), serverName: nil, echPresent: false,
                                               snapshot: try snapshot(.ask), address: { _, _ in .match })
        #expect(changed == .allow(reason: "apple_service;link_local;configuration_changed"))
    }

    @Test func theSameIdentifierWithATeamIDIsNotApples() throws {
        let ask = try snapshot(.ask), blockAll = try snapshot(.blockAll)
        for id in peers {
            let fake = signed(id, "ABCDE12345")
            #expect(decide(flow(fake), ask) == asksByAddress, "\(id)")
            #expect(decide(flow(fake, tcp: false), ask) == .drop(reason: "no_host"), "\(id)")
            #expect(decide(flow(fake), blockAll) == .drop(reason: "no_rule"), "\(id)")
            #expect(decide(flow(fake, tcp: false), blockAll) == .drop(reason: "no_rule"), "\(id)")
        }
    }

    @Test func codeThatIsNotAPeerIsDecidedAsBefore() throws {
        let ask = try snapshot(.ask), blockAll = try snapshot(.blockAll)
        // A service of the table, which names hosts for it and no address.
        #expect(decide(flow(cloudd), ask) == asksByAddress)
        #expect(decide(flow(cloudd, tcp: false), ask) == .drop(reason: "no_host"))
        #expect(decide(flow(cloudd), blockAll) == .drop(reason: "no_host"))
        #expect(decide(flow(cloudd, port: 443), blockAll) == .readServerName)
        #expect(decide(flow(cloudd, "p01-ckdatabase.icloud.com", port: 8443), ask) == .allow(reason: "apple_service"))
        // Code with a Team ID, and ad hoc code.
        let tool = signed("com.example.tool", "ABCDE12345")
        #expect(decide(flow(tool), ask) == asksByAddress)
        #expect(decide(flow(tool), blockAll) == .drop(reason: "no_rule"))
        let adHoc = IdentityResolution.adHoc(cdhash: String(repeating: "ab", count: 20))
        #expect(decide(flow(adHoc), ask) == asksByAddress)
        #expect(decide(flow(adHoc), blockAll) == .drop(reason: "adhoc_code"))
    }

    @Test func aPeerReachesNoOtherAddressThisWay() throws {
        let ask = try snapshot(.ask), blockAll = try snapshot(.blockAll)
        // A global address, a unique local one, the site-local range next to fe80::/10, and IPv4's
        // link-local range, which is not the link between Apple's devices.
        for address in ["2001:db8::1", "fd7a:115c:a1e0::1", "fec0::1", "169.254.10.20", "192.168.1.20"] {
            for id in peers {
                let peer = signed(id, nil)
                #expect(decide(flow(peer, address: address), ask) == asksByAddress, "\(id) \(address)")
                #expect(decide(flow(peer, tcp: false, address: address), ask) == .drop(reason: "no_host"), "\(id) \(address)")
                #expect(decide(flow(peer, address: address), blockAll) == droppedInBlockAll(id), "\(id) \(address)")
            }
        }
        // identityservicesd's hosts in the table still pass as the table's, with their address checked.
        let ids = signed("com.apple.identityservicesd", nil)
        #expect(decide(flow(ids, "identity.ess.apple.com", port: 8443, address: "17.250.1.1"), ask) == .allow(reason: "apple_service"))
        #expect(decide(flow(ids, "identity.ess.apple.com", port: 8443, address: "17.250.1.1"), ask, answering(.mismatch))
            == .drop(reason: "address_mismatch;no_dns_names"))
    }

    @Test func turningTheAppleServicesOffTurnsThisOffToo() throws {
        let ask = try snapshot(.ask, "apple_services = false"), blockAll = try snapshot(.blockAll, "apple_services = false")
        for id in peers {
            let peer = signed(id, nil)
            #expect(decide(flow(peer), ask) == asksByAddress, "\(id)")
            #expect(decide(flow(peer, tcp: false), ask) == .drop(reason: "no_host"), "\(id)")
            #expect(decide(flow(peer), blockAll) == .drop(reason: "no_rule"), "\(id)")
            #expect(decide(flow(peer, port: 443), blockAll) == .drop(reason: "no_rule"), "\(id)")
        }
        let explicit = try snapshot(.blockAll, "apple_services = true")
        #expect(decide(flow(signed(peers[0], nil)), explicit) == passes)
    }

    @Test func aRuleStillComesFirst() throws {
        // The owner's own address rule for the daemon shows its line, as for any rule.
        let text = peerRules() + "\n\n[[allow]]\napp = \"com.apple.identityservicesd\"\nhosts = [\"fe80::/10\"]\n"
        let ruled = try ProviderConfiguration(generation: 3, mode: .ask, configText: text)
        #expect(decide(flow(signed(peers[0], nil)), ruled) == .allow(reason: "rule_line_8;address"))
        #expect(decide(flow(signed(peers[1], nil)), ruled) == passes)
    }

    @Test func acceptAllsDryRunCountsItAmongAppleServices() throws {
        let acceptAll = try snapshot(.acceptAll)
        for id in peers {
            #expect(decide(flow(signed(id, nil)), acceptAll) == .allow(reason: "accept_all"))
            #expect(FilterPolicy.dryRun(flow(signed(id, nil)), snapshot: acceptAll) == "apple_service;link_local", "\(id)")
            #expect(FilterPolicy.dryRun(flow(signed(id, "ABCDE12345")), snapshot: acceptAll) == "ask", "\(id)")
        }
        // `blackice report` sums the dry run's label up with the table's.
        let prefix = "2026-12-06 10:12:01.123 Df com.valentorassa.blackice.filter[13097:c678b] " +
            "[com.valentorassa.blackice.filter:flows] flow "
        let report = FlowReport(logText: [
            prefix + "allow accept_all app=apple/com.apple.identityservicesd would=apple_service;link_local <private>",
            prefix + "allow accept_all app=apple/com.apple.geod would=apple_service;server_name <private>",
        ].joined(separator: "\n"))
        #expect(report.summary(last: "1h").contains("  2  would go through (Apple services 2)"))
    }
}
