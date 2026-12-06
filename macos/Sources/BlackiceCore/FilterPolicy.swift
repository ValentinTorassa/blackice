import Foundation

// The extension's decision for one flow, as a pure function. Sources/BlackiceFilter turns the
// verdict into NetworkExtension verdicts; everything that decides lives here and is unit-tested.
//
// - accept-all allows every flow (and the extension logs it);
// - block-all allows a flow only when an [[allow]] rule names its verified signing identity, or
//   the cdhash of ad hoc code, and its host, and the flow's address is among the host's answers
//   from the system resolver. The built-in table of macOS services (AppleServices) counts like a
//   rule unless blackice.toml turns it off, a rule with hosts = ["*"] allows everything its app
//   does, with no host or address check, and an address or CIDR entry allows the addresses it
//   holds, by address. With that table on, three of Apple's daemons also reach a link-local
//   address (fe80::/10) with no rule: the link to the owner's other devices
//   (AppleServices.peers, `apple_service;link_local`);
// - ask allows what block-all allows, plus what a current approval names (with the same address
//   check), and pauses the rest to ask, but drops an app and host whose denial is still
//   remembered (`denied;remembered`: 10 minutes after a first denial, up to 24 hours once they
//   were denied again and again) instead of asking again. Ad hoc signed code has no signing identity,
//   so it is named by its cdhash: in ask mode always, in block-all when a cdhash rule names it.
//   A cdhash rule never counts for an interpreter (Interpreters): its flows are decided as if
//   the rule were not there, with `;interpreter` after the reason. A TCP flow with no name at
//   all is asked about by its address, and an approval for that address allows it; a UDP one
//   is not.
// A host or address that does not check out is "no rule or approval matches", never an error.
// In every mode, inbound flows pass (only outbound connections are filtered) and Apple's
// resolver may reach port 53, since rules name hosts and need name lookups to work, and its
// multicast DNS (port 5353 of 224.0.0.251 and ff02::fb) passes as `mdns`. Loopback
// destinations pass too, unless blackice.toml says loopback = false.
// In ask and block-all the extension also reads the resolver's DNS responses, passing every
// byte, to learn which names each address was given for (DNSMessage.swift). A flow with no host
// name whose address was given for exactly one name is decided on that name.
// A TCP flow on the TLS port that a host rule, the Apple services table or an approval would
// allow passes only once its ClientHello has been read: the server name must be the flow's host
// (from the system or from a DNS answer), or a host covered by itself. A hello with Encrypted
// Client Hello is judged on its server name in the clear, and its verdict's reason ends in ";ech".
// A [[deny]] rule comes before all of this in ask and block-all: a flow whose code and host,
// server name or address it names is dropped (`deny_rule_line_N`), whatever a rule, the table or
// an approval says.

public enum FlowDirection: Sendable {
    case outbound, inbound, unknown
}

public struct FlowFacts: Equatable, Sendable {
    public let direction: FlowDirection
    /// The code that opened the flow, checked by `CodeIdentity`.
    public let identity: IdentityResolution
    /// TCP or UDP over IPv4 or IPv6.
    public let internetSocket: Bool
    public let tcp: Bool
    /// The host name the system attached to the flow, if any. Chosen by the app, so it counts
    /// only once the remote address checks out against it. nil also when that name is only the
    /// remote address written out, as for an app that opened https://100.66.32.75/.
    public let hostname: String?
    public let port: UInt16?
    /// The address the flow connects to.
    public let remoteAddress: IPAddress?
    /// The process that opened the socket, when it is not the app the flow is for. mDNSResponder
    /// looks names up on behalf of apps, and macOS reports those DNS flows under the app.
    public let process: IdentityResolution?
    /// The names, normalized, that the system resolver's recent answers gave `remoteAddress`
    /// for, as the extension saw them in its DNS responses (DNSNameTable). Each came with the
    /// address, so it passes the host and address check for this flow.
    public let dnsNames: Set<String>
    /// The names that are aliases of one in `dnsNames`, through CNAME records the extension saw
    /// in those responses (DNSNameTable.aliases). Each passes the host and address check for this
    /// flow too; none of them names a flow that has no host name (`dnsName`).
    public let dnsAliases: Set<String>
    /// For ad hoc code, the path of the executable as the kernel has it (CodeIdentity.kernelPath):
    /// a cdhash rule never counts for an interpreter, told by this file's name (`Interpreters`).
    /// nil for other code, and when the kernel does not say.
    public let executablePath: String?
    /// For an interpreter, the script its command line names: an answer for its event covers only
    /// that script, and an approval counts for this flow only when it covers it (ScriptScope).
    /// `.any` for other code.
    public let scriptScope: ScriptScope
    /// For an interpreter whose process wrote a title over its arguments, that title
    /// (ProcessArguments.title). Its event shows it; no decision reads it, and an answer covers
    /// the interpreter running no script it names, whatever its title.
    public let title: String?
    /// The hosts in `dnsNames` or `dnsAliases` that no DNS answer of this run gave the address:
    /// the last run checked them for this app, address and port, each at this time of day
    /// (VerifiedFlows.facts). A flow let through on one was not checked by this run.
    public let restored: [String: Double]
    /// The host whose address passed the check when the flow started: its host name from the
    /// system, once that decision held it for its TLS hello or asked about it with its address
    /// matching (FilterPolicy.checkedAtConnect). Frozen then, like `dnsNames`: the hello names
    /// that host as already checked. Empty for any other flow.
    public internal(set) var checkedHosts: Set<String>
    /// The `blackice run` the flow's process is in (RunScopes.attribute), whose log gets a copy of
    /// each of its log lines. No decision reads it.
    public let run: RunTag?

    public init(direction: FlowDirection, identity: IdentityResolution, internetSocket: Bool, tcp: Bool,
                hostname: String?, port: UInt16?, remoteAddress: IPAddress?, process: IdentityResolution? = nil,
                dnsNames: Set<String> = [], dnsAliases: Set<String> = [], executablePath: String? = nil,
                scriptScope: ScriptScope = .any, title: String? = nil, restored: [String: Double] = [:],
                checkedHosts: Set<String> = [], run: RunTag? = nil) {
        self.direction = direction
        self.identity = identity
        self.process = process
        self.internetSocket = internetSocket
        self.tcp = tcp
        if let remoteAddress, let hostname, IPAddress(hostname) == remoteAddress {
            self.hostname = nil
        } else {
            self.hostname = hostname
        }
        self.port = port
        self.remoteAddress = remoteAddress
        self.dnsNames = dnsNames
        self.dnsAliases = dnsAliases
        self.executablePath = executablePath
        self.scriptScope = scriptScope
        self.title = title
        self.restored = restored
        self.checkedHosts = checkedHosts
        self.run = run
    }

    /// The one name the remote address was given for, when there is exactly one. Several
    /// names (a shared CDN address) name nothing.
    public var dnsName: String? {
        guard remoteAddress != nil, dnsNames.count == 1 else { return nil }
        return dnsNames.first
    }
}

public enum FlowVerdict: Equatable, Sendable {
    case allow(reason: String)
    case drop(reason: String)
    /// Hold the flow, read its TLS ClientHello and decide again on the server name.
    case readServerName
    /// Pause the flow, look the host up with the system resolver, then decide again.
    case resolveHost(String)
    /// Ask mode: pause the flow and raise an event, or join the one already pending for the same
    /// app, host and port. With `addressMatches` false an approval does not release this flow.
    case ask(reason: String, addressMatches: Bool)
    /// The system resolver's DNS flow in ask and block-all: allow it, and read its responses to
    /// learn which names its addresses were given for. Every byte passes unchanged.
    case learnNames

    public var reason: String {
        switch self {
        case .allow(let reason), .drop(let reason), .ask(let reason, _): return reason
        case .readServerName: return "reading_server_name"
        case .resolveHost: return "resolving_host"
        case .learnNames: return "system_resolver"
        }
    }

    /// An allow, drop or ask with `suffix` after its reason; any other verdict unchanged.
    func adding(_ suffix: String) -> FlowVerdict {
        switch self {
        case .allow(let reason): return .allow(reason: reason + suffix)
        case .drop(let reason): return .drop(reason: reason + suffix)
        case .ask(let reason, let addressMatches): return .ask(reason: reason + suffix, addressMatches: addressMatches)
        case .readServerName, .resolveHost, .learnNames: return self
        }
    }
}

/// What the policy needs to know besides the flow and the configuration.
public struct PolicyContext {
    /// Whether a current approval names this app and host (normalized). Only ask mode asks.
    public let approved: (AppIdentity, String) -> Bool
    /// What is known about this host (normalized) and the flow's address. `lookupFailed` decides
    /// as `mismatch` does, and the drop's reason says so: it comes with the check that decided,
    /// from one read of the host's answers.
    public let address: (String, IPAddress?) -> AddressCheck
    /// Whether a denial of this app and host is still remembered (AskState.denials). Only ask
    /// mode asks, so only ask mode looks: such a flow is dropped instead of asked about.
    public let denied: (AppIdentity, String) -> Bool

    public init(approved: @escaping (AppIdentity, String) -> Bool,
                address: @escaping (String, IPAddress?) -> AddressCheck,
                denied: @escaping (AppIdentity, String) -> Bool = { _, _ in false }) {
        self.approved = approved
        self.address = address
        self.denied = denied
    }
}

public enum FilterPolicy {
    /// Apple's resolver, the only code allowed to reach DNS in block-all without a rule.
    public static let systemResolver = SigningIdentity(signingID: "com.apple.mDNSResponder", teamID: nil)
    public static let dnsPort: UInt16 = 53
    /// DNS over TLS, and over QUIC on UDP (RFC 7858, RFC 9250).
    public static let encryptedDNSPort: UInt16 = 853
    /// The port where a missing host name is read from the TLS server name.
    public static let tlsPort: UInt16 = 443
    /// Multicast DNS (RFC 6762), which the system resolver sends to 224.0.0.251 and ff02::fb.
    public static let multicastDNSPort: UInt16 = 5353
    /// Those two groups, as `IPAddress.bytes`.
    private static let multicastDNSGroups: [[UInt8]] = [
        [224, 0, 0, 251],
        [0xFF, 0x02] + [UInt8](repeating: 0, count: 13) + [0xFB],
    ]
    /// Ask mode's limit for a paused flow the server already sees as connected, or a UDP flow.
    /// Servers close a TCP connection that sends no TLS hello (GitHub after 11 s, Cloudflare
    /// after 15 s, measured on 3 November 2026), and macOS drops a UDP flow paused for 10 s. The
    /// flow is dropped with `hold_expired` and its event stays open until the deadline, so an
    /// approval covers the app's next try.
    public static let connectedHoldSeconds: TimeInterval = 8
    /// Ask mode's reason for a flow whose app and host were denied and the denial is still
    /// remembered: dropped with no event, where it would have been asked about.
    public static let rememberedDenial = "denied;remembered"

    /// The verdict for a new flow. With no configuration installed, nothing passes.
    public static func decide(_ flow: FlowFacts, snapshot: ProviderConfiguration?, context: PolicyContext) -> FlowVerdict {
        guard let snapshot else { return .drop(reason: "configuration_unavailable") }
        if flow.direction == .inbound { return .allow(reason: "inbound_not_filtered") }
        if flow.port == dnsPort,
           flow.identity == .verified(systemResolver) || flow.process == .verified(systemResolver) {
            return snapshot.mode == .acceptAll ? .allow(reason: "system_resolver") : .learnNames
        }
        // Loopback, before the app is identified or any host is looked at: what listens there is
        // on this Mac, and its own connections out are filtered under its own identity.
        if snapshot.config.loopback, flow.remoteAddress?.isLoopback == true { return .allow(reason: "loopback") }
        if snapshot.mode == .acceptAll { return .allow(reason: "accept_all") }
        if isMulticastDNS(flow) { return .allow(reason: "mdns") }
        // The resolver's encrypted DNS, on 443 (HTTPS, or HTTP/3 over UDP) or 853, which macOS tries
        // on its own when a resolver offers it. Its answers cannot be read, and they are what names
        // the addresses that apps connect to, so it is dropped at once, with no event, and macOS
        // goes back to plain DNS on port 53. A rule for the resolver lets it through.
        if flow.port == tlsPort || flow.port == encryptedDNSPort,
           flow.identity == .verified(systemResolver) || flow.process == .verified(systemResolver),
           !snapshot.config.allow.contains(where: { $0.names(systemResolver) }) {
            return .drop(reason: "encrypted_dns")
        }
        // From here on the app counts, and its verdict says when rules naming it were set aside.
        let aside = setAside(flow, snapshot.config)
        return decideApp(flow, snapshot, context, aside: aside).adding(aside)
    }

    /// The system resolver's multicast DNS: UDP from mDNSResponder, or sent by it for an app, to
    /// port 5353 of 224.0.0.251 or ff02::fb, on any interface. It carries the `.local` names and
    /// the discovery of AirDrop, AirPlay and printers; dropped as `no_host` or `no_rule`, about
    /// 170 such flows an hour on the owner's Mac, those stopped working. Its answers come back
    /// inbound, which passes anyway. Any other app's flow to those groups, and the resolver's to
    /// another address or port (unicast 5353 included), is decided as before.
    private static func isMulticastDNS(_ flow: FlowFacts) -> Bool {
        guard flow.internetSocket, !flow.tcp, flow.port == multicastDNSPort,
              let address = flow.remoteAddress, multicastDNSGroups.contains(address.bytes) else { return false }
        return flow.identity == .verified(systemResolver) || flow.process == .verified(systemResolver)
    }

    /// `decide` for a flow that nothing lets through or drops before its app is looked at.
    private static func decideApp(_ flow: FlowFacts, _ snapshot: ProviderConfiguration, _ context: PolicyContext,
                                  aside: String) -> FlowVerdict {
        guard let identity = nameable(flow, snapshot, aside: aside) else { return .drop(reason: identityReason(flow.identity)) }
        let rules = aside.isEmpty ? identity : nil
        guard flow.internetSocket else { return .drop(reason: "unsupported_socket") }
        if let verdict = denyRule(identity, flow, serverName: nil, snapshot) { return verdict }
        if let verdict = anyHost(rules, snapshot) ?? byAddressRule(rules, flow, snapshot) { return verdict }
        if let verdict = applePeer(identity, flow, snapshot) { return verdict }
        let tls = flow.tcp && flow.port == tlsPort
        if let raw = flow.hostname {
            guard let host = normalizeHost(raw) else { return .drop(reason: "hostname_invalid") }
            let verdict = named(identity, rules, host: host, flow, snapshot, context, suffix: "")
            // The app chose this host name. On the TLS port the server name it sends picks the
            // site behind the address, so it is read before the flow passes, as for a DNS name.
            if tls, case .allow = verdict { return .readServerName }
            return verdict
        }
        // No host name from the system. Ask mode reads the TLS server name to have a host to ask
        // about, and asks about a TCP flow's address when there is none to read; block-all reads it only
        // when a rule or the Apple services table could match this app.
        // The system resolver gave the address for exactly one name: decide on that name now.
        if let name = flow.dnsName, let verdict = dnsNamed(identity, rules, name: name, tls: tls, snapshot, context) {
            return verdict
        }
        if snapshot.mode == .ask { return tls ? .readServerName : byAddress(identity, flow, context) }
        let hasRule = hasRuleOrService(identity, rules, snapshot.config)
        if hasRule && tls { return .readServerName }
        return .drop(reason: hasRule ? "no_host" : "no_rule")
    }

    /// The verdict once the ClientHello of a held flow has been read.
    public static func decide(_ flow: FlowFacts, serverName result: TLSHelloResult,
                              snapshot: ProviderConfiguration?, context: PolicyContext) -> FlowVerdict {
        guard let snapshot else { return .drop(reason: "configuration_unavailable") }
        switch result {
        case .needMore:
            return .readServerName
        case .deny(let reason):
            // A hello with no server name, on a flow with no name before it either: ask mode asks
            // about the address, as off port 443. A client that connects to an address sends no
            // server name (RFC 6066 has no place for one), as `curl https://100.66.32.75/` does.
            if reason == "sni_missing", snapshot.mode == .ask, flow.hostname == nil, flow.dnsName == nil,
               let identity = flow.identity.appIdentity {
                // An address rule set aside would have let it through before its hello: it says so.
                let aside = setAside(flow, snapshot.config)
                let verdict = byAddress(identity, flow, context)
                if case .drop(let why) = verdict { return .drop(reason: (why == rememberedDenial ? why : reason) + aside) }
                return verdict.adding(";sni_missing" + aside)
            }
            return .drop(reason: reason)
        case .serverName(let name, let encrypted):
            if snapshot.mode == .acceptAll { return .allow(reason: "accept_all") }
            let aside = setAside(flow, snapshot.config)
            guard let identity = nameable(flow, snapshot, aside: aside) else {
                return .drop(reason: identityReason(flow.identity) + aside)
            }
            let rules = aside.isEmpty ? identity : nil
            if let verdict = denyRule(identity, flow, serverName: name, snapshot) { return verdict.adding(aside) }
            if let verdict = anyHost(rules, snapshot) ?? byAddressRule(rules, flow, snapshot) { return verdict }
            if let verdict = applePeer(identity, flow, snapshot) { return verdict }
            // Encrypted Client Hello (ECH): the server name in the clear is then the provider's
            // public front end (cloudflare-ech.com, say), and the site the connection reaches is
            // in the encrypted inner hello, which blackice cannot read. The outer name is judged
            // like any server name: it must be the flow's host, or be covered itself with its own
            // address check. A decoy ECH extension (GREASE, which Chrome sends when it has no ECH
            // key) leaves the real host there, so it passes as before. What remains: a rule or an
            // approval for a front-end name covers every site behind it, for that app; and the
            // app writes the outer name itself, so where the provider decrypts ECH whatever that
            // name says, any covered name it hosts can serve as the front end. Reasons say ";ech".
            let verdict = serverNamed(identity, rules, name, flow, snapshot, context)
            return (encrypted ? verdict.adding(";ech") : verdict).adding(aside)
        }
    }

    /// A held flow's server name, read in the clear.
    private static func serverNamed(_ identity: AppIdentity, _ rules: AppIdentity?, _ name: String, _ flow: FlowFacts,
                                    _ snapshot: ProviderConfiguration, _ context: PolicyContext) -> FlowVerdict {
        guard let host = normalizeHost(name) else { return .drop(reason: "server_name_invalid") }
        // The flow's host before its hello: the host name from the system, or the one name the
        // resolver gave the address for.
        let claimed: String?
        if let raw = flow.hostname {
            guard let named = normalizeHost(raw) else { return .drop(reason: "hostname_invalid") }
            claimed = named
        } else {
            claimed = flow.dnsName
        }
        // The app named one host and names another server in its hello, perhaps on the same CDN
        // address: that server name passes only if a rule or an approval covers it (and the
        // address checks out), never by asking.
        if let claimed, host != claimed {
            guard covers(identity, rules, host, snapshot, context) else { return .drop(reason: "server_name_mismatch") }
            let verdict = named(identity, rules, host: host, flow, snapshot, context, suffix: ";server_name")
            switch verdict {
            case .allow, .resolveHost: return verdict
            default: return .drop(reason: "server_name_mismatch")
            }
        }
        // The flow's own host: a host name from the system was checked as the flow started
        // (`checkedHosts`), and a name from a DNS answer came with the address.
        return named(identity, rules, host: host, flow, snapshot, context, suffix: ";server_name",
                     recheck: flow.hostname != nil)
    }

    /// A [[deny]] rule of the owner's for this code: the flow is dropped, with no event, no lookup
    /// and no remembered denial, whatever else names it. Looked at before the [[allow]] rules,
    /// the Apple services table and the approvals, so it beats each of them, and looked at with
    /// everything that names the flow's destination at that moment: its remote address, against
    /// the rule's address and CIDR entries; the host name from the system and the one name DNS
    /// answers gave the address; and, once the ClientHello was read, its server name, which is
    /// the site the connection reaches. `hosts = ["*"]` names them all. A name that does not
    /// normalize names nothing, and the flow is then decided as before (`hostname_invalid`).
    ///
    /// `identity` is the code itself, also when the [[allow]] rules for its cdhash are set aside
    /// because it is an interpreter (`setAside`): refusing an interpreter every script it runs
    /// lets nothing through, so a deny rule counts for it.
    ///
    /// What it does not see: a TLS connection with no name from the system or from DNS has only
    /// its address until its hello is read, so an [[allow]] address or CIDR entry that holds that
    /// address lets it through before any [[deny]] by name could match its server name.
    /// `BlackiceConfig` refuses the same thing for `hosts = ["*"]`, which covers every address.
    /// Nor a connection decided before rules are: inbound, the system resolver's DNS, loopback.
    private static func denyRule(_ identity: AppIdentity, _ flow: FlowFacts, serverName: String?,
                                 _ snapshot: ProviderConfiguration) -> FlowVerdict? {
        let config = snapshot.config
        guard !config.deny.isEmpty else { return nil }
        var rule = flow.remoteAddress.flatMap { config.denyRule(for: identity, address: $0) }
            ?? config.anyHostDenyRule(for: identity)
        for name in [serverName, flow.hostname, flow.dnsName] where rule == nil {
            guard let host = name.flatMap(normalizeHost) else { continue }
            rule = config.denyRule(for: identity, host: host)
        }
        return rule.map { .drop(reason: denyRuleReason + String($0.line)) }
    }

    /// What the reason of a flow that a [[deny]] rule drops starts with; the line of the rule's
    /// header in blackice.toml follows (`deny_rule_line_12`).
    public static let denyRuleReason = "deny_rule_line_"

    /// What an approval is refused with when a [[deny]] rule of the installed configuration names
    /// its app and host: the rule would go on dropping the connections, so "Approved" would say
    /// something that is not so. nil when no rule names the pair, and for a denial. The rule is
    /// the owner's own writing, loaded with Touch ID, so only taking it out of the file undoes it.
    /// It is for a person's answer, from the command or the menu: an agent is never asked about
    /// such a pair, and an answer of its that named one would be refused the same way.
    public static func denyRuleRefusal(_ request: AnswerRequest, snapshot: ProviderConfiguration?) -> AnswerReply? {
        guard request.kind == .approve, let config = snapshot?.config, let identity = request.identity,
              let rule = config.denyRule(for: identity, host: request.host) else { return nil }
        return AnswerReply(status: .refused, reason: "deny_rule",
                           message: "line \(rule.line) of blackice.toml denies \(identity.name) → \(request.host): "
                               + "take that [[deny]] rule out and run blackice start")
    }

    /// A rule with hosts = ["*"] for the code `rules` names allows it outright: no host name is
    /// needed and no address is checked. Checked before anything looks at the host, so a VPN
    /// client or DNS proxy that connects by address is allowed instead of dropped as `no_host`.
    private static func anyHost(_ rules: AppIdentity?, _ snapshot: ProviderConfiguration) -> FlowVerdict? {
        guard let rules, let rule = snapshot.config.anyHostRule(for: rules) else { return nil }
        return .allow(reason: "rule_line_\(rule.line)")
    }

    /// A rule whose address or CIDR entry holds the flow's remote address allows it by that
    /// address, with or without a host name. The rule names the destination itself, so no lookup
    /// applies, and on the TLS port the server name is not read: like `*`, it covers whatever site
    /// the app reaches at that address.
    private static func byAddressRule(_ rules: AppIdentity?, _ flow: FlowFacts,
                                      _ snapshot: ProviderConfiguration) -> FlowVerdict? {
        guard let rules, let address = flow.remoteAddress,
              let rule = snapshot.config.addressRule(for: rules, address: address) else { return nil }
        return .allow(reason: "rule_line_\(rule.line);address")
    }

    /// One of Apple's daemons that talk to the owner's other devices (`AppleServices.peers`), to a
    /// link-local address: allowed by that address, in ask and block-all, unless blackice.toml
    /// turns the Apple services table off. Like a rule's address entry, it is checked before
    /// anything looks at the host: TCP or UDP, on any port, with or without a host name, with no
    /// lookup, and on the TLS port with no server name read, since nothing names what answers at
    /// such an address. The flow gives the address no interface, so this covers it on every link.
    /// Only Apple's own code: the same identifier with a Team ID is asked about or dropped like
    /// any app.
    private static func applePeer(_ identity: AppIdentity, _ flow: FlowFacts,
                                  _ snapshot: ProviderConfiguration) -> FlowVerdict? {
        guard snapshot.config.appleServices, case .signed(let signing) = identity,
              AppleServices.reachesPeers(signing), flow.internetSocket,
              flow.remoteAddress?.isLinkLocal == true else { return nil }
        return .allow(reason: "apple_service;link_local")
    }

    /// Ask mode, a TCP flow with no name: no host name from the system, not exactly one name from
    /// DNS answers, and no server name to read. It is asked about by its address, which is its
    /// destination, so no lookup applies and an approval for that address allows it. A link-local
    /// address is asked about with no interface, since the flow gives none (IPAddress.destination):
    /// its approval covers the address on every interface. Dropped as before, with no event: UDP
    /// (WebRTC, games, discovery and QUIC would flood the hooks with events that get denied
    /// anyway; address rules and `*` allow it); a multicast or broadcast destination; and a flow
    /// with no port.
    private static func byAddress(_ identity: AppIdentity, _ flow: FlowFacts, _ context: PolicyContext) -> FlowVerdict {
        guard flow.tcp, let address = flow.remoteAddress, !address.isMulticastOrBroadcast,
              flow.port != nil else { return .drop(reason: "no_host") }
        if context.approved(identity, address.destination) { return .allow(reason: "approval;address") }
        if context.denied(identity, address.destination) { return .drop(reason: rememberedDenial) }
        return .ask(reason: "no_rule;address", addressMatches: true)
    }

    /// Accept-all's dry run of ask mode, for the flow log only: what ask mode, with the same rules
    /// and the Apple services table, would decide when this flow starts. nil unless `snapshot` is
    /// in accept-all, which still allows the flow at once and holds, reads, looks up and asks
    /// nothing for it. The label is the reason of an allow (`rule_line_3`, `apple_service`,
    /// `loopback`), `ask`, `drop:<reason>`, `read_server_name` or `system_resolver`.
    ///
    /// It is `decide` on the snapshot seen in ask mode, with what accept-all knows: no approval or
    /// denial counts, every address is taken to match its host (nothing is looked up), and no DNS
    /// answer is read, so a flow with no host name from the system is judged by its address. A
    /// flow on the TLS port that names its host and that a rule or the table covers is judged as
    /// if its hello named that host (`rule_line_3;server_name`); one with no host name would have
    /// its hello read first, and only then be decided (`read_server_name`).
    public static func dryRun(_ flow: FlowFacts, snapshot: ProviderConfiguration) -> String? {
        guard snapshot.mode == .acceptAll else { return nil }
        let ask = snapshot.viewed(in: .ask)
        let context = PolicyContext(approved: { _, _ in false }, address: { _, _ in .match })
        var verdict = decide(flow, snapshot: ask, context: context)
        if verdict == .readServerName, let host = flow.hostname ?? flow.dnsName {
            verdict = decide(flow, serverName: .serverName(host), snapshot: ask, context: context)
        }
        switch verdict {
        case .allow(let reason): return reason
        case .drop(let reason): return "drop:" + reason
        case .ask: return "ask"
        case .readServerName: return "read_server_name"
        case .learnNames: return "system_resolver"
        // Not with every address taken to match; kept for completeness.
        case .resolveHost: return "resolve_host"
        }
    }

    /// The host an event names for a flow that ask mode pauses: the server name read from its
    /// hello, else the host name from the system, else the one name DNS answers gave its address,
    /// else the address itself as `IPAddress.destination` prints it. nil when none can name it.
    public static func eventHost(_ flow: FlowFacts, serverName: String?) -> String? {
        if let name = serverName ?? flow.hostname ?? flow.dnsName { return normalizeHost(name) }
        return flow.remoteAddress?.destination
    }

    /// What the next run may take as checked (VerifiedFlows): for a UDP flow that `verdict` lets
    /// through because a rule, the Apple services table or an approval names its host, the app and
    /// the destination. The host is the one whose address checked out: the host name from the
    /// system, else the one name DNS answers gave the address. `checkedAt` is nil when this run
    /// checked the pair, and the time of the last run's check when the flow passed on a name that
    /// run supplied (`FlowFacts.restored`). nil for any other flow or verdict: TCP, accept-all,
    /// loopback, a link-local address with or without its interface (a saved one has none), a flow
    /// asked about by its address, and a flow that a `*` rule or an address rule covers whatever
    /// its name, since nothing checked that name.
    public static func verified(_ flow: FlowFacts, _ verdict: FlowVerdict, snapshot: ProviderConfiguration?)
        -> (app: AppIdentity, destination: VerifiedFlows.Destination, checkedAt: Double?)? {
        guard case .allow(let reason) = verdict, let snapshot, snapshot.mode != .acceptAll,
              flow.direction == .outbound, flow.internetSocket, !flow.tcp,
              let app = flow.identity.appIdentity, let address = flow.remoteAddress, !address.isLinkLocal,
              let port = flow.port, port > 0,
              let host = flow.hostname.flatMap(normalizeHost) ?? flow.dnsName else { return nil }
        guard ["rule_line_", "apple_service", "approval", "approved"].contains(where: reason.hasPrefix),
              !reason.contains(";address"),
              snapshot.config.anyHostRule(for: app) == nil,
              snapshot.config.addressRule(for: app, address: address) == nil else { return nil }
        return (app, VerifiedFlows.Destination(host: host, address: address, port: port), flow.restored[host])
    }

    /// Whether a rule names the code `rules` names (for any host), or the Apple services table
    /// covers this app.
    private static func hasRuleOrService(_ identity: AppIdentity, _ rules: AppIdentity?, _ config: BlackiceConfig) -> Bool {
        if let rules, config.hasRule(for: rules) { return true }
        guard config.appleServices, case .signed(let signing) = identity else { return false }
        return AppleServices.covers(signing)
    }

    /// Whether the Apple services table lets this app reach this host. Only Apple's signed code is in it.
    private static func appleService(_ identity: AppIdentity, _ host: String, _ config: BlackiceConfig) -> Bool {
        guard config.appleServices, case .signed(let signing) = identity else { return false }
        return AppleServices.allows(signing, host: host)
    }

    /// A flow with no host name from the system whose address the resolver gave for exactly one
    /// name. That name came with the address, so the address check is met. Rules and approvals
    /// for it count; on the TLS port the ClientHello is still read, and a server name other than
    /// this one must be covered by itself. Ask mode asks about the name before the app has sent
    /// anything. nil in block-all when nothing covers the name: the server name may still be read.
    private static func dnsNamed(_ identity: AppIdentity, _ rules: AppIdentity?, name: String, tls: Bool,
                                 _ snapshot: ProviderConfiguration, _ context: PolicyContext) -> FlowVerdict? {
        let line = rules.flatMap { snapshot.config.allowRule(for: $0, host: name) }?.line
        let service = line == nil && appleService(identity, name, snapshot.config)
        let ask = snapshot.mode == .ask
        if line != nil || service || (ask && context.approved(identity, name)) {
            if tls { return .readServerName }
            let reason = line.map { "rule_line_\($0)" } ?? (service ? "apple_service" : "approval")
            return .allow(reason: reason + ";dns_name")
        }
        guard ask else { return nil }
        return context.denied(identity, name) ? .drop(reason: rememberedDenial) : .ask(reason: "no_rule", addressMatches: true)
    }

    /// Whether a rule, the Apple services table, or in ask mode a current approval, names this app
    /// and host.
    private static func covers(_ identity: AppIdentity, _ rules: AppIdentity?, _ host: String,
                               _ snapshot: ProviderConfiguration, _ context: PolicyContext) -> Bool {
        if let rules, snapshot.config.allowRule(for: rules, host: host) != nil { return true }
        if appleService(identity, host, snapshot.config) { return true }
        return snapshot.mode == .ask && context.approved(identity, host)
    }

    /// A flow paused by ask mode is held until its event's deadline, except one the server
    /// already sees as connected, or a UDP flow, which gets `connectedHoldSeconds`. That is a
    /// flow paused after its TLS hello was read, and a TCP flow on the TLS port with no host
    /// name from the system. Such an app connected with BSD sockets, and in XNU's published
    /// source (tcp_usr_connect, soisconnected) connect() sends the SYN at once; a pending first
    /// verdict only keeps the app from seeing the connection, so the server's clock is running.
    /// nil: the whole timeout.
    public static func holdLimit(_ flow: FlowFacts, afterServerName: Bool) -> TimeInterval? {
        if afterServerName || !flow.tcp || (flow.hostname == nil && needsServerName(flow)) { return connectedHoldSeconds }
        return nil
    }

    /// Whether a flow decided with the configuration of `generation` may still start to wait, for
    /// a lookup or an event, or be let through by an answer. Installing a configuration ends
    /// every paused flow (`afterChange`), but a flow callback that read the snapshot
    /// before the change can reach the pending list after that drop, and an answer taken just
    /// before the change can be applied after it. Such a flow is dropped the same way.
    public static func isCurrent(_ generation: UInt64, installed: ProviderConfiguration?) -> Bool {
        installed.map { $0.generation == generation } ?? false
    }

    /// A flow that waits, paused or held, when another configuration is installed. The new one
    /// decides it again, with no approval (an answer given under the old configuration never lets
    /// a flow through under the new one) and the host answers cached now, looking nothing up. A
    /// verdict that allows it outright lets it go, with that verdict's reason and
    /// `;configuration_changed` (`accept_all;configuration_changed`): accept-all, a rule, the Apple
    /// services table, loopback. Anything else drops it, as every such flow was before
    /// (`configuration_changed`): a verdict that would ask, look the host up or read the server
    /// name first. `serverName` is the one read from a flow paused after its hello.
    public static func afterChange(_ flow: FlowFacts, serverName: String?, echPresent: Bool,
                                   snapshot: ProviderConfiguration?,
                                   address: @escaping (String, IPAddress?) -> AddressCheck) -> FlowVerdict {
        let dropped = FlowVerdict.drop(reason: "configuration_changed")
        guard let snapshot else { return dropped }
        let context = PolicyContext(approved: { _, _ in false }, address: address)
        let verdict = serverName.map {
            decide(flow, serverName: .serverName($0, echPresent: echPresent), snapshot: snapshot, context: context)
        } ?? decide(flow, snapshot: snapshot, context: context)
        guard case .allow = verdict else { return dropped }
        return verdict.adding(";configuration_changed")
    }

    /// The releases of an answer or a deadline as they apply now: an allow for a flow decided
    /// with another configuration than the installed one becomes a drop (`configuration_changed`).
    public static func current<Flow>(_ releases: [Release<Flow>], installed: ProviderConfiguration?,
                                     generation: (Flow) -> UInt64) -> [Release<Flow>] {
        releases.map { release in
            guard release.allow, !isCurrent(generation(release.flow), installed: installed) else { return release }
            return Release(flow: release.flow, allow: false, reason: "configuration_changed", eventID: release.eventID)
        }
    }

    /// A TCP flow on the TLS port: a host rule, the Apple services table or an approval allows it
    /// only once its ClientHello has been read, also after an approval, with or without a host
    /// name from the system.
    public static func needsServerName(_ flow: FlowFacts) -> Bool {
        flow.tcp && flow.port == tlsPort
    }

    /// A flow with a host name: rules, then the Apple services table, then approvals, each only once
    /// the address checks out. `identity` is what approvals name, `rules` what rules may name.
    /// `recheck` when `host` is the flow's own host name, at its hello.
    private static func named(_ identity: AppIdentity, _ rules: AppIdentity?, host: String, _ flow: FlowFacts,
                              _ snapshot: ProviderConfiguration, _ context: PolicyContext, suffix: String,
                              recheck: Bool = false) -> FlowVerdict {
        let line = rules.flatMap { snapshot.config.allowRule(for: $0, host: host) }?.line
        let service = line == nil && appleService(identity, host, snapshot.config)
        let ask = snapshot.mode == .ask
        let approved = ask && context.approved(identity, host)
        // Block-all with no rule or service by name: nothing to check.
        if !ask && line == nil && !service { return .drop(reason: "no_rule") }
        // Ask mode, a pair whose denial is still remembered and that nothing else covers: dropped
        // now, with no lookup and no event.
        if ask && line == nil && !service && !approved && context.denied(identity, host) {
            return .drop(reason: rememberedDenial)
        }
        guard flow.remoteAddress != nil else { return .drop(reason: "no_address") }
        // An answer the resolver gave for this host and address counts like a lookup that found
        // it, and so does one it gave for a name this host is an alias of, and the check this
        // flow passed for this host as it started.
        let answered = flow.dnsNames.contains(host) || flow.dnsAliases.contains(host) || flow.checkedHosts.contains(host)
        let check = answered ? AddressCheck.match : context.address(host, flow.remoteAddress)
        switch check {
        case .unknown:
            // Ask mode looks the host up even with no rule, so a paused flow knows whether an
            // approval may release it.
            return .resolveHost(host)
        case .match:
            if let line { return .allow(reason: "rule_line_\(line)" + suffix) }
            if service { return .allow(reason: "apple_service" + suffix) }
            if approved { return .allow(reason: "approval" + suffix) }
            return .ask(reason: "no_rule", addressMatches: true)
        case .mismatch, .lookupFailed:
            // A pair that a rule, the Apple services table or an approval names is dropped in ask
            // mode too: no answer could let this flow through, since an approval never releases a
            // flow whose address mismatches. Asking held a hook slot for nothing: in 18 hours of
            // 1.0.3 on the owner's Mac, 100 such events, each approved and its flow dropped anyway.
            if !ask || line != nil || service || approved {
                return .drop(reason: "address_mismatch" + mismatchCause(check, flow, recheck: recheck))
            }
            // With nothing naming the pair the answer still counts: an approval lets the app's
            // next connection through once its address checks out.
            return .ask(reason: "no_rule", addressMatches: false)
        }
    }

    /// What follows `address_mismatch` in a drop's reason, so the log tells the causes apart:
    /// `;recheck` for the flow's own host name checked again at its hello, which its first check
    /// should spare (`checkedHosts`); `;lookup_failed` when the host's lookup failed or found no
    /// address; `;no_dns_names` when no DNS answer the extension read gave the address a name; and
    /// `;dns_other_names` when answers gave it, but for other hosts. `check` is the one that
    /// decided: asked again, the cache could hold a lookup that ended meanwhile, and a drop decided
    /// on real answers said `;lookup_failed`, or one decided on a failed lookup did not.
    private static func mismatchCause(_ check: AddressCheck, _ flow: FlowFacts, recheck: Bool) -> String {
        if recheck { return ";recheck" }
        if check == .lookupFailed { return ";lookup_failed" }
        return flow.dnsNames.isEmpty ? ";no_dns_names" : ";dns_other_names"
    }

    /// `flow` with the host whose address `verdict` checked among its `checkedHosts`, where
    /// `verdict` is `decide(_:snapshot:context:)`'s as the flow starts: its host name from the
    /// system, when the verdict holds it for its hello (`readServerName`) or asks about it with its
    /// address matching. `named` gives either only once that host's address has checked out. The
    /// extension keeps these facts for the held or paused flow, so the hello decides that host's
    /// address as checked, as it does a name from a DNS answer, and only the address: the server
    /// name must still be that host, or a host covered by itself whose own address checks out.
    /// Checked again at the hello, against answers up to 30 s old or a new lookup, a CDN that had
    /// moved on meanwhile (an agent slow to approve, a connection opened ahead of its request)
    /// dropped an approved or rule-covered flow as `address_mismatch`. Never for a verdict at the
    /// hello: `readServerName` there means the hello is not whole yet, and nothing was checked.
    public static func checkedAtConnect(_ flow: FlowFacts, _ verdict: FlowVerdict) -> FlowFacts {
        guard let host = flow.hostname.flatMap(normalizeHost) else { return flow }
        switch verdict {
        case .readServerName, .ask(reason: _, addressMatches: true):
            var checked = flow
            checked.checkedHosts.insert(host)
            return checked
        default:
            return flow
        }
    }

    /// The code approvals, denials and events name: ask mode takes a signing identity or the
    /// cdhash of ad hoc code. Block-all takes ad hoc code only when a cdhash rule counts for it, and
    /// drops the rest as before cdhash rules (`adhoc_code`).
    private static func nameable(_ flow: FlowFacts, _ snapshot: ProviderConfiguration, aside: String) -> AppIdentity? {
        if snapshot.mode == .ask { return flow.identity.appIdentity }
        switch flow.identity {
        case .verified(let signing): return .signed(signing)
        case .adHoc(let cdhash):
            let code = AppIdentity.cdhash(cdhash)
            return aside.isEmpty && snapshot.config.hasRule(for: code) ? code : nil
        case .unresolved, .invalidSignature: return nil
        }
    }

    /// What a flow's reasons end with when the rules that name its cdhash count as not there:
    /// `;interpreter` when its executable is an interpreter (`Interpreters`), `;no_path` when the
    /// kernel gave no path to tell. Empty for signed code, and for ad hoc code no rule names.
    private static func setAside(_ flow: FlowFacts, _ config: BlackiceConfig) -> String {
        guard case .adHoc(let cdhash) = flow.identity, config.hasRule(for: .cdhash(cdhash)) else { return "" }
        guard let path = flow.executablePath else { return ";no_path" }
        return Interpreters.contains(path: path) ? ";interpreter" : ""
    }

    private static func identityReason(_ identity: IdentityResolution) -> String {
        switch identity {
        case .verified: return "verified"
        case .adHoc: return "adhoc_code"
        case .unresolved: return "unknown_identity"
        case .invalidSignature: return "invalid_signature"
        }
    }
}

/// One line of the extension's flow log: `publicText` in the clear, then the JSON, which unified
/// logging keeps private. The JSON's fields come from the flow, so they are encoded, never pasted
/// into the text.
public struct FlowLogLine: Encodable, Sendable {
    public let event = "flow"
    public let verdict: String
    public let reason: String
    public let app: String
    public let host: String?
    public let port: UInt16?
    public let mode: String
    public let generation: UInt64
    /// In accept-all, what ask mode would decide (`FilterPolicy.dryRun`); public, not in the JSON.
    public let would: String?

    public init(flow: FlowFacts, verdict: FlowVerdict, snapshot: ProviderConfiguration?, serverName: String? = nil,
                would: String? = nil) {
        switch verdict {
        case .allow: self.verdict = "allow"
        case .drop: self.verdict = "drop"
        case .readServerName: self.verdict = "hold"
        case .resolveHost: self.verdict = "resolve"
        case .ask: self.verdict = "ask"
        case .learnNames: self.verdict = "allow"
        }
        reason = verdict.reason
        app = flow.identity.label
        host = (serverName ?? flow.hostname ?? flow.dnsName).map { String($0.prefix(253)) }
        port = flow.port
        mode = snapshot?.mode.rawValue ?? "none"
        generation = snapshot?.generation ?? 0
        self.would = would
    }

    enum CodingKeys: String, CodingKey { case event, verdict, reason, app, host, port, mode, generation }

    /// What the line shows after "flow" to anyone who reads the log: the verdict, the reason and
    /// the app, as in `drop tls_unparsed app=ABCDE12345/com.example.tool`, so `log show` and
    /// `blackice report` can count drops by app, and in accept-all what ask mode would decide, as
    /// in `allow accept_all app=apple/com.apple.geod would=apple_service;server_name`. The app is
    /// the label `blackice pending` uses: `apple/<id>`, `<team>/<id>`, `cdhash/<hex>`, `unknown` or
    /// `invalid_signature`. CodeIdentity accepts only letters, digits, '-', '.' and '_' in a
    /// signing identifier, and reasons are fixed codes, so no field holds a space. The host, the
    /// port and the rest stay private.
    public var publicText: String { "\(verdict) \(reason) app=\(app)" + (would.map { " would=" + $0 } ?? "") }

    public func json() -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let data = try? encoder.encode(self), let text = String(data: data, encoding: .utf8) else {
            return #"{"event":"flow","reason":"log_encoding_failed"}"#
        }
        return text
    }
}
