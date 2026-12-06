// blackice start, stop, status and mode against macOS: system extension activation,
// NEFilterManager preferences and Touch ID; and since phase 2 pending, approve, deny and daemon
// over XPC to the extension. None of this can run without Blackice.app signed with the
// Developer ID and its provisioning profiles, so it is compiled and reviewed but not yet
// exercised; docs/phase-0.md is the first run.
//
// Adapted from blackice-poc macos/Host/main.swift and macos/Shared/HostAuthorization.swift at
// commit 45a7870 (https://github.com/ValentinTorassa/blackice-poc/blob/45a7870/macos/Host/main.swift).
// Kept: refuse unless this is the signed host, refuse a filter configured by another product,
// fresh Touch ID for every change with no reuse, reload after authenticating and refuse if the
// saved configuration changed meanwhile, never let an older extension replace a newer one.
// Changed: the configuration is blackice's ProviderConfiguration, start/stop each run the whole
// sequence (activate + save, disable + remove + deactivate), output is plain lines.
import Foundation
import LocalAuthentication
import BlackiceCLI
import BlackiceCore
import BlackiceXPC
import NetworkExtension
import SystemExtensions

public final class NESystemControl: SystemControlling {
    /// How long start and stop wait for the system extension request; the first activation
    /// waits for the person to approve it in System Settings.
    static let extensionRequestTimeout: TimeInterval = 600
    static let preferencesTimeout: TimeInterval = 60
    /// How long start waits, with the filter off, for macOS to let go of the filter that was
    /// turned off. It was 30 s for three upgrades on 11 November 2026, and macOS took 58.9 and
    /// 47.3 s in two of them, the longest it was seen to take: no new connection got through for
    /// the 28.5 and 17.0 s past the wait.
    static let turnedOffLimit: TimeInterval = 90

    public init() {}

    public func start(configText: String, output: SystemOutput) -> Int32 {
        guard Self.isSignedHost() else { return UnsignedSystem().start(configText: configText, output: output) }
        guard let (_, saved) = loadSaved(output) else { return ExitCode.software }
        if let owner = saved.foreignOwner { return refuseForeign(owner, output) }
        let candidate: ProviderConfiguration
        do {
            candidate = try ProviderConfiguration.starting(configText: configText, after: saved.configuration,
                                                           keepingSwitches: !output.asWritten)
        } catch {
            output.stderr("blackice start: \(error)")
            return ExitCode.invalidConfig
        }
        if let file = try? BlackiceConfig(text: configText) {
            // agent connect and the first start load the file as written, and say so themselves.
            if !output.asWritten {
                CLI.droppedLines(previous: saved.configuration, candidate: candidate, file: file).forEach(output.stdout)
            }
            CLI.keptLines(candidate, file: file).forEach(output.stdout)
        }
        if output.setup { output.stdout(""); output.stdout(Style.heading("2 · Confirm with Touch ID")) }
        guard confirm(.start(candidate), output) else { return ExitCode.noPermission }

        // An upgrade with the filter on. A filter that starts while macOS is still disconnecting
        // the one it replaces is held with it, and no new connection gets through until macOS is
        // done: 4 to 59 s in six upgrades on 10 and 11 November 2026 (FilterDisconnect).
        // With no filter in its place nothing waits on the one going. So the old build's filter
        // is turned off first, and the new build's is started once the kernel has let the old one
        // go: connections are not checked meanwhile, for turnedOffLimit at most (decided on 11
        // November 2026). Only where the kernel's list of filters can be read.
        //
        // From the turn-off until the filter is saved on again, Control-C, a closed terminal, a
        // dropped ssh session and SIGTERM are caught, the filter is turned back on (putBack) and
        // start exits with 130. Every other way out before that save turns it back on too. Until
        // 1.0.8 nothing was caught there, and such an upgrade left the filter saved off, which
        // status put down to System Settings. A first signal lets the wait for the kernel, or for
        // the extension request, go on to its end, since a filter turned on before then is held
        // with the one going, or replaced while on; a second, or SIGTERM, ends it at once
        // (UpgradeInterruption).
        var turnedOff = false
        var release: (() -> Void)?
        defer { release?() }
        var interruption = UpgradeInterruption()
        func stopWaiting(_ wait: UpgradeInterruption.Wait) -> Bool {
            interruption.stopWaiting(wait, interrupts: Interrupts.count, terminated: Interrupts.terminated, say: output.stdout)
        }
        if saved.enabled, saved.providerBundleID != nil, KernelFilters.count() != nil, Self.unfinishedUpgrade() != nil {
            guard let (manager, current) = loadSaved(output) else { return ExitCode.software }
            if let owner = current.foreignOwner { return refuseForeign(owner, output) }
            guard current.configuration == saved.configuration else { return changedMeanwhile(output) }
            release = Interrupts.catchAll()
            // A signal caught already, by `agent connect` around this start (a Control-C during
            // Touch ID, say), ends start here with the filter on as it was: turned off now, it would
            // wait up to turnedOffLimit for the kernel only to be turned back on.
            if Interrupts.interrupted {
                output.stderr(CLI.stoppedBeforeTurnOffLine)
                return ExitCode.interrupted
            }
            // Not saved: the filter is on as it was.
            guard turnOff(manager, output, stopping: { stopWaiting(.kernel) }) else {
                return Interrupts.interrupted ? ExitCode.interrupted : ExitCode.software
            }
            turnedOff = true
            if Interrupts.interrupted { return putBack(ExitCode.interrupted, output) }
        }

        let (activation, replaced, neededApproval, _) = runExtensionRequest(
            OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: BlackiceIdentifiers.filter, queue: .main),
            output, stopping: { turnedOff && stopWaiting(.request) })
        // The new build is not in place: the build macOS runs goes on filtering.
        guard activation == ExitCode.success else { return turnedOff ? putBack(activation, output) : activation }
        if turnedOff, Interrupts.interrupted { return putBack(ExitCode.interrupted, output) }
        // After a replacement macOS starts the new build with the configuration saved before, and a
        // save made while it starts can miss it: on 5 November 2026 build 19 came up with generation
        // 17 and never saw the 18 saved a moment later. Wait until the new build answers first. A
        // filter that was turned off starts with the configuration saved below.
        if replaced, !turnedOff { _ = Self.answers() }

        // A filter that was off when start began can still be going too: macOS can take as long
        // over the one a `blackice stop` turned off (10.1 s on 11 November 2026), and the filter
        // saved below would be held with it. Wait the same way; blackice is off meanwhile as it was,
        // and a signal caught meanwhile is for whoever caught it to look at once start returns.
        if !saved.enabled || saved.providerBundleID == nil, let filters = KernelFilters.count() {
            letGo(after: filters, appear: 0, output)
        }

        guard let (manager, current) = loadSaved(output) else {
            return turnedOff ? putBack(ExitCode.software, output) : ExitCode.software
        }
        // Another product took the content filter meanwhile: blackice leaves it alone, and is off.
        if let owner = current.foreignOwner { return refuseForeign(owner, output) }
        guard current.configuration == saved.configuration else {
            return turnedOff ? putBack(changedMeanwhile(output, turnedOff: true), output) : changedMeanwhile(output)
        }
        let provider = NEFilterProviderConfiguration()
        provider.filterSockets = true
        provider.filterPackets = false
        provider.filterDataProviderBundleIdentifier = BlackiceIdentifiers.filter
        do {
            provider.vendorConfiguration = try candidate.vendorConfiguration()
        } catch {
            output.stderr("blackice start: cannot encode the configuration: \(error)")
            return turnedOff ? putBack(ExitCode.software, output) : ExitCode.software
        }
        manager.providerConfiguration = provider
        manager.localizedDescription = "blackice"
        manager.isEnabled = true
        // A content filter saved for the first time (or again after stop removed it) makes macOS ask.
        let firstSave = current.providerBundleID == nil
        if firstSave { output.stdout((output.setup || neededApproval ? "  " : "") + ExtensionApproval.filterPrompt) }
        guard save(manager, output, firstSave: firstSave) else {
            return turnedOff ? putBack(ExitCode.software, output) : ExitCode.software
        }
        // On again, with the new configuration: what follows only reads, and a signal ends it as
        // anywhere else. One caught up to here ends start now.
        if turnedOff {
            let stopped = Interrupts.interrupted
            release?()
            release = nil
            if stopped {
                output.stderr(CLI.stoppedOnLine)
                return ExitCode.interrupted
            }
        }
        // The filter's process can come up seconds after the save, and macOS cuts the connections
        // open at that moment (on 3 November 2026 it cut fx's sign-in, started right after the
        // first start). Wait until it answers, so that what runs next does not lose its connection,
        // and until it names the configuration just saved: it keeps the one it has when it refuses
        // the new one, and saving says nothing about that.
        var inForce = Self.activation(of: candidate)
        // The new build still decides with the configuration from before the upgrade: turn the filter
        // off and on, so that it starts again with the one just saved.
        if replaced, case .other(let active) = inForce, (active?.generation ?? 0) < candidate.generation {
            output.stdout("Restarting the filter, which kept the configuration from before the upgrade…")
            let restarted = restart(manager, output)
            guard restarted == ExitCode.success else { return restarted }
            inForce = Self.activation(of: candidate)
        }
        if replaced, inForce == .noAnswer {
            output.stderr("blackice was upgraded, and macOS needs a restart to finish. Restart the Mac, then run blackice start again.")
            output.stderr("Until then hooks, pending, approve and deny cannot reach the filter, and ask mode drops what it holds.")
            return ExitCode.tempFail
        }
        guard inForce == .active else {
            CLI.notActiveLines(candidate, inForce).forEach(output.stderr)
            return CLI.activationStatus(inForce)
        }
        // macOS can take seconds to disconnect the filter this one replaced, or the one turned off
        // and on above, and no new connection gets through meanwhile (FilterDisconnect).
        let held = KernelFilters.held(appear: 2)
        // More setup follows: the caller says what happened.
        guard output.next else {
            held.map(CLI.heldLines)?.forEach(output.stderr)
            return ExitCode.success
        }
        if neededApproval || output.setup { output.stdout("") }
        CLI.onLines(candidate).forEach(output.stdout)
        // An upgrade with Homebrew removed the daemon's LaunchAgent: load it again, or no hook
        // runs while this says who answers (CLI.daemonAfterStart). The first start's own lines
        // name the command below.
        switch CLI.daemonAfterStart(candidate, upgraded: replaced, daemonRunning: Self.daemonRunning()) {
        case .nothing: break
        case .load: if installAgent(output: output) != ExitCode.success { output.stderr(CLI.daemonNotRunningLine) }
        case .warn: if !(neededApproval || output.setup) { output.stdout(CLI.daemonNotRunningLine) }
        }
        if neededApproval || output.setup {
            CLI.firstStartLines(candidate, daemonRunning: Self.daemonRunning()).forEach(output.stdout)
        }
        held.map(CLI.heldLines)?.forEach(output.stderr)
        return ExitCode.success
    }

    /// Turns the filter off and waits until the kernel has let it go, so that the filter started
    /// next is not held with it (KernelFilters.gone), saying so when that lasts. false when the
    /// settings could not be saved. `stopping` as in `letGo`.
    private func turnOff(_ manager: NEFilterManager, _ output: SystemOutput, stopping: () -> Bool) -> Bool {
        let filters = KernelFilters.count()
        manager.isEnabled = false
        guard save(manager, output) else { return false }
        if let filters { letGo(after: filters, appear: 2, output, stopping: stopping) }
        return true
    }

    /// Waits until the kernel has let go of a filter that was turned off, its list having had
    /// `filters` until then, for turnedOffLimit at most, and says so when that lasts. `appear` as in
    /// KernelFilters.gone: 0 when the filter was turned off before this command.
    ///
    /// `stopping` is asked before each look at the kernel's list, and ends the wait when it says
    /// so. Only the code that turns the filter back on after a signal passes one (start around an
    /// upgrade, and `restart`). Elsewhere the wait goes on whatever was caught: `agent connect`
    /// catches signals around the start it runs, and looks at them once start returns, and a
    /// start that found the filter off has nothing to put back.
    private func letGo(after filters: Int, appear: TimeInterval, _ output: SystemOutput, stopping: () -> Bool = { false }) {
        let limit = Int(Self.turnedOffLimit)
        var stopped = false
        let gone = KernelFilters.gone(after: filters, appear: appear, limit: Self.turnedOffLimit,
                                      held: { CLI.turnedOffLines($0, limit: limit).forEach(output.stdout) },
                                      stopping: { stopped = stopping(); return stopped })
        if !gone, !stopped { output.stdout(CLI.turnedOffTooLong(limit: limit)) }
    }

    /// Turns the filter off and on again, catching signals in between as start does around an
    /// upgrade, so that one there does not leave it off: the first lets the wait for the kernel go
    /// on to its end, a second or SIGTERM ends it, and the filter is turned on. 130 when a signal
    /// was caught, once the filter is on.
    private func restart(_ manager: NEFilterManager, _ output: SystemOutput) -> Int32 {
        let release = Interrupts.catchAll()
        defer { release() }
        var interruption = UpgradeInterruption()
        // Not saved: the filter is on as it was.
        guard turnOff(manager, output, stopping: {
            interruption.stopWaiting(.kernel, interrupts: Interrupts.count, terminated: Interrupts.terminated, say: output.stdout)
        }) else { return Interrupts.interrupted ? ExitCode.interrupted : ExitCode.software }
        manager.isEnabled = true
        guard save(manager, output) else { return putBack(ExitCode.software, output) }
        if Interrupts.interrupted {
            output.stderr(CLI.stoppedOnLine)
            return ExitCode.interrupted
        }
        return ExitCode.success
    }

    /// Turns the filter back on when start turned it off and does not get to save it on with the
    /// new configuration: stopped by a signal, refused, or failed. It comes back with the
    /// configuration saved now, which is the one it had unless something changed it meanwhile,
    /// since a filter left off checks no connection. Says which state blackice is left in. The
    /// exit status is `status`, or 130 once a signal was caught.
    private func putBack(_ status: Int32, _ output: SystemOutput) -> Int32 {
        let interrupted = Interrupts.interrupted
        var on = false
        if let (manager, current) = loadSaved(output), current.foreignOwner == nil, current.providerBundleID != nil {
            manager.isEnabled = true
            on = save(manager, output)
        }
        CLI.putBackLines(interrupted: interrupted, on: on).forEach(output.stderr)
        return interrupted ? ExitCode.interrupted : status
    }

    /// Asks the extension which configuration it decides with until it names `candidate`, for up
    /// to `attempts` × `interval`: a newly launched extension takes a few seconds to listen, and a
    /// running one installs a change on its own queue. On 3 November 2026 an extension that
    /// replaced an older version in place had no Mach service until the Mac restarted
    /// (docs/install.md, "Upgrading").
    static func activation(of candidate: ProviderConfiguration, attempts: Int = 40, interval: TimeInterval = 0.5) -> Activation {
        guard let teamID = CodeIdentity.current()?.teamID else { return .noAnswer }
        var last = Activation.noAnswer
        for attempt in 1...attempts {
            if let reply = try? FilterClient(teamID: teamID).pending() {
                last = Activation(reply, saved: candidate)
                if last == .active { return last }
                // A newer generation: another change came after this one.
                if let active = reply.active, active.generation > candidate.generation { return last }
            }
            if attempt < attempts { Thread.sleep(forTimeInterval: interval) }
        }
        return last
    }

    /// Whether this build's extension answers within `attempts` × `interval`.
    static func answers(attempts: Int = 40, interval: TimeInterval = 0.5) -> Bool {
        guard let teamID = CodeIdentity.current()?.teamID else { return false }
        for attempt in 1...attempts {
            if (try? FilterClient(teamID: teamID).pending()) != nil { return true }
            if attempt < attempts { Thread.sleep(forTimeInterval: interval) }
        }
        return false
    }

    public func stop(output: SystemOutput) -> Int32 {
        guard Self.isSignedHost() else { return UnsignedSystem().stop(output: output) }
        guard let (_, saved) = loadSaved(output) else { return ExitCode.software }
        if let owner = saved.foreignOwner { return refuseForeign(owner, output) }
        guard confirm(.stop, output) else { return ExitCode.noPermission }
        guard let (manager, current) = loadSaved(output) else { return ExitCode.software }
        if let owner = current.foreignOwner { return refuseForeign(owner, output) }
        if current.providerBundleID != nil {
            let filters = KernelFilters.count()
            manager.isEnabled = false
            guard save(manager, output) else { return ExitCode.software }
            guard remove(manager, output) else { return ExitCode.software }
            // macOS can stay at one socket while it disconnects the filter, for minutes at an ICMP
            // one, with the stopped extension's process busy all the while; an echo request ends
            // that one (KernelFilters.gone). Nothing waits on a filter going with none in its
            // place, so stop says nothing of it and goes on after 3 s.
            if let filters { _ = KernelFilters.gone(after: filters, lasting: .infinity, limit: 3, held: { _ in }) }
        }
        // macOS has an administrator confirm the removal in a dialog of its own, and the request's
        // delegate is not told: on 11 November 2026 (macOS 27.0.1) stop waited 78 s on that dialog
        // having said nothing. Said unless macOS answers that it has no extension of ours enabled.
        if Self.runningBuilds()?.isEmpty != true {
            output.stdout("macOS now asks you to confirm removing the network extension: follow its dialog.")
        }
        let request = runExtensionRequest(
            OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: BlackiceIdentifiers.filter, queue: .main),
            output, deactivating: true)
        if request.status == ExitCode.success {
            output.stdout(Style.done("blackice is off" + (request.afterRestart ? "; macOS removes its extension at the next restart" : "")))
            if Self.daemonRunning() { output.stdout("  The daemon still runs: blackice agent uninstall") }
        } else if current.providerBundleID != nil {
            output.stderr("The filter is off, so connections are no longer checked; its extension is still installed.")
        }
        return request.status
    }

    public func status(output: SystemOutput) -> Int32 {
        guard Self.isSignedHost() else { return UnsignedSystem().status(output: output) }
        guard let (_, saved) = loadSaved(output) else { return ExitCode.software }
        let filter: StatusReport.Filter
        if let owner = saved.foreignOwner {
            filter = .foreign(owner)
        } else if saved.providerBundleID == nil {
            filter = .notConfigured
        } else if !saved.enabled {
            filter = .disabled
        } else if let configuration = saved.configuration {
            filter = .on(configuration)
        } else {
            filter = .unreadable
        }
        var pending: PendingReply?
        var upgrade: UnfinishedUpgrade?
        var file: String?
        var failing: FailingHooks?
        if case .on = filter {
            if let teamID = CodeIdentity.current()?.teamID {
                pending = try? FilterClient(teamID: teamID).pending()
                if pending == nil { upgrade = Self.unfinishedUpgrade() }
            }
            // The file plain `blackice start` loads, to say where what blackice holds differs from it.
            file = (try? CLI.readConfigFile(CLI.defaultConfigPath)).map { String(decoding: $0, as: UTF8.self) }
            failing = (try? UserAccount.current()).flatMap { FailingHooks.read(url: DaemonPaths.eventLog(home: $0.homeURL)) }
        }
        CLI.statusLines(StatusReport(filter: filter, daemonRunning: Self.daemonRunning(), pending: pending, upgrade: upgrade,
                                     held: KernelFilters.held(lasting: 0.3), file: file, failingHooks: failing))
            .forEach(output.stdout)
        return ExitCode.success
    }

    public func runningMode() -> Mode? {
        guard Self.isSignedHost(), let (_, saved) = loadSaved(SystemOutput(stdout: { _ in }, stderr: { _ in })),
              saved.foreignOwner == nil, saved.providerBundleID != nil, saved.enabled else { return nil }
        return saved.configuration?.mode
    }

    /// Whether launchd has the daemon's LaunchAgent loaded for this user.
    public static func daemonRunning() -> Bool {
        LaunchAgent.run(["print", "gui/\(getuid())/\(LaunchAgent.label)"]).status == 0
    }

    /// Asked when the extension does not answer: whether macOS runs another build of it than the
    /// one inside this app, because the app was replaced and `blackice start` has not run since.
    /// One properties request to macOS; nil when it fails or the builds match.
    public static func unfinishedUpgrade() -> UnfinishedUpgrade? {
        guard let running = runningBuilds() else { return nil }
        return UnfinishedUpgrade(app: Peers.extensionBuild(app: Bundle.main.bundleURL), running: running)
    }

    /// `unfinishedUpgrade`, asked of macOS only when the extension does not answer. Each build
    /// listens on a Mach service of its own, named with its CFBundleVersion (Peers.machServiceName),
    /// and this app looks up the name of the build inside it: the extension that answers is that
    /// build, so no upgrade is unfinished. That is one request over XPC where mode, before Touch ID,
    /// sent a properties request to macOS each time, waiting up to 5 s on the main run loop. With
    /// no answer it is the properties request, as for `status`.
    static func unreachableUpgrade() -> UnfinishedUpgrade? {
        if let teamID = CodeIdentity.current()?.teamID, (try? FilterClient(teamID: teamID).pending()) != nil { return nil }
        return unfinishedUpgrade()
    }

    /// The builds of the extension macOS has enabled and is not uninstalling, from one properties
    /// request; nil when macOS does not say within 5 s.
    static func runningBuilds() -> [String]? {
        let result = Completion()
        let delegate = ExtensionPropertiesDelegate(result: result)
        let request = OSSystemExtensionRequest.propertiesRequest(forExtensionWithIdentifier: BlackiceIdentifiers.filter,
                                                                 queue: .main)
        request.delegate = delegate
        OSSystemExtensionManager.shared.submitRequest(request)
        let status = withExtendedLifetime(delegate) { MainLoop.wait(for: result, timeout: 5) }
        return status == ExitCode.success ? delegate.running : nil
    }

    public func setMode(_ mode: Mode, output: SystemOutput) -> Int32 {
        setMode(mode, answerer: nil, output: output)
    }

    /// `blackice mode`, and with `answerer` who answers in ask mode: `answers` in [agent] of the
    /// text blackice holds, not of the file, as the mode is.
    public func setMode(_ mode: Mode, answerer: Answerer?, output: SystemOutput) -> Int32 {
        guard Self.isSignedHost() else { return UnsignedSystem().setMode(mode, answerer: answerer, output: output) }
        guard let (_, saved) = loadSaved(output) else { return ExitCode.software }
        if let owner = saved.foreignOwner { return refuseForeign(owner, output) }
        guard let existing = saved.configuration else {
            output.stderr("blackice is off. Start it first: blackice start")
            return ExitCode.unavailable
        }
        if let answerer, let refusal = CLI.answererRefusal(answerer, config: existing.config) {
            output.stderr(refusal)
            return ExitCode.unavailable
        }
        let newAnswerer = answerer.flatMap { $0 == existing.config.answering.answerer ? nil : $0 }
        let unchanged = existing.mode == mode && newAnswerer == nil
        // Turned off, or an upgrade not finished: no filter would take what mode saves. Said before
        // Touch ID, as `deny --all` does.
        if let refusal = CLI.modeRefusal(enabled: saved.enabled, unchanged: unchanged, upgrade: Self.unreachableUpgrade()) {
            output.stderr(refusal)
            return ExitCode.unavailable
        }
        if unchanged {
            output.stdout(CLI.alreadyLine(existing))
            return ExitCode.success
        }
        let candidate: ProviderConfiguration
        do {
            candidate = try existing.with(mode: mode, answerer: newAnswerer)
        } catch {
            output.stderr("blackice mode: \(error)")
            return ExitCode.software
        }
        let action: ControlAction = newAnswerer.map { .answering($0, mode: mode, generation: candidate.generation) }
            ?? .mode(from: existing.mode, to: mode, generation: candidate.generation)
        guard confirm(action, output) else {
            return ExitCode.noPermission
        }
        guard let (manager, current) = loadSaved(output) else { return ExitCode.software }
        guard current.configuration == existing, current.foreignOwner == nil,
              let provider = manager.providerConfiguration else { return changedMeanwhile(output) }
        do {
            provider.vendorConfiguration = try candidate.vendorConfiguration()
        } catch {
            output.stderr("blackice mode: cannot encode the configuration: \(error)")
            return ExitCode.software
        }
        manager.providerConfiguration = provider
        guard save(manager, output) else { return ExitCode.software }
        let inForce = Self.activation(of: candidate)
        guard inForce == .active else {
            CLI.notActiveLines(candidate, inForce).forEach(output.stderr)
            return CLI.activationStatus(inForce)
        }
        CLI.modeChangedLines(candidate, daemonRunning: Self.daemonRunning()).forEach(output.stdout)
        return ExitCode.success
    }

    // MARK: - Ask mode over XPC (phase 2, compiled only)

    public func pending(output: SystemOutput) -> Int32 {
        guard Self.isSignedHost(), let teamID = CodeIdentity.current()?.teamID else {
            return UnsignedSystem().pending(output: output)
        }
        do {
            let reply = try FilterClient(teamID: teamID).pending()
            CLI.pendingLines(reply).forEach(output.stdout)
            return ExitCode.success
        } catch {
            output.stderr(Self.unfinishedUpgrade().map { "Cannot reach blackice's filter. " + $0.hint }
                ?? "Cannot reach blackice's filter (\(error)). Is it on? blackice status")
            return ExitCode.unavailable
        }
    }

    /// `blackice run --log`: one XPC connection for the whole run, which ends with it. No Touch ID:
    /// a run changes no verdict, and logs only connections of a process this binary starts.
    public func run(_ command: [String], output: SystemOutput) -> Int32 {
        guard Self.isSignedHost(), let teamID = CodeIdentity.current()?.teamID else {
            output.stderr(UnsignedSystem.refusal("run"))
            return ExitCode.unavailable
        }
        guard let mode = runningMode() else {
            output.stderr("blackice is off, so nothing would log the connections. Start it with: blackice start")
            return ExitCode.unavailable
        }
        // After an upgrade and before `blackice start`, macOS still runs the old build's extension,
        // which this build cannot reach: say what finishes the upgrade before the command starts.
        if let upgrade = Self.unreachableUpgrade() {
            output.stderr("blackice run: cannot reach blackice's filter. " + upgrade.hint)
            return ExitCode.unavailable
        }
        let client: FilterClient
        do {
            client = try FilterClient(teamID: teamID)
        } catch {
            output.stderr("Cannot reach blackice's filter (\(error)). Is it on? blackice status")
            return ExitCode.unavailable
        }
        let channel = RunChannel(start: { try client.run($0) },
                                 read: { try client.run(.read(scope: $0, after: $1)) },
                                 end: { _ = try? client.run(.end(scope: $0)) })
        let home = (try? UserAccount.current())?.homeURL ?? URL(fileURLWithPath: NSHomeDirectory())
        return RunCommand.execute(command, mode: mode, channel: channel, home: home, output: output)
    }

    /// A person confirms with Touch ID first, and the extension trusts that claim only because the
    /// connection's code signing requirement proves it comes from this signed binary. Hooks do not
    /// come through here: the daemon sends their answers itself, with the event's token.
    public func answer(_ request: AnswerRequest, output: SystemOutput) -> Int32 {
        guard Self.isSignedHost(), let teamID = CodeIdentity.current()?.teamID else {
            return UnsignedSystem().answer(request, output: output)
        }
        let command = "blackice \(request.kind.rawValue)"
        guard request.authorization == .touchID, let identity = request.identity else { return ExitCode.usage }
        let action: ControlAction = request.kind == .approve
            ? .approve(identity, hosts: [request.host], seconds: request.seconds ?? 0, script: request.script)
            : .deny(identity, host: request.host, script: request.script)
        guard confirm(action, output) else { return ExitCode.noPermission }
        do {
            let reply = try FilterClient(teamID: teamID).answer(request)
            if reply.status == .done { output.stdout(Style.done(reply.message)) } else { output.stderr("\(command): \(reply.message)") }
            return CLI.answerStatus(reply)
        } catch {
            output.stderr(Self.unfinishedUpgrade().map { "\(command): cannot reach blackice's filter. " + $0.hint }
                ?? "\(command): cannot reach blackice's filter (\(error)). Is it on? blackice status")
            return ExitCode.unavailable
        }
    }

    /// `blackice deny --all`: a person confirms with Touch ID, then the extension forgets every
    /// approval. Trusted the way `answer` is.
    static let forgetWhileOff = "blackice deny: blackice is off, and --all works only while it is on. "
        + "The approvals of its last run come back when it starts: run blackice start, then blackice deny --all."

    public func forgetApprovals(output: SystemOutput) -> Int32 {
        guard Self.isSignedHost(), let teamID = CodeIdentity.current()?.teamID else {
            return UnsignedSystem().forgetApprovals(output: output)
        }
        // Off: the filter that holds the approvals is not there to tell, and the ones it saved come
        // back when it starts. Said before Touch ID is asked for, since nothing would be forgotten.
        if let (_, saved) = loadSaved(SystemOutput(stdout: { _ in }, stderr: { _ in })), !saved.enabled {
            output.stderr(Self.forgetWhileOff)
            return ExitCode.unavailable
        }
        guard confirm(.forgetApprovals, output) else { return ExitCode.noPermission }
        do {
            let reply = try FilterClient(teamID: teamID).forget()
            if reply.status == .done { output.stdout(Style.done(reply.message)) } else { output.stderr("blackice deny: \(reply.message)") }
            return CLI.answerStatus(reply)
        } catch {
            output.stderr(Self.unfinishedUpgrade().map { "blackice deny: cannot reach blackice's filter. " + $0.hint }
                ?? "blackice deny: cannot reach blackice's filter (\(error)). Is it on? blackice status")
            return ExitCode.unavailable
        }
    }

    /// `blackice approve` with several hosts: one Touch ID whose dialog names every host, then one
    /// answer per host on the same connection. The extension trusts each the way it trusts one,
    /// because the connection comes from this signed binary. A host the extension refuses does not
    /// stop the others; the status is the first failure's.
    public func answer(all requests: [AnswerRequest], output: SystemOutput) -> Int32 {
        guard requests.count > 1 else { return requests.first.map { answer($0, output: output) } ?? ExitCode.usage }
        guard Self.isSignedHost(), let teamID = CodeIdentity.current()?.teamID else {
            return UnsignedSystem().answer(all: requests, output: output)
        }
        let first = requests[0]
        guard first.kind == .approve, let identity = first.identity, let seconds = first.seconds,
              requests.allSatisfy({ $0.kind == .approve && $0.authorization == .touchID && $0.identity == identity &&
                                    $0.seconds == seconds && $0.script == first.script }) else { return ExitCode.usage }
        guard confirm(.approve(identity, hosts: requests.map(\.host), seconds: seconds, script: first.script), output) else {
            return ExitCode.noPermission
        }
        var status = ExitCode.success
        do {
            let client = try FilterClient(teamID: teamID)
            for request in requests {
                let reply = try client.answer(request)
                if reply.status == .done { output.stdout(Style.done(reply.message)) } else { output.stderr("blackice approve: \(reply.message)") }
                if status == ExitCode.success { status = CLI.answerStatus(reply) }
            }
        } catch {
            output.stderr(Self.unfinishedUpgrade().map { "blackice approve: cannot reach blackice's filter. " + $0.hint }
                ?? "blackice approve: cannot reach blackice's filter (\(error)). Is it on? blackice status")
            return ExitCode.unavailable
        }
        return status
    }

    /// Runs until the connection to the extension ends, then stops its hooks and exits with 75 so
    /// launchd starts the daemon again (KeepAlive with SuccessfulExit false) and it registers anew.
    /// The hooks and their timeout come from the extension; the home, the temporary directory and
    /// the hooks' environment come from the user database and confstr, not from this process's
    /// environment. Every line it prints goes through `daemonLine`, with the time and its PID.
    public func runDaemon(output: SystemOutput) -> Int32 {
        guard Self.isSignedHost(), let teamID = CodeIdentity.current()?.teamID else {
            return UnsignedSystem().runDaemon(output: output)
        }
        makeDaemonOutputPrivate()
        let log: EventLog
        let runner: HookRunner
        do {
            let account = try UserAccount.current()
            log = try EventLog(url: DaemonPaths.eventLog(home: account.homeURL))
            runner = try HookRunner(options: .init(
                workDirectory: DaemonPaths.hookDirectory(temporary: account.temporaryURL),
                environment: HookRunner.environment(for: account)))
        } catch {
            daemonLine("\(error)")
            return ExitCode.software
        }
        let daemon = Daemon(log: log, runner: runner)
        // After the daemon has read the end of the log, and before any event reaches it.
        daemon.rotateLog()
        let intake = XPCEventIntake(teamID: teamID,
                                    onVerdict: { eventID, verdict in daemon.recordVerdict(eventID: eventID, verdict) },
                                    report: { line in daemonLine(line) })
        // On stderr, with the daemon's other lines. Up to 1.2.1 it was the one line the daemon
        // wrote to stdout, at every start: by 6 December 2026 one Mac's daemon.out.log held 1,238
        // copies of it and nothing else.
        daemonLine("event log \(log.url.path)")

        // launchd sends SIGTERM at `blackice agent install`, at logout and on `launchctl kill
        // TERM`. The hooks run in process groups of their own, which the signal does not reach,
        // and up to 1.0.7 they went on alone. Now the hooks stop as at their deadline, the intake
        // ends so the run returns once their records are written, and the daemon then ends by
        // SIGTERM, as it did with no handler. Whatever still holds it up after the grace period
        // and 3 s more does not keep it from ending.
        let endBySIGTERM: @Sendable () -> Never = {
            signal(SIGTERM, SIG_DFL)
            raise(SIGTERM)
            exit(ExitCode.tempFail)
        }
        signal(SIGTERM, SIG_IGN)
        let termination = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .global())
        termination.setEventHandler {
            daemonLine("SIGTERM: stopping \(runner.runningCount) running hooks and \(runner.waitingCount) waiting, then exiting")
            runner.stopAll()
            intake.stop()
            DispatchQueue.global().asyncAfter(deadline: .now() + runner.options.gracePeriod + 3) { endBySIGTERM() }
        }
        termination.resume()

        // What macOS says about sleep and wake goes into the event log: a measurement, which
        // changes nothing the daemon does (BlackiceCore's SystemPower.swift).
        daemon.watchSystemPower(IOKitSystemPower())

        let finished = DispatchSemaphore(value: 0)
        Task {
            await daemon.run(intake, stopHooksWhenIntakeEnds: true)
            finished.signal()
        }
        finished.wait()
        if intake.isStopped { endBySIGTERM() }
        termination.cancel()
        daemonLine("the connection to the network extension ended; exiting so launchd restarts it")
        // An app replaced (`brew upgrade`) and no `start` yet: this build's daemon looks up its own
        // build's service, which the running extension does not offer, so it ends here every 10 s
        // and no hook runs. Up to 1.0.7 it said nothing more.
        if let upgrade = Self.unfinishedUpgrade() {
            daemonLine(upgrade.hint + " Until then no hook runs.")
        }
        return ExitCode.tempFail
    }

    // MARK: - The daemon's LaunchAgent (no Touch ID, no signature check beyond the bundle path)

    public func installAgent(output: SystemOutput) -> Int32 { AgentCommands.live.install(output: output) }
    public func uninstallAgent(output: SystemOutput) -> Int32 { AgentCommands.live.uninstall(output: output) }

    // MARK: - Pieces

    /// This process is Blackice.app's own executable, signed with a Developer ID for the
    /// blackice App ID. Anything else cannot activate the extension, so it is told so plainly.
    public static func isSignedHost() -> Bool {
        guard Bundle.main.bundleIdentifier == BlackiceIdentifiers.host,
              let identity = CodeIdentity.current(), identity.teamID != nil,
              identity.signingID == BlackiceIdentifiers.host else { return false }
        return true
    }

    private func refuseForeign(_ owner: String, _ output: SystemOutput) -> Int32 {
        output.stderr("Another product (\(Describe.terminalSafe(owner))) has this Mac's content filter, so blackice will not change it.")
        return ExitCode.unavailable
    }

    /// `turnedOff`: start had turned the filter off for an upgrade, which is saved, and turns it
    /// back on next (putBack).
    private func changedMeanwhile(_ output: SystemOutput, turnedOff: Bool = false) -> Int32 {
        output.stderr(turnedOff ? "The saved configuration changed while blackice start ran, so yours was not saved."
                                : "The saved configuration changed while you were confirming, so nothing was saved. Run the command again.")
        return ExitCode.tempFail
    }

    /// What `confirm` says when nothing was confirmed. A dialog nobody answers closes after 2
    /// minutes, and once said it was cancelled, which read like a press of Cancel. The menu shows
    /// none of them (SystemAdapter).
    public static let touchIDNoAnswer = "No answer to Touch ID within 2 minutes, so nothing changed."
    public static let touchIDCancelled = "Touch ID was cancelled, so nothing changed."
    public static let touchIDNotMatched = "Touch ID did not match, so nothing changed."

    /// The line for `confirm`'s outcome: nil when the time ran out, else LAError's code.
    static func notConfirmed(_ status: Int32?) -> String {
        switch status {
        case nil: return touchIDNoAnswer
        case Int32(LAError.Code.authenticationFailed.rawValue): return touchIDNotMatched
        default: return touchIDCancelled
        }
    }

    /// Fresh Touch ID (or the login password) for this one change. No reuse window.
    private func confirm(_ action: ControlAction, _ output: SystemOutput) -> Bool {
        if !output.setup { output.stdout("Touch ID to \(action.reason)…") }
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedCancelTitle = "Cancel"
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            output.stderr("This Mac cannot ask for Touch ID or your login password, so nothing changed.")
            return false
        }
        let result = Completion()
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: action.reason) { success, error in
            // LAError's codes are negative; 1 stands for an error that is none of them.
            result.finish(success ? 0 : (error as? LAError).map { Int32($0.errorCode) } ?? 1)
        }
        let status = MainLoop.wait(for: result, timeout: 120)
        context.invalidate()
        let approved = status == 0
        if !approved { output.stderr(Self.notConfirmed(status)) }
        if approved, output.setup { output.stdout("  " + Style.done("Confirmed")) }
        return approved
    }

    private func loadSaved(_ output: SystemOutput) -> (NEFilterManager, SavedFilter)? {
        let manager = NEFilterManager.shared()
        let result = Completion()
        manager.loadFromPreferences { error in result.finish(error == nil ? 0 : 1) }
        guard MainLoop.wait(for: result, timeout: Self.preferencesTimeout) == 0 else {
            output.stderr("Cannot read this Mac's content filter settings. Try again in a moment.")
            return nil
        }
        let provider = manager.providerConfiguration
        let configuration = try? ProviderConfiguration(vendorConfiguration: provider?.vendorConfiguration)
        return (manager, SavedFilter(providerBundleID: provider?.filterDataProviderBundleIdentifier,
                                     enabled: manager.isEnabled, configuration: configuration))
    }

    private func save(_ manager: NEFilterManager, _ output: SystemOutput, firstSave: Bool = false) -> Bool {
        let result = Completion()
        manager.saveToPreferences { error in result.finish(error == nil ? 0 : 1) }
        let saved = MainLoop.wait(for: result, timeout: Self.preferencesTimeout) == 0
        if !saved {
            output.stderr(firstSave
                ? "macOS did not save blackice's filter. If you clicked Don't Allow, run blackice start again and click Allow."
                : "Saving the content filter settings failed. Try again in a moment.")
        }
        return saved
    }

    private func remove(_ manager: NEFilterManager, _ output: SystemOutput) -> Bool {
        let result = Completion()
        manager.removeFromPreferences { error in result.finish(error == nil ? 0 : 1) }
        let removed = MainLoop.wait(for: result, timeout: Self.preferencesTimeout) == 0
        if !removed { output.stderr("Removing the content filter settings failed. Try again in a moment.") }
        return removed
    }

    /// The request's exit status, whether macOS replaced a running extension of another version,
    /// and whether it had to wait for the person to allow the extension. 130 when `stopping` said
    /// to stop waiting first: macOS goes on with the request on its own.
    private func runExtensionRequest(_ request: OSSystemExtensionRequest, _ output: SystemOutput, deactivating: Bool = false,
                                     stopping: () -> Bool = { false })
        -> (status: Int32, replaced: Bool, neededApproval: Bool, afterRestart: Bool) {
        let result = Completion()
        let delegate = ExtensionRequestDelegate(result: result, output: output, deactivating: deactivating)
        request.delegate = delegate
        OSSystemExtensionManager.shared.submitRequest(request)
        let status = withExtendedLifetime(delegate) {
            MainLoop.wait(for: result, timeout: Self.extensionRequestTimeout, stopping: stopping)
        }
        if status == nil, stopping() { return (ExitCode.interrupted, delegate.replaced, delegate.neededApproval, delegate.afterRestart) }
        guard let status else {
            output.stderr(deactivating
                ? "macOS did not finish removing the network extension in time. Run blackice stop again."
                : "Gave up waiting after 10 minutes. Allow the network extension as above, then run blackice start again.")
            return (ExitCode.software, delegate.replaced, delegate.neededApproval, delegate.afterRestart)
        }
        return (status, delegate.replaced, delegate.neededApproval, delegate.afterRestart)
    }
}

/// A result set once, from any thread.
final class Completion: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Int32?

    func finish(_ status: Int32) {
        lock.lock(); defer { lock.unlock() }
        if value == nil { value = status }
    }

    var status: Int32? {
        lock.lock(); defer { lock.unlock() }
        return value
    }
}

enum MainLoop {
    /// Runs the main run loop (where NetworkExtension and SystemExtensions call back) until the
    /// completion is set or the timeout passes, or `stopping` says to stop, which it is asked
    /// every 0.1 s at most. nil on timeout or stop.
    static func wait(for completion: Completion, timeout: TimeInterval, stopping: () -> Bool = { false }) -> Int32? {
        let deadline = Date().addingTimeInterval(timeout)
        while completion.status == nil && Date() < deadline && !stopping() {
            if !RunLoop.main.run(mode: .default, before: Date().addingTimeInterval(0.1)) {
                Thread.sleep(forTimeInterval: 0.05)
            }
        }
        return completion.status
    }
}

final class ExtensionRequestDelegate: NSObject, OSSystemExtensionRequestDelegate {
    private let result: Completion
    private let output: SystemOutput
    private let deactivating: Bool
    /// Set when macOS asked to replace a running extension of another version and we said yes.
    private(set) var replaced = false
    /// Set when macOS held the request until the person allowed the extension.
    private(set) var neededApproval = false
    /// Set when macOS finishes removing the extension at the next restart.
    private(set) var afterRestart = false

    init(result: Completion, output: SystemOutput, deactivating: Bool) {
        self.result = result
        self.output = output
        self.deactivating = deactivating
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        neededApproval = true
        // stop said so before the request.
        if deactivating { return }
        ExtensionApproval.lines(macOS: SystemSettings.majorVersion, opened: SystemSettings.openExtensions(), setup: output.setup)
            .forEach(output.stdout)
    }

    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension candidate: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        guard ExtensionReplacement.allowed(existingID: existing.bundleIdentifier, existingVersion: existing.bundleVersion,
                                           candidateID: candidate.bundleIdentifier, candidateVersion: candidate.bundleVersion) else {
            output.stderr("blackice: refusing to replace extension version \(existing.bundleVersion) with older " +
                          "\(candidate.bundleVersion); to roll back on purpose run blackice stop, then start")
            return .cancel
        }
        if existing.bundleVersion != candidate.bundleVersion { replaced = true }
        return .replace
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        if result == .completed {
            if !deactivating, neededApproval { output.stdout("  " + Style.done("Allowed")) }
            self.result.finish(ExitCode.success)
        } else if deactivating {
            afterRestart = true
            self.result.finish(ExitCode.success)
        } else {
            output.stderr("macOS finishes setting up the network extension at the next restart. Restart the Mac, " +
                          "then run blackice start again.")
            self.result.finish(ExitCode.tempFail)
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let error = error as NSError
        // Stopping something that was never activated (a start that failed early) is not a failure.
        if deactivating, error.domain == OSSystemExtensionErrorDomain,
           error.code == OSSystemExtensionError.Code.extensionNotFound.rawValue {
            result.finish(ExitCode.success)
            return
        }
        output.stderr("macOS refused the network extension request: \(error.localizedDescription) " +
                      "(\(error.domain) \(error.code)).")
        if let hint = CLI.extensionRefusalHint(domain: error.domain, code: error.code) { output.stderr(hint) }
        result.finish(ExitCode.software)
    }
}

/// The builds of the extension that macOS has enabled and is not uninstalling, from a properties
/// request. Never asks the person and never replaces anything.
final class ExtensionPropertiesDelegate: NSObject, OSSystemExtensionRequestDelegate {
    private let result: Completion
    private(set) var running: [String] = []

    init(result: Completion) { self.result = result }

    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        running = properties.filter { $0.isEnabled && !$0.isUninstalling }.map(\.bundleVersion)
        result.finish(ExitCode.success)
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {}

    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension candidate: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .cancel
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        self.result.finish(ExitCode.success)
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        result.finish(ExitCode.software)
    }
}

/// Opens System Settings where macOS lists the network extensions waiting for the person's OK.
enum SystemSettings {
    static var majorVersion: Int { ProcessInfo.processInfo.operatingSystemVersion.majorVersion }

    /// false when it could not be opened, for example with nobody logged in at the screen.
    static func openExtensions() -> Bool {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        process.arguments = [ExtensionApproval.settingsURL(macOS: majorVersion)]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            process.waitUntilExit()
            return process.terminationStatus == 0
        } catch {
            return false
        }
    }
}
