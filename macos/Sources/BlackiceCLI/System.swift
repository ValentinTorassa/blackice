import Foundation
import BlackiceCore

/// Where a system command writes its lines.
public struct SystemOutput {
    public let stdout: (String) -> Void
    public let stderr: (String) -> Void
    /// The first start, right after the questions (step 1): start numbers Touch ID step 2 and
    /// allowing the extension step 3.
    public let setup: Bool
    /// Whether start ends with its own lines: that blackice is on, and after a first start the
    /// "Next" commands. Not when more setup follows, and the caller says what happened.
    public let next: Bool
    /// Start loads the file as written, mode and `answers` included. Otherwise (`blackice start`) a
    /// mode or an answerer switched with `blackice mode` or the menu since the last start stays
    /// while the file is the one started then, unchanged (`ProviderConfiguration.starting`). `agent connect` and
    /// the first start, right after the questions, load the file as written.
    public let asWritten: Bool

    public init(stdout: @escaping (String) -> Void, stderr: @escaping (String) -> Void, setup: Bool = false,
                next: Bool = true, asWritten: Bool = false) {
        self.stdout = stdout
        self.stderr = stderr
        self.setup = setup
        self.next = next
        self.asWritten = asWritten
    }
}

/// The commands that talk to macOS: activating the extension, saving the filter preference,
/// reaching the extension over XPC, and loading the daemon's LaunchAgent. The real implementation
/// is BlackiceSystem.NESystemControl; tests and unsigned builds use `UnsignedSystem`. Each method
/// returns the exit status.
public protocol SystemControlling {
    func start(configText: String, output: SystemOutput) -> Int32
    func stop(output: SystemOutput) -> Int32
    func status(output: SystemOutput) -> Int32
    func setMode(_ mode: Mode, output: SystemOutput) -> Int32
    /// `blackice mode ask --agent NAME`: the mode, and who answers in it, with one Touch ID.
    func setMode(_ mode: Mode, answerer: Answerer?, output: SystemOutput) -> Int32
    /// `blackice pending`: the paused connections and the approvals.
    func pending(output: SystemOutput) -> Int32
    /// `blackice approve` and `deny`. Confirms a person with Touch ID first.
    func answer(_ request: AnswerRequest, output: SystemOutput) -> Int32
    /// `blackice approve` with several `--host`: the same app, duration and Touch ID for each host.
    func answer(all requests: [AnswerRequest], output: SystemOutput) -> Int32
    /// `blackice deny --all`: forgets every approval. Confirms a person with Touch ID first.
    func forgetApprovals(output: SystemOutput) -> Int32
    /// `blackice daemon`: registers with the extension, takes the configuration it holds, and runs
    /// that configuration's hooks for each event until the connection ends.
    func runDaemon(output: SystemOutput) -> Int32
    /// `blackice agent install`: writes the daemon's LaunchAgent and loads it. No Touch ID.
    func installAgent(output: SystemOutput) -> Int32
    /// `blackice agent uninstall`: unloads the LaunchAgent and removes it. No Touch ID.
    func uninstallAgent(output: SystemOutput) -> Int32
    /// The mode blackice filters in now; nil when it is not filtering (or that cannot be read).
    func runningMode() -> Mode?
    /// `blackice report`: what `log show` prints of the filter's flow lines over the last
    /// `minutes`. Reading the log needs neither Touch ID nor the signed app.
    func flowLog(minutes: Int) -> LogShowResult
    /// `blackice report`: the daemon's `event_received` records stamped in `window`, from its event
    /// log (ReceivedEvents); nil when there is no log, or it cannot be read.
    func receivedEvents(in window: ClosedRange<Date>) -> Int?
    /// `blackice run --log -- COMMAND`: runs the command in this terminal and logs its connections
    /// (RunCommand). Returns the command's exit status.
    func run(_ command: [String], output: SystemOutput) -> Int32
}

extension SystemControlling {
    /// Only the signed app reaches the extension, which logs a run.
    public func run(_ command: [String], output: SystemOutput) -> Int32 {
        output.stderr(UnsignedSystem.refusal("run"))
        return ExitCode.unavailable
    }
}

extension SystemControlling {
    /// A system that changes only the mode: `--agent` gets nowhere there.
    public func setMode(_ mode: Mode, answerer: Answerer?, output: SystemOutput) -> Int32 {
        guard answerer == nil else {
            output.stderr("blackice mode --agent works only from the signed Blackice.app.")
            return ExitCode.unavailable
        }
        return setMode(mode, output: output)
    }
}

extension SystemControlling {
    /// One answer at a time, stopping at the first that does not go through. NESystemControl asks
    /// for Touch ID once for all of them instead.
    public func answer(all requests: [AnswerRequest], output: SystemOutput) -> Int32 {
        for request in requests {
            let status = answer(request, output: output)
            guard status == ExitCode.success else { return status }
        }
        return requests.isEmpty ? ExitCode.usage : ExitCode.success
    }
}

extension SystemControlling {
    public func runningMode() -> Mode? { nil }
    /// /usr/bin/log, from any build.
    public func flowLog(minutes: Int) -> LogShowResult { FlowLog.show(minutes: minutes) }
    /// The user's own ~/Library/Logs/blackice/events.jsonl, from any build.
    public func receivedEvents(in window: ClosedRange<Date>) -> Int? {
        guard let account = try? UserAccount.current() else { return nil }
        return ReceivedEvents.count(url: DaemonPaths.eventLog(home: account.homeURL), in: window)
    }
}

/// What every build says that is not Blackice.app signed with the Developer ID.
public struct UnsignedSystem: SystemControlling {
    public init() {}

    /// Also what a person sees who runs the command through a symbolic link, since then the
    /// process is not the signed app.
    public static func refusal(_ command: String) -> String {
        "blackice \(command) works only from the signed Blackice.app in /Applications: run the blackice command " +
            "the installer added, or /Applications/Blackice.app/Contents/MacOS/blackice, not a symbolic link to it."
    }

    public func start(configText: String, output: SystemOutput) -> Int32 { refuse("start", output) }
    public func stop(output: SystemOutput) -> Int32 { refuse("stop", output) }
    public func status(output: SystemOutput) -> Int32 { refuse("status", output) }
    public func setMode(_ mode: Mode, output: SystemOutput) -> Int32 { refuse("mode", output) }
    public func pending(output: SystemOutput) -> Int32 { refuse("pending", output) }
    public func answer(_ request: AnswerRequest, output: SystemOutput) -> Int32 { refuse(request.kind.rawValue, output) }
    public func forgetApprovals(output: SystemOutput) -> Int32 { refuse("deny", output) }
    public func runDaemon(output: SystemOutput) -> Int32 { refuse("daemon", output) }
    public func installAgent(output: SystemOutput) -> Int32 { refuse("agent", output) }
    public func uninstallAgent(output: SystemOutput) -> Int32 { refuse("agent", output) }

    private func refuse(_ command: String, _ output: SystemOutput) -> Int32 {
        output.stderr(Self.refusal(command))
        return ExitCode.unavailable
    }
}

/// `blackice agent install` and `uninstall` as NESystemControl runs them. They need neither Touch
/// ID nor the Developer ID signature; install only refuses a binary outside Blackice.app, before
/// it touches anything. The parts come in as functions so tests can use a temporary home and a
/// fake launchctl.
public struct AgentCommands {
    public let account: () throws -> UserAccount
    /// The running binary's path, symlinks resolved.
    public let binary: () -> String?
    public let launchctl: ([String]) -> LaunchctlResult

    public init(account: @escaping () throws -> UserAccount, binary: @escaping () -> String?,
                launchctl: @escaping ([String]) -> LaunchctlResult) {
        self.account = account
        self.binary = binary
        self.launchctl = launchctl
    }

    /// The real user, the running binary and /bin/launchctl.
    public static var live: AgentCommands {
        AgentCommands(account: UserAccount.current, binary: LaunchAgent.runningBinary, launchctl: LaunchAgent.run)
    }

    public func install(output: SystemOutput) -> Int32 {
        let path: String
        do {
            path = try LaunchAgent.checkBundledBinary(binary() ?? "an unknown path")
        } catch {
            output.stderr("blackice agent install: \(error)")
            return ExitCode.unavailable
        }
        do {
            try LaunchAgentInstaller(account: try account(), launchctl: launchctl).install(binary: path, say: output.stdout)
            return ExitCode.success
        } catch {
            output.stderr("blackice agent install: \(error)")
            return ExitCode.software
        }
    }

    public func uninstall(output: SystemOutput) -> Int32 {
        do {
            try LaunchAgentInstaller(account: try account(), launchctl: launchctl).uninstall(say: output.stdout)
            return ExitCode.success
        } catch {
            output.stderr("blackice agent uninstall: \(error)")
            return ExitCode.software
        }
    }
}
