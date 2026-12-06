import Darwin
import Foundation
import Testing
@testable import BlackiceCLI
@testable import BlackiceCore
@testable import BlackiceMenu

private func records(_ url: URL) throws -> [[String: Any]] {
    let text = try String(contentsOf: url, encoding: .utf8)
    return try text.split(separator: "\n").map {
        try #require(try JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any])
    }
}

private func record(_ entry: LogRecord) throws -> [String: Any] {
    try #require(try JSONSerialization.jsonObject(with: EventLog.encode(entry, at: Date())) as? [String: Any])
}

/// The types of an event's records, with the hook line of those that have one: "hook_exited 4".
private func steps(_ log: [[String: Any]], event: String) -> [String] {
    log.filter { $0["event"] as? String == event }.compactMap { record in
        guard let type = record["type"] as? String else { return nil }
        return (record["hook_line"] as? Int).map { "\(type) \($0)" } ?? type
    }
}

private func lines(_ records: [String]) -> Data { Data((records.joined(separator: "\n") + "\n").utf8) }

private final class Answers: @unchecked Sendable {
    let sent = Recorder<AnswerRequest>()

    var send: AnswerSender {
        { request in
            self.sent.append(request)
            return AnswerReply(status: .done, reason: request.kind == .approve ? "approved" : "denied", message: "ok")
        }
    }
}

/// A time of day a test moves by hand.
private final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var date = Date(timeIntervalSince1970: 1_800_000_000)

    var now: Date {
        lock.lock(); defer { lock.unlock() }
        return date
    }

    func advance(_ seconds: TimeInterval) {
        lock.lock(); defer { lock.unlock() }
        date.addTimeInterval(seconds)
    }
}

/// What stands in for an agent: a program of macOS, started as an agent's hook is, with that
/// agent's instructions on its command line or in its environment.
private enum StandIn {
    /// /usr/bin/false: it exits with status 1 whatever it is given, as an agent that is not
    /// signed in does.
    case fails
    /// /usr/bin/true: it exits with status 0 and prints nothing.
    case printsNothing
    /// /bin/echo: it prints what it is given, the instructions and the notes first, and this
    /// answer last. The notes end with a line break, so the answer is a line of its own. Not for
    /// Codex, whose instructions and notes reach it as one line.
    case answers(String)
    /// /bin/sleep, for opencode only, whose arguments the runner leaves as they are.
    case sleeps(Int)

    func table(_ instructions: String) -> String {
        let program: String, app: String, arguments: String
        switch self {
        case .fails: (program, app, arguments) = ("/usr/bin/false", "com.apple.false", "")
        case .printsNothing: (program, app, arguments) = ("/usr/bin/true", "com.apple.true", "")
        case .answers(let answer): (program, app, arguments) = ("/bin/echo", "com.apple.echo", "args = [\"\(answer)\"]\n")
        case .sleeps(let seconds): (program, app, arguments) = ("/bin/sleep", "com.apple.sleep", "args = [\"\(seconds)\"]\n")
        }
        return "[[hook]]\non = \"connection\"\nprogram = \"\(program)\"\napp = \"\(app)\"\n\(arguments)instructions = \"\(instructions)\"\n"
    }
}

/// A configuration in ask mode with these agents' hooks, in this order, and `agent` as its
/// [agent] table, with notes (`StandIn.answers`).
private func agents(_ hooks: [(String, StandIn)], agent: String, timeout: Int = 5, generation: UInt64 = 1) throws -> DaemonConfiguration {
    try DaemonConfiguration(generation: generation, configText: "mode = \"ask\"\ntimeout_seconds = \(timeout)\n"
        + hooks.map { $0.1.table($0.0) }.joined() + "[agent]\nnotes = \"Use node.\"\n" + agent + "\n")
}

/// The line of the hook of `instructions` in `configuration`.
private func line(_ instructions: AgentInstructions, in configuration: DaemonConfiguration) throws -> Int {
    try #require(configuration.config.hooks.first { $0.program?.instructions == instructions }).line
}

/// A runner for the stand-ins: no agent's real home is looked at, and a program that exits at once
/// counts wherever the tests run, as on a Mac with SIP on.
private func agentRunner(_ directory: URL, minimumStart: TimeInterval = 10,
                         identify: (@Sendable (pid_t) -> IdentityResolution)? = nil,
                         unsafeHome: @escaping @Sendable (HookProgram, [String: String]) -> String? = { _, _ in nil }) throws -> HookRunner {
    try HookRunner(options: .init(
        workDirectory: directory.appendingPathComponent("work", isDirectory: true),
        environment: HookRunner.environment(for: try UserAccount.current()),
        minimumStartBudget: minimumStart, gracePeriod: 0.3,
        identify: identify ?? { CodeIdentity.resolve(childPID: $0) }, unsafeHome: unsafeHome, kernelChecksLaunch: { true }))
}

/// When the agent that answers fails by itself, the next connected agent answers that event. On 20
/// and 29 November 2026 one agent's hook failed in 200 ms for every event while two other agents
/// were connected, and 168 of 183 and 169 of 188 events were dropped at their timeout.
struct AgentFallbackTests {
    private static let fx = "[[hook]]\non = 'connection'\nprogram = '/opt/fx'\napp = 'com.vercel.fx'\nteam = 'JW6Y669B67'\ninstructions = 'fx'\n"
    private static let claude = "[[hook]]\non = 'connection'\nprogram = '/opt/claude'\napp = 'com.anthropic.claude-code'\nteam = 'Q6L2SF6YDW'\ninstructions = 'claude-code'\n"
    private static let codex = "[[hook]]\non = 'connection'\nprogram = '/opt/codex'\napp = 'codex'\nteam = '2DC432GLL2'\ninstructions = 'codex'\n"
    private static let plain = "[[hook]]\non = 'connection'\nrun = 'notify'\n"

    /// `fallbackHooks`: the other agents' hooks, in the order of the file, when `answers` names an
    /// agent and `fallback` is not off.
    @Test func theOtherAgentsHooksAreTheFallback() throws {
        let hooks = Self.fx + Self.plain + Self.claude + Self.codex
        func config(_ agent: String, hooks text: String = hooks) throws -> BlackiceConfig {
            try BlackiceConfig(text: "mode = 'ask'\n" + text + agent)
        }
        func agents(_ list: [Hook]) -> [String] { list.map { $0.program?.instructions?.rawValue ?? "run" } }

        let claude = try config("[agent]\nanswers = 'claude-code'\n")
        #expect(claude.fallback && agents(claude.fallbackHooks) == ["fx", "codex"])
        // The hooks that run first are as they were: the answering agent's, and those of no agent.
        #expect(agents(claude.activeHooks) == ["run", "claude-code"])
        #expect(!claude.summary.contains("fallback"))
        #expect(agents(try config("[agent]\nanswers = 'codex'\nfallback = true\n").fallbackHooks) == ["fx", "claude-code"])

        let off = try config("[agent]\nanswers = 'claude-code'\nfallback = false\n")
        #expect(!off.fallback && off.fallbackHooks.isEmpty && agents(off.activeHooks) == ["run", "claude-code"])
        #expect(off.summary.hasSuffix(", Claude Code answers, fallback off"))

        // People answer, or every hook runs already, or there is no other agent.
        #expect(try config("[agent]\nanswers = 'you'\n").fallbackHooks.isEmpty)
        #expect(try config("").fallbackHooks.isEmpty && config("").fallback)
        #expect(try config("[agent]\nnotes = 'n'\n").fallbackHooks.isEmpty)
        #expect(try config("[agent]\nanswers = 'fx'\n", hooks: Self.fx + Self.plain).fallbackHooks.isEmpty)

        func error(_ text: String) -> ConfigError? {
            do {
                _ = try BlackiceConfig(text: text)
                return nil
            } catch {
                return error as? ConfigError
            }
        }
        let wrong = error("mode = 'ask'\n" + Self.fx + "[agent]\nanswers = 'fx'\nfallback = 'no'\n")
        #expect(wrong?.line == 10 && wrong?.message.contains("fallback must be true or false") == true)
        #expect(error("mode = 'ask'\nfallback = false\n")?.message.contains("unknown key 'fallback' at the top level") == true)
        #expect(error("mode = 'ask'\n[agent]\nfallback = false\nfallback = true\n") != nil)
    }

    /// The records of a fallback, with exactly these keys.
    @Test func theFallbackHasItsRecords() throws {
        let fallback = try record(.hookFallback(eventID: "ev-1", hookLine: 4, toHookLine: 11, reason: "exit_status"))
        #expect(Set(fallback.keys) == ["ts", "type", "event", "hook_line", "to_hook_line", "reason"])
        #expect(fallback["type"] as? String == "hook_fallback" && fallback["event"] as? String == "ev-1")
        #expect(fallback["hook_line"] as? Int == 4 && fallback["to_hook_line"] as? Int == 11 && fallback["reason"] as? String == "exit_status")

        #expect(try record(.hookAnswered(eventID: "ev-1", hookLine: 11, .deny, fallback: true))["fallback"] as? Bool == true)
        #expect(try record(.hookAnswered(eventID: "ev-1", hookLine: 4, .deny))["fallback"] == nil)
        #expect(try record(.hookNoAnswer(eventID: "ev-1", hookLine: 11, .exitStatus(1), fallback: true))["fallback"] as? Bool == true)
        #expect(try record(.hookNoAnswer(eventID: "ev-1", hookLine: 4, .exitStatus(1)))["fallback"] == nil)

        let since = Date(timeIntervalSince1970: 1_794_690_184.5)
        let failing = try record(.hooksFailing(count: 10, reason: "exit_status", stderrLine: "", fallbackAnswered: 9, since: since))
        #expect(Set(failing.keys) == ["ts", "type", "count", "reason", "stderr_line", "fallback_answered", "since"])
        #expect(failing["fallback_answered"] as? Int == 9)
        #expect(try record(.hooksFailing(count: 10, reason: "exit_status", stderrLine: "", since: since))["fallback_answered"] == nil)
    }

    /// The answering agent exits with status 1, and the next one's answer is sent, once, with the
    /// event's token.
    @Test func theNextAgentAnswersWhenTheAnsweringOneFails() async throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let logURL = dir.appendingPathComponent("events.jsonl")
        let daemon = Daemon(log: try EventLog(url: logURL), runner: try agentRunner(dir))
        let answers = Answers()
        let configuration = try agents([("claude-code", .answers("approve 10m")), ("fx", .fails), ("opencode", .answers("deny"))],
                                       agent: "answers = \"fx\"")
        let fx = try line(.fx, in: configuration), claude = try line(.claudeCode, in: configuration)
        let event = testEvent(id: "ev-1")
        await daemon.handle(event, with: configuration, send: answers.send)

        let log = try records(logURL)
        #expect(steps(log, event: "ev-1") == [
            "event_received", "hook_started \(fx)", "hook_exited \(fx)", "hook_no_answer \(fx)", "hook_fallback \(fx)",
            "hook_started \(claude)", "hook_exited \(claude)", "hook_answer \(claude)",
        ])
        let fallback = try #require(log.first { $0["type"] as? String == "hook_fallback" })
        #expect(fallback["to_hook_line"] as? Int == claude && fallback["reason"] as? String == "exit_status")
        #expect(log.first { $0["type"] as? String == "hook_no_answer" }?["fallback"] == nil)
        #expect(log.last?["fallback"] as? Bool == true && log.last?["answer"] as? String == "approve")
        // The first of the other agents in the file, and only that one.
        #expect(answers.sent.items == [AnswerRequest(kind: .approve, app: try #require(event.app.identity), host: "example.com",
                                                     seconds: 600, token: testToken)])
    }

    /// Each fallback is tried when the one before it failed the same way; with none left the event
    /// waits for its deadline as before. Only the answering agent's failures count for the run.
    @Test func eachNextAgentIsTriedAndOnlyTheAnsweringOnesFailuresCount() async throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let logURL = dir.appendingPathComponent("events.jsonl")
        let daemon = Daemon(log: try EventLog(url: logURL), runner: try agentRunner(dir))
        let answers = Answers()
        let configuration = try agents([("fx", .fails), ("claude-code", .printsNothing), ("codex", .fails)], agent: "answers = \"fx\"")
        let fx = try line(.fx, in: configuration), claude = try line(.claudeCode, in: configuration)
        let codex = try line(.codex, in: configuration)
        for index in 1...2 { await daemon.handle(testEvent(id: "ev-\(index)"), with: configuration, send: answers.send) }

        var log = try records(logURL)
        #expect(steps(log, event: "ev-1") == [
            "event_received", "hook_started \(fx)", "hook_exited \(fx)", "hook_no_answer \(fx)", "hook_fallback \(fx)",
            "hook_started \(claude)", "hook_exited \(claude)", "hook_no_answer \(claude)", "hook_fallback \(claude)",
            "hook_started \(codex)", "hook_exited \(codex)", "hook_no_answer \(codex)",
        ])
        let fallbacks = log.filter { $0["type"] as? String == "hook_fallback" && $0["event"] as? String == "ev-1" }
        #expect(fallbacks.map { $0["to_hook_line"] as? Int } == [claude, codex])
        #expect(fallbacks.map { $0["reason"] as? String } == ["exit_status", "no_line"])
        let missing = log.filter { $0["type"] as? String == "hook_no_answer" && $0["event"] as? String == "ev-1" }
        #expect(missing.map { $0["fallback"] as? Bool } == [nil, true, true])
        #expect(answers.sent.items.isEmpty)
        // Six hooks gave no answer, two of them the answering agent's: not yet a run of three.
        #expect(!log.contains { $0["type"] as? String == "hooks_failing" })
        #expect(FailingHooks.read(url: logURL, minimum: 1)?.count == 2)

        await daemon.handle(testEvent(id: "ev-3"), with: configuration, send: answers.send)
        log = try records(logURL)
        let failing = try #require(log.first { $0["type"] as? String == "hooks_failing" })
        #expect(failing["count"] as? Int == 3 && failing["fallback_answered"] == nil)
        #expect(FailingHooks.read(url: logURL) == FailingHooks(
            count: 3, since: (log.first { $0["type"] as? String == "hook_no_answer" }?["ts"] as? String).flatMap(FailingHooks.date),
            last: (failing["ts"] as? String).flatMap(FailingHooks.date), reason: "it exited with status 1"))
    }

    /// No other agent takes the place of a hook that was refused, whose agent's home changed, or
    /// that ran out of time: the event waits for its owner, or is over.
    @Test func noAgentTakesThePlaceOfARefusedOrLateHook() async throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let answers = Answers()
        func run(_ name: String, _ runner: HookRunner, _ configuration: DaemonConfiguration) async throws -> [[String: Any]] {
            let logURL = dir.appendingPathComponent(name + ".jsonl")
            let daemon = Daemon(log: try EventLog(url: logURL), runner: runner)
            await daemon.handle(testEvent(id: "ev-1"), with: configuration, send: answers.send)
            return try records(logURL)
        }
        let failing = try agents([("fx", .fails), ("claude-code", .answers("approve 24h"))], agent: "answers = \"fx\"")
        let fx = try line(.fx, in: failing)

        // Its signature is another's.
        let other = IdentityResolution.verified(SigningIdentity(signingID: "com.example.other", teamID: "ABCDE12345"))
        var log = try await run("refused", try agentRunner(dir, identify: { _ in other }), failing)
        #expect(steps(log, event: "ev-1") == ["event_received", "hook_refused \(fx)"])

        // A file in its agent's home that it would load as instructions, there before it starts.
        log = try await run("home", try agentRunner(dir, unsafeHome: { program, _ in
            program.instructions == .fx ? "/h/.fx/AGENTS.md" : nil
        }), failing)
        #expect(steps(log, event: "ev-1") == ["event_received", "hook_refused \(fx)"])
        #expect(log.last?["reason"] as? String == "agent_home")

        // The file appears while it runs: whatever it did does not count, and nobody else is asked.
        let checks = Recorder<String>()
        log = try await run("changed", try agentRunner(dir, unsafeHome: { _, _ in
            checks.append("check")
            return checks.items.count > 1 ? "/h/.fx/AGENTS.md" : nil
        }), failing)
        #expect(steps(log, event: "ev-1") == ["event_received", "hook_started \(fx)", "hook_exited \(fx)", "hook_no_answer \(fx)"])
        #expect(log.last?["reason"] as? String == "agent_home")

        // Still deciding when its time ran out.
        let slow = try agents([("opencode", .sleeps(30)), ("claude-code", .answers("approve 24h"))], agent: "answers = \"opencode\"",
                              timeout: 1)
        let opencode = try line(.opencode, in: slow)
        log = try await run("late", try agentRunner(dir), slow)
        #expect(steps(log, event: "ev-1") == ["event_received", "hook_started \(opencode)", "hook_killed \(opencode)",
                                               "hook_no_answer \(opencode)"])
        #expect(log.last?["reason"] as? String == "deadline")

        #expect(answers.sent.items.isEmpty)
    }

    /// The next agent runs only while the runner would still start a hook that waited for the
    /// event; `fallback = false` keeps it out altogether.
    @Test func notWithTooLittleTimeLeftAndNotWhenTurnedOff() async throws {
        let now = Date()
        func starts(deadlineIn seconds: TimeInterval, timeout: Int) -> Bool {
            let event = HookEvent(id: "ev-1", token: testToken, app: .init(signingID: "com.example.tool", teamID: "ABCDE12345", path: "/Applications/Tool.app"),
                                  host: "example.com", ip: "203.0.113.7", port: 443, deadline: now.addingTimeInterval(seconds))
            return Daemon.startsInTime(event, timeoutSeconds: timeout, minimumStartBudget: 10, at: now)
        }
        #expect(starts(deadlineIn: 10, timeout: 60) && !starts(deadlineIn: 9.9, timeout: 60))
        // With a timeout shorter than the budget, the whole timeout is what a hook needs.
        #expect(starts(deadlineIn: 5, timeout: 5) && !starts(deadlineIn: 4.9, timeout: 5))
        #expect(!starts(deadlineIn: -1, timeout: 60))

        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let logURL = dir.appendingPathComponent("events.jsonl")
        let daemon = Daemon(log: try EventLog(url: logURL), runner: try agentRunner(dir))
        let answers = Answers()
        // 5 s of a 60 s timeout left when the answering agent fails: under the 10 s a hook needs.
        let long = try agents([("fx", .fails), ("claude-code", .answers("deny"))], agent: "answers = \"fx\"", timeout: 60)
        let fx = try line(.fx, in: long), claude = try line(.claudeCode, in: long)
        let failed = ["event_received", "hook_started \(fx)", "hook_exited \(fx)", "hook_no_answer \(fx)"]
        await daemon.handle(testEvent(id: "ev-1", deadlineIn: 5), with: long, send: answers.send)
        #expect(steps(try records(logURL), event: "ev-1") == failed)
        #expect(answers.sent.items.isEmpty)
        // With 30 s left it runs.
        await daemon.handle(testEvent(id: "ev-2", deadlineIn: 30), with: long, send: answers.send)
        #expect(steps(try records(logURL), event: "ev-2").suffix(4) == ["hook_fallback \(fx)", "hook_started \(claude)", "hook_exited \(claude)",
                                                                         "hook_answer \(claude)"])
        #expect(answers.sent.items.map(\.kind) == [.deny])

        let off = try agents([("fx", .fails), ("claude-code", .answers("deny"))], agent: "answers = \"fx\"\nfallback = false")
        await daemon.handle(testEvent(id: "ev-3"), with: off, send: answers.send)
        #expect(steps(try records(logURL), event: "ev-3") == failed)
        #expect(answers.sent.items.count == 1)
    }

    /// After three failures in a row the answering agent is not tried for every event: a new one
    /// goes straight to the next agent, the answering one is tried first again ten minutes after
    /// its last try, and one answer from it ends the run. A daemon that starts again tries it
    /// first, and so does one that gets another configuration.
    @Test func afterThreeFailuresTheAnsweringAgentIsTriedEveryTenMinutes() async throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let logURL = dir.appendingPathComponent("events.jsonl")
        let clock = TestClock()
        let runner = try agentRunner(dir)
        let daemon = Daemon(log: try EventLog(url: logURL), runner: runner, now: { clock.now })
        let answers = Answers()
        let broken = try agents([("fx", .fails), ("claude-code", .answers("deny"))], agent: "answers = \"fx\"")
        let reloaded = try agents([("fx", .fails), ("claude-code", .answers("deny"))], agent: "answers = \"fx\"", generation: 2)
        let mended = try agents([("fx", .answers("approve 1h")), ("claude-code", .answers("deny"))], agent: "answers = \"fx\"",
                                generation: 2)
        let fx = try line(.fx, in: broken), claude = try line(.claudeCode, in: broken)
        let tried = ["event_received", "hook_started \(fx)", "hook_exited \(fx)", "hook_no_answer \(fx)", "hook_fallback \(fx)",
                     "hook_started \(claude)", "hook_exited \(claude)", "hook_answer \(claude)"]
        let skipped = ["event_received", "hook_fallback \(fx)", "hook_started \(claude)", "hook_exited \(claude)", "hook_answer \(claude)"]
        func handle(_ index: Int, _ configuration: DaemonConfiguration, with daemon: Daemon,
                    deadlineIn seconds: TimeInterval = 30) async throws -> [String] {
            await daemon.handle(testEvent(id: "ev-\(index)", deadlineIn: seconds), with: configuration, send: answers.send)
            return steps(try records(logURL), event: "ev-\(index)")
        }
        func reason(_ index: Int) throws -> String? {
            try records(logURL).first { $0["type"] as? String == "hook_fallback" && $0["event"] as? String == "ev-\(index)" }?["reason"] as? String
        }

        // Up to the third failure it is tried each time, however close together.
        for index in 1...3 { #expect(try await handle(index, broken, with: daemon) == tried) }
        #expect(try reason(3) == "exit_status")
        // The run's record counts the events the other agent answered before it.
        let failing = try #require(try records(logURL).first { $0["type"] as? String == "hooks_failing" })
        #expect(failing["count"] as? Int == 3 && failing["fallback_answered"] as? Int == 2)

        // From then on, not within ten minutes of its last try.
        #expect(try await handle(4, broken, with: daemon) == skipped)
        #expect(try reason(4) == "failing")
        clock.advance(Daemon.retryAnswererAfter - 1)
        #expect(try await handle(5, broken, with: daemon) == skipped)
        // Ten minutes after it: tried once, and the next event is not.
        clock.advance(1)
        #expect(try await handle(6, broken, with: daemon) == tried)
        #expect(try await handle(7, broken, with: daemon) == skipped)
        #expect(FailingHooks.read(url: logURL) == FailingHooks(
            count: 4, since: (try records(logURL).first { $0["type"] as? String == "hook_no_answer" }?["ts"] as? String).flatMap(FailingHooks.date),
            last: (try records(logURL).last { $0["type"] as? String == "hook_no_answer" }?["ts"] as? String).flatMap(FailingHooks.date),
            reason: "it exited with status 1", fallbackAnswered: 7, fallbackLine: claude))
        // A clock set back does not keep it from being tried.
        clock.advance(-3600)
        #expect(try await handle(8, broken, with: daemon) == tried)
        // An event with too little time left for another agent (4 s of a timeout of 5) is the
        // answering agent's alone, as it always was.
        #expect(try await handle(9, broken, with: daemon, deadlineIn: 4) == Array(tried.prefix(4)))

        // A daemon that starts again takes the run's count from the log and tries the agent first.
        let again = Daemon(log: try EventLog(url: logURL), runner: runner, now: { clock.now })
        #expect(try await handle(10, broken, with: again) == tried)
        #expect(try await handle(11, broken, with: again) == skipped)
        // So does one that gets another configuration: its owner may have mended the agent, or
        // picked another to answer.
        #expect(try await handle(12, reloaded, with: again) == tried)
        #expect(try await handle(13, reloaded, with: again) == skipped)

        // Mended: its next try answers, the run is over, and it is tried for every event again.
        clock.advance(Daemon.retryAnswererAfter)
        #expect(try await handle(14, mended, with: again) == ["event_received", "hook_started \(fx)", "hook_exited \(fx)", "hook_answer \(fx)"])
        let log = try records(logURL)
        #expect(log.last?["type"] as? String == "hooks_recovered" && log.last?["after"] as? Int == 8)
        #expect(try await handle(15, mended, with: again).last == "hook_answer \(fx)")
        #expect(FailingHooks.read(url: logURL, minimum: 1) == nil)
        #expect(try await handle(16, broken, with: again) == tried)
        // Every event but the late one was answered, once.
        #expect(answers.sent.items.count == 15)
    }

    /// A daemon that starts again runs an event's hooks once more when the one before it stopped
    /// between a hook that failed and the one that was to answer in its place.
    @Test func anEventWhoseNextAgentHadNotRunIsNotOver() throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let url = dir.appendingPathComponent("events.jsonl")
        let log = try EventLog(url: url)
        let event = testEvent(id: "ev-1")
        func failed(_ line: Int, fallback: Bool = false) throws {
            try log.append(.hookStarted(eventID: "ev-1", hookLine: line, pid: 100))
            try log.append(.hookFinished(eventID: "ev-1", HookResult(hookLine: line, outcome: .exited(status: 1), stderr: "",
                                                                     stderrTruncated: false, duration: 0.2)))
            try log.append(.hookNoAnswer(eventID: "ev-1", hookLine: line, .exitStatus(1), fallback: fallback))
        }
        try log.append(.eventReceived(event))
        try failed(4)
        #expect(EndedEvents(url: url).contains(event))
        try log.append(.hookFallback(eventID: "ev-1", hookLine: 4, toHookLine: 11, reason: "exit_status"))
        #expect(!EndedEvents(url: url).contains(event))
        try failed(11, fallback: true)
        #expect(EndedEvents(url: url).contains(event))
    }

    /// What `blackice status` and the menu read: a hook that ran in the answering agent's place
    /// neither counts for the run nor ends it, and its answers are counted apart.
    @Test func theRunIsTheAnsweringAgentsWhoeverAnswersInItsPlace() throws {
        func noAnswer(_ id: Int, line: Int = 12, fallback: Bool = false) -> String {
            #"{"type":"hook_no_answer","event":"ev-\#(id)","hook_line":\#(line),"reason":"exit_status","status":1\#(fallback ? #","fallback":true"# : ""),"ts":"2027-01-15T07:0\#(id):00.000Z"}"#
        }
        func answer(_ id: Int, line: Int = 30, fallback: Bool = true) -> String {
            #"{"type":"hook_answer","event":"ev-\#(id)","hook_line":\#(line),"answer":"deny"\#(fallback ? #","fallback":true"# : ""),"ts":"2027-01-15T07:0\#(id):30.000Z"}"#
        }
        func run(_ records: [String], partial: Bool = false) -> FailingHooks? {
            FailingHooks.parse(lines(records), partialFirstLine: partial)
        }
        let since = FailingHooks.date("2027-01-15T07:01:00.000Z"), last = FailingHooks.date("2027-01-15T07:03:00.000Z")

        // Another agent answered each event: the run goes on, with its answers beside it.
        #expect(run([noAnswer(1), answer(1), noAnswer(2), answer(2), noAnswer(3), answer(3)])
            == FailingHooks(count: 3, since: since, last: last, reason: "it exited with status 1", fallbackAnswered: 3, fallbackLine: 30))
        // A fallback that failed too is not one more of the run.
        #expect(run([noAnswer(1), noAnswer(1, line: 30, fallback: true), noAnswer(2), noAnswer(3), answer(3, line: 41)])
            == FailingHooks(count: 3, since: since, last: last, reason: "it exited with status 1", fallbackAnswered: 1, fallbackLine: 41))
        // The answering agent's own answer ends it, and the count of the others' with it.
        #expect(run([noAnswer(1), answer(1), noAnswer(2), answer(2), noAnswer(3), answer(4, line: 12, fallback: false)]) == nil)
        #expect(run([noAnswer(1), answer(1), answer(2, line: 12, fallback: false), noAnswer(3), noAnswer(4), noAnswer(5)])?.fallbackAnswered == 0)

        // The daemon's record has those before the stretch read; the ones after it are added.
        let failing = #"{"type":"hooks_failing","count":30,"reason":"exit_status","stderr_line":"","fallback_answered":40,"since":"2027-01-15T05:02:00.000Z","ts":"2027-01-15T07:02:00.000Z"}"#
        let long = try #require(run(["piece of a record\"}", answer(1), failing, answer(3), noAnswer(4), answer(4)], partial: true))
        #expect(long.count == 31 && long.fallbackAnswered == 42 && long.fallbackLine == 30)
        // A daemon that started again and counted fewer takes nothing away from what the stretch shows.
        let fewer = #"{"type":"hooks_failing","count":3,"reason":"exit_status","stderr_line":"","fallback_answered":1,"since":"2027-01-15T07:01:00.000Z","ts":"2027-01-15T07:03:10.000Z"}"#
        #expect(run([noAnswer(1), answer(1), noAnswer(2), answer(2), noAnswer(3), fewer, answer(3)])?.fallbackAnswered == 3)

        // A log from before there was a fallback reads as it did.
        #expect(run([noAnswer(1), noAnswer(2), noAnswer(3)])
            == FailingHooks(count: 3, since: since, last: last, reason: "it exited with status 1"))
        #expect(run([noAnswer(1), noAnswer(2), noAnswer(3), answer(4, line: 12, fallback: false)]) == nil)
    }

    /// `status` and the menu say that the events are answered while the agent fails, and by whom
    /// when the configuration at hand names it.
    @Test func statusAndTheMenuSayWhoAnsweredInItsPlace() throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let utc = try #require(TimeZone(identifier: "UTC"))
        let failing = FailingHooks(count: 4, since: start, last: start.addingTimeInterval(600), reason: "Invalid API key",
                                   fallbackAnswered: 212, fallbackLine: 30)
        let none = FailingHooks(count: 4, since: start, last: start.addingTimeInterval(600), reason: "Invalid API key")
        let now = start.addingTimeInterval(700)
        let plain = CLI.failingLine(none, now: now, timeZone: utc)
        #expect(!plain.contains("answered"))
        #expect(CLI.failingLine(failing, now: now, timeZone: utc, answeredBy: "Codex") == plain + "; Codex answered 212 in its place")
        #expect(CLI.failingLine(failing, now: now, timeZone: utc) == plain + "; another agent answered 212 in its place")

        #expect(MenuPresentation.failingLine(none) == "Hooks failing (4 in a row): Invalid API key")
        #expect(MenuPresentation.failingLine(failing, answeredBy: "Codex") == "Hooks failing (4 in a row; Codex answered 212): Invalid API key")
        #expect(MenuPresentation.failingLine(failing) == "Hooks failing (4 in a row; another agent answered 212): Invalid API key")

        // Who answers, as `status` says it: the agents that take the answering one's place, in order.
        let hooks = Self.fx + Self.claude + Self.codex
        #expect(CLI.answeringLine(try BlackiceConfig(text: "mode = 'ask'\n" + hooks + "[agent]\nanswers = 'claude-code'\n"))
            == "Claude Code; when it fails: fx, then Codex")
        #expect(CLI.answeringLine(try BlackiceConfig(text: "mode = 'ask'\n" + hooks + "[agent]\nanswers = 'claude-code'\nfallback = false\n"))
            == "Claude Code; also connected: fx and Codex")
        #expect(CLI.answeringLine(try BlackiceConfig(text: "mode = 'ask'\n" + Self.fx + "[agent]\nanswers = 'fx'\n")) == "fx")
    }
}
