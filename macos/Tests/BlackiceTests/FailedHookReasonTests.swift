import Darwin
import Foundation
import Testing
@testable import BlackiceCore

private func records(_ url: URL) throws -> [[String: Any]] {
    let text = try String(contentsOf: url, encoding: .utf8)
    return try text.split(separator: "\n").map {
        try #require(try JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any])
    }
}

private func record(_ entry: LogRecord) throws -> [String: Any] {
    try #require(try JSONSerialization.jsonObject(with: EventLog.encode(entry, at: Date())) as? [String: Any])
}

/// One configuration with these hooks, each a `run` line.
private func hooks(_ runs: String...) throws -> DaemonConfiguration {
    try DaemonConfiguration(generation: 1, configText: "mode = \"ask\"\ntimeout_seconds = 5\n" + runs.map {
        "[[hook]]\non = \"connection\"\nrun = '\($0)'\n"
    }.joined())
}

private final class Answers: @unchecked Sendable {
    let sent = Recorder<AnswerRequest>()

    var send: AnswerSender {
        { request in
            self.sent.append(request)
            return AnswerReply(status: .done, reason: request.kind == .approve ? "approved" : "denied", message: "ok")
        }
    }
}

private func lines(_ records: [String]) -> Data { Data((records.joined(separator: "\n") + "\n").utf8) }

/// A hook that fails by itself says why even when it wrote its error to stdout and nothing to
/// stderr, as one agent's did 235 times in a row on the Mac from 20 to 29 November 2026.
struct FailedHookReasonTests {
    private let notLoggedIn = "Invalid API key: run the login command"

    /// The start of the last non-empty line, escape sequences out, printable ASCII only, cut.
    @Test func theLastLineOfStdoutIsCutAndMadePrintable() {
        func line(_ text: String, truncated: Bool = false) -> String? {
            HookAnswer.failedLinePrefix(Data(text.utf8), truncated: truncated)
        }
        #expect(line("Starting\n\n  \(notLoggedIn)  \n\n") == notLoggedIn)
        #expect(line("one line") == "one line")
        // Colors, a title and a link go; what they dressed stays.
        #expect(line("\u{1B}[1;31mError:\u{1B}[0m no credit left\r\n") == "Error: no credit left")
        #expect(line("\u{1B}]0;agent\u{07}\u{1B}]8;;https://x.example\u{1B}\\sign in\u{1B}]8;;\u{1B}\\ first") == "sign in first")
        // A line that is only escape sequences is no line: the one before it is the last.
        #expect(line("quota exceeded\n\u{1B}[0m\n") == "quota exceeded")
        // Anything else that is not printable ASCII becomes "?": a tab, a bell, a dot above the line.
        #expect(line("Invalid key · run\tlogin\u{07}") == "Invalid key ? run?login?")
        // Cut, with a mark, at `failedLineCharacters`; whole at the limit.
        let long = String(repeating: "e", count: HookAnswer.failedLineCharacters + 80)
        #expect(line(long) == String(repeating: "e", count: HookAnswer.failedLineCharacters) + "…")
        let whole = String(repeating: "w", count: HookAnswer.failedLineCharacters)
        #expect(line(whole) == whole)
        #expect(HookAnswer.failedLineCharacters == 120 && HookAnswer.shownPrefixCharacters == 24)
        // Nothing to show: no output, only blank lines, or more output than the daemon reads,
        // whose last line is not known.
        #expect(line("") == nil)
        #expect(line(" \n\t\n\r\n") == nil)
        #expect(line("Error: x\n", truncated: true) == nil)
    }

    /// `stdout_line` is written for another exit status and for a signal, and for nothing else.
    @Test func theRecordHasTheLineForAnExitStatusAndASignalOnly() throws {
        let exited = try record(.hookNoAnswer(eventID: "ev-1", hookLine: 4, .exitStatus(1), stdoutLine: notLoggedIn))
        #expect(exited["reason"] as? String == "exit_status" && exited["status"] as? Int == 1)
        #expect(exited["stdout_line"] as? String == notLoggedIn)
        #expect(Set(exited.keys) == ["ts", "type", "event", "hook_line", "reason", "status", "stdout_line"])
        let signaled = try record(.hookNoAnswer(eventID: "ev-1", hookLine: 4, .signaled(SIGSEGV), stdoutLine: "about to crash"))
        #expect(signaled["signal"] as? Int == Int(SIGSEGV) && signaled["stdout_line"] as? String == "about to crash")
        // With no line, or an empty one, the record is as it was.
        #expect(try record(.hookNoAnswer(eventID: "ev-1", hookLine: 4, .exitStatus(1)))["stdout_line"] == nil)
        #expect(try record(.hookNoAnswer(eventID: "ev-1", hookLine: 4, .exitStatus(1), stdoutLine: ""))["stdout_line"] == nil)
        // Never for the other reasons, whatever the caller passes: their last line is model output.
        let others: [HookResult.NoAnswer] = [.deadline, .output(.noLine), .output(.outputTooLong),
                                             .output(.unrecognized(prefix: "I approve")), .unsafeHome("/h/.fx/AGENTS.md")]
        for missing in others {
            #expect(try record(.hookNoAnswer(eventID: "ev-1", hookLine: 4, missing, stdoutLine: "x"))["stdout_line"] == nil)
        }

        let since = Date(timeIntervalSince1970: 1_794_690_184.5)
        let failing = try record(.hooksFailing(count: 3, reason: "exit_status", stderrLine: "", stdoutLine: notLoggedIn, since: since))
        #expect(Set(failing.keys) == ["ts", "type", "count", "reason", "stderr_line", "stdout_line", "since"])
        #expect(failing["stdout_line"] as? String == notLoggedIn && failing["stderr_line"] as? String == "")
        #expect(try record(.hooksFailing(count: 3, reason: "exit_status", stderrLine: "", stdoutLine: "", since: since))["stdout_line"] == nil)
    }

    /// Which results have a line at all: a hook that failed by itself, not one that answered, ran
    /// out of time or printed something that is not an answer.
    @Test func onlyAHookThatFailedByItselfHasALine() {
        func result(_ outcome: HookResult.Outcome, _ stdout: String, truncated: Bool = false) -> HookResult {
            HookResult(hookLine: 4, outcome: outcome, stderr: "", stderrTruncated: false, duration: 0.2,
                       stdout: Data(stdout.utf8), stdoutTruncated: truncated)
        }
        let failed = result(.exited(status: 1), "banner\n\(notLoggedIn)\n")
        #expect(Daemon.failedLine(failed, .exitStatus(1)) == notLoggedIn)
        #expect(Daemon.failedLine(result(.signaled(signal: SIGABRT), "abort: bad state\n"), .signaled(SIGABRT)) == "abort: bad state")
        #expect(Daemon.failedLine(result(.exited(status: 1), ""), .exitStatus(1)) == nil)
        #expect(Daemon.failedLine(result(.exited(status: 1), "x\n", truncated: true), .exitStatus(1)) == nil)
        let reasons: [HookResult.NoAnswer] = [.deadline, .output(.noLine), .output(.outputTooLong),
                                              .output(.unrecognized(prefix: "I approve")), .unsafeHome("/h/.fx/AGENTS.md")]
        for missing in reasons {
            #expect(Daemon.failedLine(result(.exited(status: 0), "I approve\n"), missing) == nil)
        }
    }

    /// The daemon's records for a hook that prints its error on stdout and exits with status 1,
    /// for one that answers, and for one whose last line is not an answer.
    @Test func theDaemonLogsTheLineOfAHookThatFailed() async throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let logURL = dir.appendingPathComponent("events.jsonl")
        let daemon = Daemon(log: try EventLog(url: logURL), runner: try testRunner(dir))
        let answers = Answers()
        let failing = try hooks(#"printf "agent 2.1\n\033[31m\#(notLoggedIn)\033[0m\n"; exit 1"#)
        for index in 1...3 { await daemon.handle(testEvent(id: "ev-\(index)"), with: failing, send: answers.send) }
        var log = try records(logURL)
        let missing = log.filter { $0["type"] as? String == "hook_no_answer" }
        #expect(missing.count == 3 && missing.allSatisfy { $0["stdout_line"] as? String == notLoggedIn })
        let third = try #require(log.last)
        #expect(third["type"] as? String == "hooks_failing" && third["count"] as? Int == 3)
        #expect(third["stderr_line"] as? String == "" && third["stdout_line"] as? String == notLoggedIn)
        // Nothing else of stdout is in the log: not the banner, and not in the hook's own record.
        let text = try String(contentsOf: logURL, encoding: .utf8)
        #expect(!text.contains("agent 2.1"))
        #expect(log.filter { $0["type"] as? String == "hook_exited" }.allSatisfy { $0["stdout_line"] == nil })
        // What `blackice status` and the menu say.
        #expect(FailingHooks.read(url: logURL)?.reason == notLoggedIn)

        // A hook killed by a signal of its own.
        await daemon.handle(testEvent(id: "ev-4"), with: try hooks(#"echo "out of memory"; kill -SEGV $$"#), send: answers.send)
        log = try records(logURL)
        let signaled = try #require(log.last { $0["type"] as? String == "hook_no_answer" })
        #expect(signaled["reason"] as? String == "signaled" && signaled["stdout_line"] as? String == "out of memory")

        // An answer, and a last line that is not one, keep no line of stdout.
        await daemon.handle(testEvent(id: "ev-5"), with: try hooks(#"echo "my reasons"; echo deny"#), send: answers.send)
        await daemon.handle(testEvent(id: "ev-6"), with: try hooks(#"echo "my reasons"; echo "I would approve it""#), send: answers.send)
        log = try records(logURL)
        #expect(log.filter { ["ev-5", "ev-6"].contains($0["event"] as? String ?? "") }.allSatisfy { $0["stdout_line"] == nil })
        let unrecognized = try #require(log.last { $0["type"] as? String == "hook_no_answer" })
        #expect(unrecognized["reason"] as? String == "unrecognized_line" && unrecognized["line_prefix"] as? String == "I would approve it")
        // The hook that answered left nothing of its stdout; the other one only its two prefixes.
        #expect(log.filter { $0["event"] as? String == "ev-5" }.allSatisfy { record in
            !record.values.contains { "\($0)".contains("my reasons") }
        })
        #expect(unrecognized["previous_prefix"] as? String == "my reasons")
        #expect(answers.sent.items.count == 1)
    }

    /// The reason of a run: the last line on stderr, else the line on stdout, else the words.
    @Test func theRunsReasonPrefersStderrThenStdout() throws {
        func noAnswer(_ id: Int, stdout: String? = nil) -> String {
            let line = stdout.map { #","stdout_line":"\#($0)""# } ?? ""
            return #"{"type":"hook_no_answer","event":"ev-\#(id)","hook_line":12,"reason":"exit_status","status":1\#(line),"ts":"2027-01-15T07:0\#(id):00.000Z"}"#
        }
        func exited(_ id: Int, stderr: String) -> String {
            #"{"type":"hook_exited","event":"ev-\#(id)","hook_line":12,"status":1,"stderr":"\#(stderr)","ts":"2027-01-15T07:0\#(id):00.000Z"}"#
        }
        func reason(_ records: [String]) -> String? { FailingHooks.parse(lines(records), partialFirstLine: false)?.reason }

        // From the hooks' own records: stdout when stderr had no line.
        #expect(reason([noAnswer(1), noAnswer(2), noAnswer(3, stdout: notLoggedIn)]) == notLoggedIn)
        // stderr first, when the hook wrote to both.
        #expect(reason([noAnswer(1), noAnswer(2), exited(3, stderr: "fatal: no network\\n"), noAnswer(3, stdout: notLoggedIn)])
            == "fatal: no network")
        // The latest hook's reason, not an earlier one's line.
        #expect(reason([noAnswer(1, stdout: notLoggedIn), noAnswer(2), noAnswer(3)]) == "it exited with status 1")
        // A log from before the field, read as before.
        #expect(reason([noAnswer(1), noAnswer(2), noAnswer(3)]) == "it exited with status 1")

        // From the daemon's own record of the run.
        func failing(stderr: String, stdout: String?) -> String {
            let line = stdout.map { #","stdout_line":"\#($0)""# } ?? ""
            return #"{"type":"hooks_failing","count":30,"reason":"exit_status","stderr_line":"\#(stderr)"\#(line),"since":"2027-01-15T05:02:00.000Z","ts":"2027-01-15T07:30:00.000Z"}"#
        }
        #expect(reason([failing(stderr: "", stdout: notLoggedIn)]) == notLoggedIn)
        #expect(reason([failing(stderr: "fatal: no network", stdout: notLoggedIn)]) == "fatal: no network")
        #expect(reason([failing(stderr: "", stdout: nil)]) == "it exited with an error")
        #expect(reason([failing(stderr: "fatal: no network", stdout: nil)]) == "fatal: no network")
        // Escape sequences in a line someone wrote into the log by hand are taken out as well.
        #expect(reason([failing(stderr: "", stdout: "\\u001B[31mno credit\\u001B[0m")]) == "no credit")
    }
}
