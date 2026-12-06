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

/// The events of the records in the file at `url`, in order.
private func events(_ url: URL) throws -> [String] {
    try records(url).compactMap { $0["event"] as? String }
}

/// The log's files in `directory`, by name, each with what it holds; nil for one that cannot be
/// read as a file.
private func logs(in directory: URL) throws -> [String: Data?] {
    let names = try FileManager.default.contentsOfDirectory(atPath: directory.path).filter { $0.hasPrefix("events") }
    return Dictionary(uniqueKeysWithValues: names.map { ($0, try? Data(contentsOf: directory.appendingPathComponent($0))) })
}

/// A hook that ran for `id` and exited with status 2, as the daemon logs it.
private func fail(_ id: String, in log: EventLog, at date: Date, event: HookEvent? = nil) throws {
    try log.append(.eventReceived(event ?? testEvent(id: id)), at: date)
    try log.append(.hookStarted(eventID: id, hookLine: 7, pid: 100), at: date)
    try log.append(.hookFinished(eventID: id, HookResult(hookLine: 7, outcome: .exited(status: 2), stderr: "Error: no credit\n",
                                                         stderrTruncated: false, duration: 1)), at: date)
    try log.append(.hookNoAnswer(eventID: id, hookLine: 7, .exitStatus(2)), at: date.addingTimeInterval(1))
    try log.append(.verdict(eventID: id, .timedOut), at: date.addingTimeInterval(10))
}

/// A daemon that starts and finds the event log past 20 MiB sets it aside and goes on in a new
/// file; three logs set aside are kept. Up to 1.2.1 the log only grew: to 10 MB in 33 days on one
/// Mac, from 3 November to 6 December 2026, tests included.
struct EventLogRotationTests {
    @Test func theLimitAndTheNames() {
        #expect(EventLog.rotationBytes == 20 * 1024 * 1024 && EventLog.rotatedFiles == 3)
        let url = URL(fileURLWithPath: "/var/empty/logs/events.jsonl")
        #expect(EventLog.rotated(url, 1).path == "/var/empty/logs/events.1.jsonl")
        #expect(EventLog.rotated(url, 3).lastPathComponent == "events.3.jsonl")
        #expect(EventLog.rotated(URL(fileURLWithPath: "/var/empty/logs/events"), 2).lastPathComponent == "events.2")
    }

    /// A log at the limit or below stays as it is. One past it is set aside, whole, and the next
    /// record goes to a new file at the log's path.
    @Test func aLogPastTheLimitIsSetAside() throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let url = dir.appendingPathComponent("events.jsonl")
        let aside = EventLog.rotated(url, 1)
        let log = try EventLog(url: url)
        // Nothing to set aside in an empty log, whatever the limit.
        #expect(try !log.rotate(past: 0))
        try log.append(.noHooks(eventID: "ev-1"))
        let before = try Data(contentsOf: url)
        #expect(try !log.rotate() && !log.rotate(past: off_t(before.count)))
        #expect(try logs(in: dir) == ["events.jsonl": before])

        #expect(try log.rotate(past: off_t(before.count) - 1))
        #expect(try logs(in: dir) == ["events.1.jsonl": before, "events.jsonl": Data()])
        #expect(try permissions(url) == 0o600 && permissions(aside) == 0o600)
        try log.append(.noHooks(eventID: "ev-2"))
        try log.append(.noHooks(eventID: "ev-3"))
        #expect(try Data(contentsOf: aside) == before && events(url) == ["ev-2", "ev-3"])
        // Another log object, as the next daemon's, goes on in the new file.
        try EventLog(url: url).append(.noHooks(eventID: "ev-4"))
        #expect(try events(url) == ["ev-2", "ev-3", "ev-4"] && events(aside) == ["ev-1"])
    }

    /// Each log set aside takes the next name, three are kept and the oldest goes. All of them
    /// are left at mode 0600, one whose mode was changed by hand too.
    @Test func threeAreKeptAndTheOldestGoes() throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let url = dir.appendingPathComponent("events.jsonl")
        let aside = (1...3).map { EventLog.rotated(url, $0) }
        let log = try EventLog(url: url)
        for index in 1...5 {
            try log.append(.noHooks(eventID: "ev-\(index)"))
            #expect(try log.rotate(past: 0))
            #expect(try aside.filter(fileExists).map(events) == (max(1, index - 2)...index).reversed().map { ["ev-\($0)"] })
        }
        #expect(try logs(in: dir).keys.sorted() == ["events.1.jsonl", "events.2.jsonl", "events.3.jsonl", "events.jsonl"])
        #expect(try events(url).isEmpty)

        #expect(chmod(aside[1].path, 0o644) == 0 && chmod(aside[2].path, 0o640) == 0)
        try log.append(.noHooks(eventID: "ev-6"))
        #expect(try log.rotate(past: 0))
        #expect(try aside.map(events) == [["ev-6"], ["ev-5"], ["ev-4"]])
        #expect(try (aside + [url]).map(permissions) == [0o600, 0o600, 0o600, 0o600])

        // With one missing, the older one stays where it is: three are still the most there are.
        #expect(unlink(aside[1].path) == 0)
        try log.append(.noHooks(eventID: "ev-7"))
        #expect(try log.rotate(past: 0))
        #expect(try aside.map(events) == [["ev-7"], ["ev-6"], ["ev-4"]])
    }

    /// A rotation that cannot be done changes nothing: every check comes before the first move.
    /// The daemon says it once, and the log goes on in the file it has.
    @Test func aRotationThatCannotBeDoneChangesNothing() throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let url = dir.appendingPathComponent("events.jsonl")
        let aside = (1...3).map { EventLog.rotated(url, $0) }
        let log = try EventLog(url: url)
        try log.append(.noHooks(eventID: "ev-1"))
        #expect(try log.rotate(past: 0))
        try log.append(.noHooks(eventID: "ev-2"))

        func refused(_ what: String) throws {
            let before = try logs(in: dir)
            #expect(throws: FileSafetyError.self, "\(what)") { _ = try log.rotate(past: 0) }
            #expect(try logs(in: dir) == before, "\(what)")
        }
        // A name a log set aside would take holds something that is no log: a symlink,
        let other = dir.appendingPathComponent("other.txt")
        try Data("not a log\n".utf8).write(to: other)
        #expect(symlink(other.path, aside[2].path) == 0)
        try refused("a symlink")
        #expect(try Data(contentsOf: other) == Data("not a log\n".utf8))
        #expect(unlink(aside[2].path) == 0)
        // a directory,
        #expect(mkdir(aside[1].path, 0o700) == 0)
        try refused("a directory")
        #expect(rmdir(aside[1].path) == 0)
        // a file with a second name.
        let second = dir.appendingPathComponent("second-name")
        #expect(link(aside[0].path, second.path) == 0)
        try refused("a second link")
        #expect(unlink(second.path) == 0)
        // Or others can enter the directory.
        #expect(chmod(dir.path, 0o755) == 0)
        try refused("a directory others can enter")
        #expect(chmod(dir.path, 0o700) == 0)

        // The records go on in the same file.
        try log.append(.noHooks(eventID: "ev-3"))
        #expect(try events(url) == ["ev-2", "ev-3"] && events(aside[0]) == ["ev-1"])

        // The daemon says so once and goes on; the next start tries again.
        let said = Recorder<String>()
        let daemon = Daemon(log: log, runner: try testRunner(dir))
        #expect(mkdir(aside[1].path, 0o700) == 0)
        daemon.rotateLog(past: 0) { said.append($0) }
        #expect(said.items == ["the event log was not set aside: \(aside[1].path): is not a regular file"])
        #expect(try events(url) == ["ev-2", "ev-3"])
        #expect(rmdir(aside[1].path) == 0)
        daemon.rotateLog(past: 0) { said.append($0) }
        #expect(said.items.last == "the event log was set aside as events.1.jsonl, and a new one starts")
        #expect(try events(aside[0]) == ["ev-2", "ev-3"] && events(aside[1]) == ["ev-1"] && events(url).isEmpty)
        // A log within the limit is not worth a line.
        daemon.rotateLog { said.append($0) }
        daemon.rotateLog(past: 0) { said.append($0) }
        #expect(said.items.count == 2)
    }

    /// Those who read only the end of the log (`blackice status`, the menu, the daemon when it
    /// starts) read the end of the log set aside before a file that has just started.
    @Test func theEndOfTheLogIsReadAcrossTheRotation() throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let url = dir.appendingPathComponent("events.jsonl")
        let log = try EventLog(url: url)
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let first = testEvent(id: "ev-00000001")
        for index in 1...3 {
            try fail("ev-0000000\(index)", in: log, at: start.addingTimeInterval(TimeInterval(index * 60)), event: index == 1 ? first : nil)
        }
        let menu = RecentDecisions(url: url)
        let failing = try #require(FailingHooks.read(url: url))
        let ended = EndedEvents(url: url)
        let shown = menu.latest(limit: 5)
        let whole = try Data(contentsOf: url)
        #expect(failing.count == 3 && failing.reason == "Error: no credit" && ended.contains(first) && ended.ids.count == 3)
        #expect(shown.decisions.count == 3 && shown.failingHooks == failing)

        // The file that has just started is empty: everything comes from the one set aside.
        #expect(try log.rotate(past: 0))
        #expect(FailingHooks.read(url: url) == failing)
        #expect(EndedEvents(url: url) == ended)
        #expect(menu.latest(limit: 5) == shown && RecentDecisions(url: url).latest(limit: 5) == shown)
        let tail = try #require(EventLogTail.read(url, bytes: FailingHooks.tailBytes))
        #expect(tail.data == whole && !tail.partial)

        // Then some from each. The run of hooks failing goes on across the two files, and the
        // events of both are known to have ended.
        let fourth = testEvent(id: "ev-00000004")
        try fail("ev-00000004", in: log, at: start.addingTimeInterval(240), event: fourth)
        let both = try #require(FailingHooks.read(url: url))
        #expect(both.count == 4 && !both.atLeast && both.since == failing.since && both.last == start.addingTimeInterval(241))
        #expect(EndedEvents(url: url).contains(first) && EndedEvents(url: url).contains(fourth))
        #expect(menu.latest(limit: 5).decisions.count == 4 && menu.latest(limit: 5).failingHooks == both)

        // A stretch that starts inside the log set aside starts with a piece of a record.
        let current = try Data(contentsOf: url)
        let cut = try #require(EventLogTail.read(url, bytes: current.count + 100))
        #expect(cut.partial && cut.data == whole.suffix(100) + current)
        #expect(FailingHooks.parse(cut.data, partialFirstLine: cut.partial, minimum: 1)?.atLeast == true)
        // One that wants no more than the new file holds does not look further back.
        let enough = try #require(EventLogTail.read(url, bytes: current.count))
        #expect(enough.data == current && !enough.partial)
        #expect(EventLogTail.read(url, bytes: 10)?.partial == true)

        // An answer in the new file ends the run, as in one file.
        try log.append(.hookAnswered(eventID: "ev-00000005", hookLine: 7, .deny), at: start.addingTimeInterval(300))
        #expect(FailingHooks.read(url: url, minimum: 1) == nil)
    }

    /// A log that ended inside a record, after a write that failed part of the way, does not run
    /// into the first record of the next. Only the newest log set aside is read, and only with a
    /// log to read after it; a symlink is not followed.
    @Test func theTwoFilesAreJoinedAtALineBreak() throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let url = dir.appendingPathComponent("events.jsonl")
        let aside = EventLog.rotated(url, 1)
        let old = #"{"type":"hook_no_answer","event":"ev-1","hook_line":7,"reason":"exit_status","status":1,"ts":"2027-01-15T07:01:00.000Z"}"#
        let new = #"{"type":"hook_no_answer","event":"ev-2","hook_line":7,"reason":"exit_status","status":1,"ts":"2027-01-15T07:02:00.000Z"}"#
        try Data((old + "\n" + #"{"type":"hook_no_ans"#).utf8).write(to: aside)
        // No log, no end of it.
        #expect(EventLogTail.read(url, bytes: 4096) == nil && FailingHooks.read(url: url, minimum: 1) == nil)
        try Data((new + "\n").utf8).write(to: url)
        let tail = try #require(EventLogTail.read(url, bytes: 4096))
        #expect(String(decoding: tail.data, as: UTF8.self) == old + "\n" + #"{"type":"hook_no_ans"# + "\n" + new + "\n")
        #expect(FailingHooks.read(url: url, minimum: 1)?.count == 2)

        // The log before that one is not read: it would be more than 20 MiB back.
        try Data((old + "\n").utf8).write(to: EventLog.rotated(url, 2))
        try Data().write(to: aside)
        #expect(FailingHooks.read(url: url, minimum: 1)?.count == 1)
        #expect(unlink(aside.path) == 0 && symlink(EventLog.rotated(url, 2).path, aside.path) == 0)
        #expect(FailingHooks.read(url: url, minimum: 1)?.count == 1)
    }

    /// The daemon that starts after a rotation takes the run of failing hooks up from the log set
    /// aside: its first failure is the tenth, not the first.
    @Test func theNextDaemonCountsOnFromTheLogSetAside() async throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let url = dir.appendingPathComponent("events.jsonl")
        let log = try EventLog(url: url)
        let start = Date().addingTimeInterval(-3600)
        for index in 1...9 { try fail("ev-0000000\(index)", in: log, at: start.addingTimeInterval(TimeInterval(index))) }
        let said = Recorder<String>()
        Daemon(log: log, runner: try testRunner(dir)).rotateLog(past: 0) { said.append($0) }
        #expect(said.items.count == 1 && fileExists(EventLog.rotated(url, 1)))

        let daemon = Daemon(log: try EventLog(url: url), runner: try testRunner(dir))
        let configuration = try DaemonConfiguration(generation: 1, configText: "mode = \"ask\"\n[[hook]]\non = \"connection\"\nrun = \"exit 3\"\n")
        await daemon.handle(testEvent(id: "ev-0000000a"), with: configuration) { _ in
            AnswerReply(status: .done, reason: "denied", message: "ok")
        }
        let failing = try #require(try records(url).first { $0["type"] as? String == "hooks_failing" })
        #expect(failing["count"] as? Int == 10)
        // Since the first of the nine, to the millisecond the log keeps.
        let since = try #require((failing["since"] as? String).flatMap(FailingHooks.date))
        let first = try #require(FailingHooks.read(url: EventLog.rotated(url, 1))?.since)
        #expect(abs(since.timeIntervalSince(first)) < 0.01)
        #expect(FailingHooks.read(url: url)?.count == 10)
    }

    /// `blackice report` counts the events of its window in the log, and on into the logs set
    /// aside when the log starts inside the window.
    @Test func theReportsCountGoesOnIntoTheLogsSetAside() throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let url = dir.appendingPathComponent("events.jsonl")
        let log = try EventLog(url: url)
        let start = Date(timeIntervalSince1970: 1_793_000_000)
        // An event a minute for four hours, and a rotation after each of the first three.
        for minute in 0..<240 {
            if minute > 0, minute % 60 == 0 { #expect(try log.rotate(past: 0)) }
            let at = start.addingTimeInterval(TimeInterval(minute * 60))
            try log.append(.eventReceived(testEvent(id: "ev-\(minute)")), at: at)
            try log.append(.verdict(eventID: "ev-\(minute)", .denied), at: at.addingTimeInterval(1))
        }
        let end = start.addingTimeInterval(240 * 60)
        func count(last minutes: Int, chunk: Int = ReceivedEvents.chunkBytes) -> Int? {
            ReceivedEvents.count(url: url, in: end.addingTimeInterval(TimeInterval(-60 * minutes))...end, chunkBytes: chunk)
        }
        // Within the log, into the one before it, into the third, and all four whole.
        #expect(count(last: 30) == 30 && count(last: 60) == 60)
        #expect(count(last: 90) == 90 && count(last: 150) == 150 && count(last: 240) == 240 && count(last: 1000) == 240)
        for chunk in [7, 333, 4096] { #expect(count(last: 150, chunk: chunk) == 150, "\(chunk)") }
        // A log that has just started counts those of the one before it.
        #expect(try log.rotate(past: 0))
        #expect(count(last: 30) == 30)
        // One that is gone ends the count with what was read up to it.
        #expect(unlink(EventLog.rotated(url, 2).path) == 0)
        #expect(count(last: 150) == 60)
    }

    /// The files launchd sends the daemon's stdout and stderr to are created with mode 0644; the
    /// daemon makes them 0600. A pipe or a descriptor that is not open is left alone.
    @Test func theDaemonsOutputFilesAreMadePrivate() throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let out = dir.appendingPathComponent("daemon.out.log"), err = dir.appendingPathComponent("daemon.err.log")
        let descriptors = [out, err].map { open($0.path, O_WRONLY | O_CREAT | O_APPEND, 0o644) }
        defer { descriptors.forEach { close($0) } }
        #expect(descriptors.allSatisfy { $0 >= 0 })
        #expect(fchmod(descriptors[0], 0o644) == 0 && fchmod(descriptors[1], 0o660) == 0)
        var ends: [Int32] = [0, 0]
        #expect(pipe(&ends) == 0)
        defer { ends.forEach { close($0) } }
        var before = stat(), after = stat()
        #expect(fstat(ends[1], &before) == 0)

        makeDaemonOutputPrivate(descriptors + [ends[1], -1])
        #expect(try permissions(out) == 0o600 && permissions(err) == 0o600)
        #expect(fstat(ends[1], &after) == 0 && after.st_mode == before.st_mode)
        // What was written stays, and writing goes on.
        #expect(write(descriptors[1], "line\n", 5) == 5)
        #expect(try String(contentsOf: err, encoding: .utf8) == "line\n")
    }
}
