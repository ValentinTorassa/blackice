import Foundation
import Testing
@testable import BlackiceCore

// Sleep and wake as the daemon and the filter are told of them (SystemPower.swift): the records,
// the answer macOS waits for, and the filter's control lines. A measurement: no test here pins a
// verdict, a deadline or a hook, because none changes.

/// Stands in for IOKit: hands the daemon the messages a test sends, and notes each call in order.
private final class FakePower: SystemPowerSource, @unchecked Sendable {
    private let lock = NSLock()
    private var handler: (@Sendable (UInt32, Int) -> Void)?
    private var noted: [String] = []
    private let accepts: Bool
    private var reading: Int?

    init(accepts: Bool = true, capabilities: Int? = 15) {
        self.accepts = accepts
        reading = capabilities
    }

    var calls: [String] {
        lock.lock(); defer { lock.unlock() }
        return noted
    }

    func read(_ capabilities: Int?) {
        lock.lock(); defer { lock.unlock() }
        reading = capabilities
    }

    func register(_ handler: @escaping @Sendable (UInt32, Int) -> Void) -> Bool {
        lock.lock(); defer { lock.unlock() }
        noted.append("register")
        guard accepts else { return false }
        self.handler = handler
        return true
    }

    func allow(_ notificationID: Int) {
        lock.lock(); defer { lock.unlock() }
        noted.append("allow \(notificationID)")
    }

    func capabilities() -> Int? {
        lock.lock(); defer { lock.unlock() }
        noted.append("capabilities")
        return reading
    }

    /// A message as macOS would send it.
    func send(_ message: SystemPowerMessage, _ notificationID: Int) { send(message.messageType, notificationID) }

    func send(_ messageType: UInt32, _ notificationID: Int) {
        lock.lock()
        let handler = self.handler
        lock.unlock()
        handler?(messageType, notificationID)
    }
}

private func records(_ url: URL) throws -> [[String: Any]] {
    guard let text = try? String(contentsOf: url, encoding: .utf8) else { return [] }
    return try text.split(separator: "\n").map {
        try #require(try JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any])
    }
}

private func line(_ record: LogRecord) throws -> String {
    String(decoding: try EventLog.encode(record, at: Date(timeIntervalSince1970: 1_796_500_000.5)), as: UTF8.self)
}

/// One configuration with one hook, a `run` line.
private func hook(_ run: String, timeout: Int = 5) throws -> DaemonConfiguration {
    try DaemonConfiguration(generation: 1, configText: "mode = \"ask\"\ntimeout_seconds = \(timeout)\n"
        + "[[hook]]\non = \"connection\"\nrun = '\(run)'\n")
}

private let taken: AnswerSender = { request in
    AnswerReply(status: .done, reason: request.kind == .approve ? "approved" : "denied", message: "ok")
}

struct SleepSignalsTests {
    /// IOMessage.h: `iokit_common_msg(n)` is `sys_iokit | sub_iokit_common | n`, with `sys_iokit`
    /// 0x38 << 26 and `sub_iokit_common` 0.
    @Test func messagesAreIOKitsOwn() {
        let numbers: [(SystemPowerMessage, UInt32)] = [
            (.canSleep, 0x270), (.willSleep, 0x280), (.willNotSleep, 0x290), (.hasPoweredOn, 0x300), (.willPowerOn, 0x320),
        ]
        #expect(numbers.count == SystemPowerMessage.allCases.count)
        for (message, number) in numbers {
            let type = UInt32(0x38) << 26 | number
            #expect(message.messageType == type)
            #expect(SystemPowerMessage(messageType: type) == message)
        }
        #expect(SystemPowerMessage.allCases.map(\.rawValue)
            == ["can_sleep", "will_sleep", "will_not_sleep", "will_power_on", "has_powered_on"])
        // The messages this registration does not send: a power off, a restart, a capability change.
        for other: UInt32 in [0x240, 0x250, 0x310, 0x340, 0] {
            #expect(SystemPowerMessage(messageType: UInt32(0x38) << 26 | other) == nil)
        }
        #expect(SystemPowerMessage(messageType: 0x270) == nil)
        // macOS waits for an answer to the two that come before a sleep, and to no other.
        #expect(SystemPowerMessage.allCases.filter(\.waitsForAnswer) == [.canSleep, .willSleep])
    }

    @Test func aFullWakeHasTheDisplay() {
        #expect(SystemCapabilities.cpu | SystemCapabilities.graphics | SystemCapabilities.audio | SystemCapabilities.network == 15)
        #expect(SystemCapabilities.isFullWake(15))
        #expect(SystemCapabilities.isFullWake(SystemCapabilities.cpu | SystemCapabilities.graphics))
        #expect(!SystemCapabilities.isFullWake(SystemCapabilities.cpu | SystemCapabilities.network))
        #expect(!SystemCapabilities.isFullWake(SystemCapabilities.cpu))
        #expect(!SystemCapabilities.isFullWake(0))
    }

    @Test func theRecordsAreOneLineEach() throws {
        #expect(try line(.systemPower(.willSleep, hooksRunning: 2, hooksWaiting: 1, capabilities: 15))
            == #"{"capabilities":15,"hooks_running":2,"hooks_waiting":1,"message":"will_sleep","ts":"2026-12-05T19:46:40.500Z","type":"system_power"}"#)
        // No capabilities published: the field is left out, not written as null or 0.
        #expect(try line(.systemPower(.hasPoweredOn, hooksRunning: 0, hooksWaiting: 0, capabilities: nil))
            == #"{"hooks_running":0,"hooks_waiting":0,"message":"has_powered_on","ts":"2026-12-05T19:46:40.500Z","type":"system_power"}"#)
        #expect(try line(.hookOutsideFullWake(eventID: "ev-0a1b2c3d", hookLine: 12, capabilities: 9))
            == #"{"capabilities":9,"event":"ev-0a1b2c3d","hook_line":12,"ts":"2026-12-05T19:46:40.500Z","type":"hook_outside_full_wake"}"#)
        for message in SystemPowerMessage.allCases {
            #expect(try line(.systemPower(message, hooksRunning: 0, hooksWaiting: 0, capabilities: nil))
                .contains("\"message\":\"\(message.rawValue)\""))
        }
    }

    /// Each message becomes a record, and the two that macOS waits on are answered before
    /// anything else is read or written.
    @Test func everyMessageIsRecordedAndASleepIsAllowedAtOnce() throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let logURL = dir.appendingPathComponent("events.jsonl")
        let daemon = Daemon(log: try EventLog(url: logURL), runner: try testRunner(dir))
        let power = FakePower(capabilities: 15)
        let said = Recorder<String>()
        daemon.watchSystemPower(power) { said.append($0) }
        #expect(power.calls == ["register"] && said.items.isEmpty)
        #expect(try records(logURL).isEmpty)

        power.send(.canSleep, 7)
        power.send(.willNotSleep, 8)
        power.send(.canSleep, 9)
        power.send(.willSleep, 10)
        power.read(9)
        power.send(.willPowerOn, 11)
        power.send(.hasPoweredOn, 12)
        // A message this registration is not documented to send: not answered, not recorded.
        power.send(UInt32(0x38) << 26 | 0x340, 13)

        #expect(power.calls == ["register", "allow 7", "capabilities", "capabilities", "allow 9", "capabilities",
                                "allow 10", "capabilities", "capabilities", "capabilities"])
        let log = try records(logURL)
        #expect(log.allSatisfy { $0["type"] as? String == "system_power" })
        #expect(log.compactMap { $0["message"] as? String }
            == ["can_sleep", "will_not_sleep", "can_sleep", "will_sleep", "will_power_on", "has_powered_on"])
        #expect(log.compactMap { $0["capabilities"] as? Int } == [15, 15, 15, 15, 9, 9])
        #expect(log.allSatisfy { $0["hooks_running"] as? Int == 0 && $0["hooks_waiting"] as? Int == 0 })
        #expect(log.allSatisfy { $0["event"] == nil })
    }

    /// The record is stamped with when the message came, read before the answer, and a Mac whose
    /// root domain publishes no capabilities still gets its records.
    @Test func theRecordSaysWhenTheMessageCame() throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let logURL = dir.appendingPathComponent("events.jsonl")
        let daemon = Daemon(log: try EventLog(url: logURL), runner: try testRunner(dir))
        let power = FakePower(capabilities: nil)
        daemon.watchSystemPower(power)
        let came = Date(timeIntervalSince1970: 1_796_500_000.5)
        daemon.systemPower(SystemPowerMessage.willSleep.messageType, notificationID: 3, at: came)
        let log = try records(logURL)
        #expect(log.count == 1 && log[0]["ts"] as? String == "2026-12-05T19:46:40.500Z")
        #expect(log[0]["message"] as? String == "will_sleep" && log[0]["capabilities"] == nil)
        #expect(power.calls == ["register", "allow 3", "capabilities"])
    }

    /// A registration that macOS refuses is said once, and the daemon goes on with no records.
    @Test func aRefusedRegistrationIsSaidOnce() throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let logURL = dir.appendingPathComponent("events.jsonl")
        let daemon = Daemon(log: try EventLog(url: logURL), runner: try testRunner(dir))
        let power = FakePower(accepts: false)
        let said = Recorder<String>()
        daemon.watchSystemPower(power) { said.append($0) }
        // A second call watches nothing new and says nothing again.
        daemon.watchSystemPower(FakePower()) { said.append($0) }
        #expect(said.items.count == 1)
        #expect(said.items.first?.contains("refused the registration for system power") == true)
        power.send(.willSleep, 1)
        #expect(power.calls == ["register"])
        #expect(try records(logURL).isEmpty)
    }

    /// With no source, as in every other test and in a build that is not the signed app, nothing
    /// is read and nothing is written.
    @Test func aDaemonThatWatchesNothingWritesNothing() async throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let logURL = dir.appendingPathComponent("events.jsonl")
        let daemon = Daemon(log: try EventLog(url: logURL), runner: try testRunner(dir))
        daemon.systemPower(SystemPowerMessage.willSleep.messageType, notificationID: 1)
        await daemon.handle(testEvent(id: "ev-1"), with: try hook("echo approve 10m"), send: taken)
        #expect(try records(logURL).compactMap { $0["type"] as? String }
            == ["event_received", "hook_started", "hook_exited", "hook_answer"])
    }

    /// A hook that starts while the Mac is up without its display gets one more record, after its
    /// `hook_started`; in a full wake, and where no capabilities can be read, it gets none.
    @Test func aHookThatStartsOutsideAFullWakeIsMarked() async throws {
        let cases: [(Int?, [String])] = [
            (SystemCapabilities.cpu | SystemCapabilities.network,
             ["event_received", "hook_started", "hook_outside_full_wake", "hook_exited", "hook_answer"]),
            (15, ["event_received", "hook_started", "hook_exited", "hook_answer"]),
            (nil, ["event_received", "hook_started", "hook_exited", "hook_answer"]),
        ]
        for (capabilities, expected) in cases {
            let dir = try makePrivateDirectory()
            defer { removeTree(dir) }
            let logURL = dir.appendingPathComponent("events.jsonl")
            let daemon = Daemon(log: try EventLog(url: logURL), runner: try testRunner(dir))
            daemon.watchSystemPower(FakePower(capabilities: capabilities))
            let answers = Recorder<AnswerRequest>()
            await daemon.handle(testEvent(id: "ev-2"), with: try hook("echo approve 10m")) { request in
                answers.append(request)
                return AnswerReply(status: .done, reason: "approved", message: "ok")
            }
            let log = try records(logURL)
            #expect(log.compactMap { $0["type"] as? String } == expected, "\(String(describing: capabilities))")
            // The hook ran and its answer went out either way: the record changes nothing.
            #expect(answers.items.map(\.kind) == [.approve])
            if let marked = log.first(where: { $0["type"] as? String == "hook_outside_full_wake" }) {
                let started = try #require(log.first { $0["type"] as? String == "hook_started" })
                #expect(marked["event"] as? String == "ev-2" && marked["capabilities"] as? Int == 9)
                #expect(marked["hook_line"] as? Int == started["hook_line"] as? Int)
            }
        }
    }

    /// A sleep that comes while a hook runs is allowed all the same, and its record counts the hook.
    @Test func aSleepWhileAHookRunsCountsIt() async throws {
        let dir = try makePrivateDirectory()
        defer { removeTree(dir) }
        let logURL = dir.appendingPathComponent("events.jsonl")
        let daemon = Daemon(log: try EventLog(url: logURL), runner: try testRunner(dir))
        let power = FakePower()
        daemon.watchSystemPower(power)
        let configuration = try hook("sleep 30", timeout: 30)
        let running = Task { await daemon.handle(testEvent(id: "ev-3", deadlineIn: 30), with: configuration, send: taken) }
        #expect(await eventually(within: slowRunnerBound) { daemon.runner.runningCount == 1 })
        power.send(.willSleep, 21)
        daemon.runner.stopAll()
        await running.value
        #expect(power.calls.contains("allow 21"))
        let sleep = try #require(try records(logURL).first { $0["type"] as? String == "system_power" })
        #expect(sleep["hooks_running"] as? Int == 1 && sleep["hooks_waiting"] as? Int == 0)
    }

    @Test func theFiltersLineHoldsCountsOnly() {
        #expect(FilterPowerLine.detail(pending: 3, flows: 5, held: 2) == "pending=3 flows=5 held=2")
        #expect(FilterPowerLine.detail(pending: 0, flows: 0, held: 0) == "pending=0 flows=0 held=0")
    }
}
