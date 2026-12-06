import Foundation

// Sleep and wake, as blackice is told of them. A measurement: it changes no verdict, no deadline
// and no hook.
//
// What the logs of one Mac showed from 1 to 6 December 2026: 590 of the 609 events that timed out
// ended with the Mac asleep, 612 of 1,717 agent runs slept through their wait and were killed at
// wake, and pmset counted 87 to 140 dark wakes a day. What they did not show is what blackice is
// told, and when: up to 1.2.1 the filter overrode neither `sleep(completionHandler:)` nor `wake()`,
// and the daemon registered for nothing. So nothing says yet whether a dark wake reaches the
// filter as a wake, how long the Mac stays up in one, or whether a hook that starts in one ever
// gets its answer through.
//
// Both sides now write down what they are told:
// - the filter writes a control line at `sleep` and at `wake`, with what waits at that moment
//   (`FilterPowerLine`), and lets the sleep go on at once;
// - the daemon registers for system power (IORegisterForSystemPower) and writes a `system_power`
//   record for each message, with the hooks that run and wait and the capabilities the power root
//   domain publishes, and allows the sleep at once; and it writes `hook_outside_full_wake` when a
//   hook starts while those capabilities are not a full wake's.
//
// These lines and records exist to choose a design from a few nights of them (hold the sleep
// while a hook runs, stop the deadlines while asleep, start no hook in a dark wake), and may go
// once it is chosen. Nothing should come to depend on them.

/// What macOS tells a process registered for system power, by the name the event log gives it.
public enum SystemPowerMessage: String, Sendable, CaseIterable {
    /// An idle sleep is being considered; any registered process may still refuse it.
    case canSleep = "can_sleep"
    /// The sleep begins and cannot be refused.
    case willSleep = "will_sleep"
    /// The idle sleep that `canSleep` announced was refused by someone.
    case willNotSleep = "will_not_sleep"
    /// Early in a wake, before most hardware has power.
    case willPowerOn = "will_power_on"
    /// The wake is complete.
    case hasPoweredOn = "has_powered_on"

    /// IOKit's message type. IOMessage.h defines each as `iokit_common_msg(n)`, a macro with a
    /// cast that Swift does not import: `sys_iokit` (0x38 << 26) with `n` in the low bits.
    public var messageType: UInt32 {
        switch self {
        case .canSleep: return 0xE000_0270
        case .willSleep: return 0xE000_0280
        case .willNotSleep: return 0xE000_0290
        case .hasPoweredOn: return 0xE000_0300
        case .willPowerOn: return 0xE000_0320
        }
    }

    /// nil for any other message: IORegisterForSystemPower documents these five.
    public init?(messageType: UInt32) {
        guard let message = Self.allCases.first(where: { $0.messageType == messageType }) else { return nil }
        self = message
    }

    /// Whether macOS waits for the receiver's answer (IOAllowPowerChange) before it goes on: for
    /// the two that come before a sleep, up to 30 s each. The other three must not be answered.
    public var waitsForAnswer: Bool { self == .canSleep || self == .willSleep }
}

/// The power root domain's "System Capabilities": a bit field, with IOPM.h's
/// `kIOPMSystemCapability…` bits. Awake with its display on, a Mac read 15 on 6 December 2026. A
/// dark wake is one with the CPU up and the display off, so it should read without the graphics
/// bit; what it does read is one of the things the records are there to show.
public enum SystemCapabilities {
    public static let cpu = 0x01
    public static let graphics = 0x02
    public static let audio = 0x04
    public static let network = 0x08

    /// Whether these capabilities are a full wake's: the display has power.
    public static func isFullWake(_ capabilities: Int) -> Bool { capabilities & graphics != 0 }
}

/// macOS's side of the measurement: the power notifications and the capabilities. BlackiceSystem's
/// `IOKitSystemPower` is the real one; tests have their own.
public protocol SystemPowerSource: AnyObject, Sendable {
    /// Registers for system power. From then on `handler` gets each message's type and the
    /// identifier its answer must carry, on a queue of the source's. False when macOS refused.
    func register(_ handler: @escaping @Sendable (_ messageType: UInt32, _ notificationID: Int) -> Void) -> Bool
    /// Lets the power change that `notificationID` names go on (IOAllowPowerChange).
    func allow(_ notificationID: Int)
    /// The power root domain's capabilities now; nil when it publishes none, or they cannot be read.
    func capabilities() -> Int?
}

/// The source the daemon watches, if any. Empty unless `Daemon.watchSystemPower` was called, as
/// in every test that is not about this: nothing is then read or written.
final class SystemPowerWatch: @unchecked Sendable {
    private let lock = NSLock()
    private var held: (any SystemPowerSource)?

    var source: (any SystemPowerSource)? {
        lock.lock()
        defer { lock.unlock() }
        return held
    }

    /// False when a source is watched already.
    func take(_ source: any SystemPowerSource) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard held == nil else { return false }
        held = source
        return true
    }
}

extension Daemon {
    /// Starts the measurement: from now on each message macOS sends about sleep and wake goes into
    /// the event log, and so does a hook that starts outside a full wake. A registration that
    /// macOS refuses is said once with `say`, and the daemon goes on as it always did.
    public func watchSystemPower(_ source: any SystemPowerSource,
                                 say: @escaping @Sendable (String) -> Void = { daemonLine($0) }) {
        guard power.take(source) else { return }
        let registered = source.register { [weak self] messageType, notificationID in
            self?.systemPower(messageType, notificationID: notificationID)
        }
        if !registered {
            say("macOS refused the registration for system power, so the event log gets no system_power records; "
                + "nothing else changes")
        }
    }

    /// One message from macOS. The answer comes first, since macOS waits for it and a record is
    /// not worth a late sleep; the time is read before it, so that a process frozen right after
    /// answering still stamps the record with when the message came. The daemon refuses no sleep
    /// and waits for no hook: what it would gain by doing either is what is being measured.
    func systemPower(_ messageType: UInt32, notificationID: Int, at date: Date = Date()) {
        guard let source = power.source else { return }
        let message = SystemPowerMessage(messageType: messageType)
        if message?.waitsForAnswer == true { source.allow(notificationID) }
        guard let message else { return }
        record(.systemPower(message, hooksRunning: runner.runningCount, hooksWaiting: runner.waitingCount,
                            capabilities: source.capabilities()), at: date)
    }

    /// A hook started. When the Mac is not in a full wake at that moment, one more record says so,
    /// with the capabilities read: it is the hook most likely to be cut short by the next sleep.
    func hookStarted(eventID: String, hookLine: Int) {
        guard let capabilities = power.source?.capabilities(), !SystemCapabilities.isFullWake(capabilities) else { return }
        record(.hookOutsideFullWake(eventID: eventID, hookLine: hookLine, capabilities: capabilities))
    }
}

/// The filter's control lines at `sleep` and `wake` (`control sleep pending=3 flows=5 held=2`):
/// the events that wait for an answer, the connections paused under them, and the connections
/// held while their TLS server name is read. Counts only, so every field is public in the log.
public enum FilterPowerLine {
    public static func detail(pending: Int, flows: Int, held: Int) -> String {
        "pending=\(pending) flows=\(flows) held=\(held)"
    }
}
