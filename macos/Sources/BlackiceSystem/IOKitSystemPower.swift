import BlackiceCore
import Foundation
import IOKit
import IOKit.pwr_mgt

/// macOS's system power notifications and the power root domain's capabilities, for the daemon's
/// measurement of sleep and wake (BlackiceCore's SystemPower.swift), which may go with it.
///
/// The notifications come from IORegisterForSystemPower, on a queue of this object's. The
/// capabilities are the root domain's "System Capabilities" property, read from the I/O Registry
/// as `ioreg -r -c IOPMrootDomain -d 1` shows it; IOKit's public headers name its bits
/// (`kIOPMSystemCapability…` in IOPM.h) but not the property, so it is read by that name and is
/// nil on a macOS that publishes none.
public final class IOKitSystemPower: SystemPowerSource, @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.valentorassa.blackice.daemon.power")
    private let lock = NSLock()
    private var connection: io_connect_t = 0
    private var port: IONotificationPortRef?
    private var notifier: io_object_t = 0
    private var handler: (@Sendable (UInt32, Int) -> Void)?

    public init() {}

    deinit {
        guard connection != 0 else { return }
        IODeregisterForSystemPower(&notifier)
        IOServiceClose(connection)
        if let port { IONotificationPortDestroy(port) }
    }

    public func register(_ handler: @escaping @Sendable (UInt32, Int) -> Void) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard connection == 0 else { return true }
        var port: IONotificationPortRef?
        var notifier: io_object_t = 0
        // The callback is a C function, so it finds this object through the pointer it is given.
        // The registration ends in deinit, before that pointer could dangle.
        let refcon = Unmanaged.passUnretained(self).toOpaque()
        let connection = IORegisterForSystemPower(refcon, &port, { refcon, _, messageType, argument in
            guard let refcon else { return }
            Unmanaged<IOKitSystemPower>.fromOpaque(refcon).takeUnretainedValue()
                .deliver(messageType, notificationID: Int(bitPattern: argument))
        }, &notifier)
        guard connection != 0, let port else { return false }
        self.handler = handler
        self.connection = connection
        self.port = port
        self.notifier = notifier
        IONotificationPortSetDispatchQueue(port, queue)
        return true
    }

    private func deliver(_ messageType: UInt32, notificationID: Int) {
        lock.lock()
        let handler = self.handler
        lock.unlock()
        handler?(messageType, notificationID)
    }

    public func allow(_ notificationID: Int) {
        lock.lock()
        let connection = self.connection
        lock.unlock()
        guard connection != 0 else { return }
        IOAllowPowerChange(connection, notificationID)
    }

    public func capabilities() -> Int? {
        let root = IORegistryEntryFromPath(kIOMainPortDefault, "IOPower:/IOPowerConnection/IOPMrootDomain")
        guard root != 0 else { return nil }
        defer { IOObjectRelease(root) }
        let value = IORegistryEntryCreateCFProperty(root, "System Capabilities" as CFString, kCFAllocatorDefault, 0)?
            .takeRetainedValue()
        return (value as? NSNumber)?.intValue
    }
}
