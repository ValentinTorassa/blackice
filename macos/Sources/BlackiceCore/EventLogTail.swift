import Darwin
import Foundation

/// The end of the event log, for those who read only that: the daemon when it starts
/// (`EndedEvents`, `FailingHooks`), `blackice status` and the menu.
///
/// A daemon that starts and finds the log past `EventLog.rotationBytes` sets it aside and goes on
/// in a new file (`EventLog.rotate`). Read alone, that file would say that no hook is failing and
/// that no event's hooks ever ran, at the very start where the next daemon asks, and the menu
/// would show no decision. So while the log is shorter than what a reader wants, the end of the
/// log before it, events.1.jsonl, comes first. That one is longer than any reader's stretch, so
/// none looks further back.
public enum EventLogTail {
    /// The last `bytes` of the log at `url`, and whether they start inside a file, so that their
    /// first line is a piece of a record; nil when there is no log to read.
    public static func read(_ url: URL, bytes: Int) -> (data: Data, partial: Bool)? {
        guard let current = end(of: url, bytes: bytes) else { return nil }
        guard !current.partial, current.data.count < bytes,
              let before = end(of: EventLog.rotated(url, 1), bytes: bytes - current.data.count),
              !before.data.isEmpty else { return current }
        var data = Data(before.data)
        // A log that ends inside a record (a write that failed part of the way) must not run into
        // the first record of the next one.
        if data.last != 0x0A { data.append(0x0A) }
        data.append(current.data)
        return (data, before.partial)
    }

    /// The last `bytes` of the file at `url`, and whether they start inside it; nil when it is
    /// not a regular file that can be read. A symlink is not followed.
    private static func end(of url: URL, bytes: Int) -> (data: Data, partial: Bool)? {
        let descriptor = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard descriptor >= 0 else { return nil }
        defer { close(descriptor) }
        var info = stat()
        guard fstat(descriptor, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else { return nil }
        let start = max(0, info.st_size - off_t(bytes))
        var data = Data(count: Int(info.st_size - start))
        let read = data.withUnsafeMutableBytes { pread(descriptor, $0.baseAddress, $0.count, start) }
        guard read >= 0 else { return nil }
        return (data.prefix(read), start > 0)
    }
}
