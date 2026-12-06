import Darwin
import Foundation

/// Seconds since an arbitrary point, on a clock that keeps counting while the Mac sleeps:
/// CLOCK_MONOTONIC, which on macOS is mach_continuous_time. The filter times approvals, waiting
/// connections and DNS answers with it. Until 1.0.2 it used the system uptime, which stops
/// during sleep, so an approval for 1 h was still valid after 2 h asleep.
public func continuousSeconds() -> TimeInterval {
    TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000_000
}

/// Seconds since an arbitrary point, on a clock that stops while the Mac sleeps: CLOCK_UPTIME_RAW,
/// which is mach_absolute_time. The filter times remembered denials with it, and nothing else
/// (AskState.denials): a denial that lasts longer fails closed, where an approval must not outlast
/// its time asleep. On the continuous clock a denial of 10 minutes ended during any sleep longer
/// than that, and a sleeping Mac wakes for a moment every so often: the same app and host were
/// then asked about again at each of those wakes, with nobody there and the hook cut short by the
/// next sleep. The two clocks start from different points, so a time on one says nothing on the
/// other.
public func awakeSeconds() -> TimeInterval {
    TimeInterval(clock_gettime_nsec_np(CLOCK_UPTIME_RAW)) / 1_000_000_000
}
