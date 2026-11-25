use core::time::Duration;
use std::time::SystemTime;

use crate::instant::{Instant, anchor};

pub trait InstantExt {
    /// Convert an Instant to a Duration for unix time.
    ///
    /// Uses the wall-clock time recorded with dimpl's `Instant` anchor, so the
    /// result is as accurate as the system clock was then. `None` if that
    /// clock, or the result, is before the unix epoch.
    fn to_unix_duration(&self) -> Option<Duration>;
}

impl InstantExt for Instant {
    fn to_unix_duration(&self) -> Option<Duration> {
        let anchor_sys = anchor().1?;
        let system_time: SystemTime =
            anchor_sys.checked_add(Duration::from_nanos(self.as_nanos()))?;

        system_time.duration_since(SystemTime::UNIX_EPOCH).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_time_matches_the_system_clock() {
        let ours = Instant::now().to_unix_duration().expect("clock after 1970");
        let sys = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap();
        let diff = ours.abs_diff(sys);
        assert!(diff < Duration::from_secs(1), "{diff:?}");
    }

    #[test]
    fn instants_from_another_clock_do_not_panic() {
        // A caller's own microsecond clock in a std build: meaningless as wall
        // time, but it must not panic.
        let _ = Instant::from_micros(0).to_unix_duration();
        let _ = Instant::from_nanos(u64::MAX).to_unix_duration();
    }
}
