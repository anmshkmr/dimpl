//! dimpl's point in time.
//!
//! [`Instant`] is the same type with and without the `std` feature, so
//! enabling `std` (Cargo features are additive) never changes what code
//! written for a `no_std` build sees. dimpl never reads a clock itself: the
//! caller supplies the time.
//!
//! - In every build, an `Instant` can be made from a monotonic count since an
//!   arbitrary start ([`Instant::from_micros`], [`Instant::from_nanos`]).
//! - With `std`, it also converts exactly to and from [`std::time::Instant`],
//!   and the public API accepts `impl Into<Instant>`, so `std` callers keep
//!   passing `std::time::Instant::now()`.

use core::ops::{Add, AddAssign, Sub};
use core::time::Duration;

/// A point in time: nanoseconds since an arbitrary, fixed start (a `u64`, so
/// about 584 years from that start).
///
/// Make one with [`Instant::from_micros`] (or [`from_nanos`](Self::from_nanos))
/// from your own monotonic clock, or (with the `std` feature) from a
/// [`std::time::Instant`] via `From`/`Into`. Don't mix the two sources in one
/// connection: they count from different starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(u64);

impl Instant {
    /// From microseconds since the caller's start (saturating at the
    /// largest `Instant`).
    pub const fn from_micros(micros: u64) -> Self {
        Self(micros.saturating_mul(1_000))
    }

    /// From nanoseconds since the caller's start.
    pub const fn from_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    /// Whole microseconds since the start, rounded down.
    ///
    /// To wait for a deadline from [`Output::Timeout`](crate::Output::Timeout)
    /// on a microsecond clock, round up instead
    /// (`as_nanos().div_ceil(1_000)`), or the wait can end just before it.
    pub const fn as_micros(self) -> u64 {
        self.0 / 1_000
    }

    /// Nanoseconds since the start.
    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    /// The current time, from [`std::time::Instant::now`].
    #[cfg(feature = "std")]
    pub fn now() -> Self {
        std::time::Instant::now().into()
    }

    /// Time since `earlier`, or zero if `earlier` is later (as
    /// [`std::time::Instant::duration_since`] does).
    pub fn duration_since(self, earlier: Instant) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }

    /// Same as [`duration_since`](Self::duration_since).
    pub fn saturating_duration_since(self, earlier: Instant) -> Duration {
        self.duration_since(earlier)
    }

    /// Time since `earlier`, or `None` if `earlier` is later.
    pub fn checked_duration_since(self, earlier: Instant) -> Option<Duration> {
        self.0.checked_sub(earlier.0).map(Duration::from_nanos)
    }

    /// `self + d`, if it fits.
    pub fn checked_add(self, d: Duration) -> Option<Instant> {
        u64::try_from(d.as_nanos())
            .ok()
            .and_then(|d| self.0.checked_add(d))
            .map(Instant)
    }

    /// `self - d`, if it doesn't go below the start.
    pub fn checked_sub(self, d: Duration) -> Option<Instant> {
        u64::try_from(d.as_nanos())
            .ok()
            .and_then(|d| self.0.checked_sub(d))
            .map(Instant)
    }
}

/// The `std::time::Instant` that dimpl's zero stands for, and the
/// `SystemTime` of the same moment (for DTLS 1.2's `gmt_unix_time`; `None` if
/// the system clock can't go back that far).
///
/// Fixed the first time it's needed, about a year before then (less only
/// where `std::time::Instant` can't go back that far), so that any instant
/// the caller took before dimpl first saw one still converts.
#[cfg(feature = "std")]
pub fn anchor() -> &'static (std::time::Instant, Option<std::time::SystemTime>) {
    use std::sync::OnceLock;

    static ANCHOR: OnceLock<(std::time::Instant, Option<std::time::SystemTime>)> = OnceLock::new();
    ANCHOR.get_or_init(|| {
        let now = std::time::Instant::now();
        let now_sys = std::time::SystemTime::now();
        // Coarse steps: the first one the platform's Instant can represent.
        const DAY: u64 = 24 * 3600;
        let back = [365 * DAY, 30 * DAY, DAY, 3600, 60, 1]
            .into_iter()
            .map(Duration::from_secs)
            .find(|d| now.checked_sub(*d).is_some())
            .unwrap_or(Duration::ZERO);
        // unwrap: `back` was chosen so that this subtraction fits.
        let anchor = now.checked_sub(back).unwrap();
        (anchor, now_sys.checked_sub(back))
    })
}

impl Add<Duration> for Instant {
    type Output = Instant;
    fn add(self, d: Duration) -> Instant {
        self.checked_add(d)
            .expect("overflow when adding duration to instant")
    }
}

impl AddAssign<Duration> for Instant {
    fn add_assign(&mut self, d: Duration) {
        *self = *self + d;
    }
}

impl Sub<Duration> for Instant {
    type Output = Instant;
    fn sub(self, d: Duration) -> Instant {
        self.checked_sub(d)
            .expect("overflow when subtracting duration from instant")
    }
}

impl Sub<Instant> for Instant {
    type Output = Duration;
    fn sub(self, earlier: Instant) -> Duration {
        self.duration_since(earlier)
    }
}

#[cfg(feature = "std")]
impl From<std::time::Instant> for Instant {
    /// Exact, except that an instant from before dimpl's anchor (about a year
    /// before dimpl first saw a time) becomes the anchor itself.
    fn from(t: std::time::Instant) -> Self {
        let Some(since) = t.checked_duration_since(anchor().0) else {
            warn!("std::time::Instant from before dimpl's time anchor: using the anchor");
            return Instant(0);
        };
        Instant(u64::try_from(since.as_nanos()).unwrap_or(u64::MAX))
    }
}

#[cfg(feature = "std")]
impl From<Instant> for std::time::Instant {
    /// # Panics
    ///
    /// If the result doesn't fit in a `std::time::Instant`, which only happens
    /// for an `Instant` that didn't come from one (e.g. `from_nanos(u64::MAX)`).
    fn from(t: Instant) -> Self {
        anchor().0 + Duration::from_nanos(t.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn micros_and_nanos() {
        let t = Instant::from_micros(1_500);
        assert_eq!(t.as_nanos(), 1_500_000);
        assert_eq!((t + Duration::from_nanos(999)).as_micros(), 1_500);
        assert_eq!(Instant::from_micros(u64::MAX).as_nanos(), u64::MAX);
        assert_eq!(t.checked_sub(Duration::from_millis(2)), None);
        assert_eq!(t.checked_add(Duration::MAX), None);
        assert_eq!(
            Instant::from_micros(10) - Instant::from_micros(20),
            Duration::ZERO
        );
        assert_eq!(
            Instant::from_micros(10).checked_duration_since(Instant::from_micros(20)),
            None
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn std_round_trip_is_exact() {
        let t = std::time::Instant::now();
        let d: Instant = t.into();
        assert_eq!(std::time::Instant::from(d), t);
        let later = t + Duration::new(1, 1);
        assert_eq!(Instant::from(later) - d, Duration::new(1, 1));
    }

    #[cfg(feature = "std")]
    #[test]
    fn std_instants_from_before_first_use_convert() {
        let early = std::time::Instant::now();
        std::thread::sleep(Duration::from_millis(2));
        let later = Instant::now();
        let early: Instant = early.into();
        assert!(later - early >= Duration::from_millis(2));
        // A minute earlier than dimpl's first conversion still converts exactly.
        if let Some(minute_ago) = std::time::Instant::now().checked_sub(Duration::from_secs(60)) {
            let d = Instant::from(minute_ago);
            assert_eq!(std::time::Instant::from(d), minute_ago);
        }
    }
}
