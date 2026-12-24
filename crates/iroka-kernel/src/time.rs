//! Kernel-issued wall-clock and monotonic observations.
//!
//! Callers cannot construct, deserialize, or backdate an observation. A
//! transaction should obtain one observation and pass the same reference to
//! every identity, governance, delegation, and assurance check in that
//! transaction. The host clock remains an operating-system trust dependency;
//! deployments must protect and synchronize it.

use std::time::{Duration, Instant, SystemTime, SystemTimeError, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedTimeError {
    BeforeUnixEpoch,
}

impl From<SystemTimeError> for TrustedTimeError {
    fn from(_: SystemTimeError) -> Self {
        Self::BeforeUnixEpoch
    }
}

/// An opaque observation issued only by TrustedClock.
#[derive(Debug, Clone)]
pub struct TrustedTimeObservation {
    unix_seconds: u64,
    monotonic: Instant,
}

impl TrustedTimeObservation {
    /// Unix seconds captured by the Kernel, never supplied by a request.
    pub fn unix_seconds(&self) -> u64 {
        self.unix_seconds
    }

    /// Monotonic elapsed time between two Kernel observations.
    pub fn elapsed_since(&self, earlier: &Self) -> Duration {
        self.monotonic.saturating_duration_since(earlier.monotonic)
    }
}

/// The only public constructor for trusted time observations.
pub struct TrustedClock;

impl TrustedClock {
    pub fn observe() -> Result<TrustedTimeObservation, TrustedTimeError> {
        let monotonic = Instant::now();
        let unix_seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs();
        Ok(TrustedTimeObservation {
            unix_seconds,
            monotonic,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_clock_issues_nonzero_wall_and_monotonic_observation() {
        let first = TrustedClock::observe().unwrap();
        let second = TrustedClock::observe().unwrap();
        assert!(first.unix_seconds() > 0);
        assert!(second.unix_seconds() > 0);
        assert!(second.elapsed_since(&first) < Duration::from_secs(60));
    }
}
