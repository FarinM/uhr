//! The clocks uhr reads.

use rustix::time::{ClockId, Timespec, clock_gettime};
use uhr_core::recording::ClockReading;

fn ns(time: Timespec) -> i64 {
    time.tv_sec * 1_000_000_000 + time.tv_nsec
}

/// What a clock that counts up from zero reads, in nanoseconds.
pub(crate) fn read_ns(clock: ClockId) -> u64 {
    ns(clock_gettime(clock)) as u64
}

/// The clock perf stamps events with, given `--clockid=CLOCK_MONOTONIC`.
pub fn monotonic_ns() -> u64 {
    read_ns(ClockId::Monotonic)
}

/// CLOCK_REALTIME against CLOCK_MONOTONIC.
pub(crate) fn clock_reading() -> ClockReading {
    ClockReading::read(monotonic_ns, || ns(clock_gettime(ClockId::Realtime)))
}
