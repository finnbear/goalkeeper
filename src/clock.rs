//! The time, as the rationing sees it.
//!
//! [`Instant::now`] everywhere but in this crate's own tests, where a thread
//! may [`set`] a time of its own instead. That is what lets a simulation of
//! many windows run in a few milliseconds and come out the same every time,
//! rather than at the mercy of a loaded machine's scheduler.

use std::time::Instant;

#[cfg(test)]
thread_local! {
    static VIRTUAL: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

/// The time now, or the one this thread was [`set`] to.
#[inline]
pub(crate) fn now() -> Instant {
    #[cfg(test)]
    if let Some(now) = VIRTUAL.with(std::cell::Cell::get) {
        return now;
    }
    Instant::now()
}

/// Stops the clock at `now` for this thread, or, given [`None`], restarts it.
#[cfg(test)]
pub(crate) fn set(now: Option<Instant>) {
    VIRTUAL.with(|cell| cell.set(now));
}
