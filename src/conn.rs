//! Per-connection state, in one allocation.
//!
//! A [`Conn`] carries four things: the permit that says the connection may
//! exist, the priority its tasks run at, the switch that destroys it, and the
//! bytes it has moved. Together, so a request handler does one extension lookup
//! instead of three and [`ConnIo`] does the kill check, the bandwidth gate and
//! the byte count against a single cache line.

use crate::executor::priority::{Boost, Priority, SharedPriority};
use crate::resource::bandwidth::{self, Direction};
use crate::resource::ip_limiter::ConnectionPermit;
use crate::{ProvideGoalkeeper, SystemGoalkeeper};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

/// Bytes a connection may move before it settles up with the ledger.
///
/// The locks are taken once per this many bytes rather than once per read, and
/// the verdict is cached for the same span, so this is the one knob for how
/// stale the accounting may be.
///
/// Chosen against the per-address allowance, the tighter of the two limits: a
/// sixty-fourth of the shipped 500KB/s, so a connection can overshoot by about
/// 1.5% of one address's second before it finds out.
const FLUSH_BYTES: u64 = 8 * 1024;

/// The smallest receive window a connection is clamped to.
///
/// A segment and a little, so a clamped connection crawls rather than stalls.
/// It is also the floor on what a clamp can express: below a round trip's worth
/// of one segment, the window stops being a rate limit and the application gate
/// is the only thing still rationing.
const MIN_CLAMP: u64 = 4 * 1024;
/// The largest, so a connection on a long link is not authorised an unbounded
/// buffer just because its round trip is slow.
const MAX_CLAMP: u64 = 8 * 1024 * 1024;

/// One connection's shared state. Cheap to clone; clones are the same
/// connection.
#[derive(Clone, Debug)]
pub struct Conn<P: ProvideGoalkeeper = SystemGoalkeeper>(Arc<ConnState<P>>);

#[derive(Debug)]
struct ConnState<P: ProvideGoalkeeper> {
    peer: SocketAddr,
    ip: IpAddr,
    priority: SharedPriority,
    /// Taken once, to destroy the connection, or never.
    ///
    /// Behind a mutex because [`Conn`] is `Clone`, so [`Conn::kill`] cannot own
    /// the sender. Touched at most once in a connection's life.
    kill: Mutex<Option<oneshot::Sender<()>>>,
    tx: AtomicU64,
    rx: AtomicU64,
    /// Bytes moved but not yet reported to the ledger, by [`Direction`].
    ///
    /// The ledger and the per-address limiter are process-global and behind
    /// locks, so consulting them per socket operation costs several
    /// acquisitions to maintain a verdict that changes once per window.
    /// Settling every [`FLUSH_BYTES`] reaches the same answer over a fraction
    /// of the traffic.
    pending: [AtomicU64; 2],
    /// Bytes this connection may still move in each [`Direction`] before it
    /// must consult the ledger again.
    ///
    /// A lease rather than a cached yes-or-no, since a verdict refreshed every
    /// [`FLUSH_BYTES`] is far too coarse when a level's whole share of a window
    /// is a few hundred bytes. The ledger sizes the lease from what is left, so
    /// the granularity tightens when it has to.
    credit: [AtomicU64; 2],
    /// The outstanding [`bandwidth::Grant`], as `(bytes, level, epoch)`.
    ///
    /// A lease is charged when granted rather than when spent, so it must be
    /// given back to the level and window it was taken from, either of which
    /// may have moved on. `bytes` of zero means nothing is outstanding.
    reserved: [AtomicU64; 2],
    reserved_level: [AtomicU8; 2],
    reserved_epoch: [AtomicU64; 2],
    /// How many consecutive windows this connection has been throttled in, so
    /// backpressure can escalate to a kill for a peer that ignores it.
    strikes: bandwidth::Strikes,
    /// The last bandwidth window this connection sent anything in, and how much
    /// it has been settled for sending in it: what it has had of its share.
    /// And how much in the window before that one, if it sent anything then.
    ///
    /// Written only by the one writing to the connection, as it settles.
    tx_window: AtomicU64,
    tx_moved: AtomicU64,
    tx_moved_before: AtomicU64,
    /// The last window it was held back from sending in, so that however often
    /// it is polled it is counted once.
    tx_held_back: AtomicU64,
    /// RAM reserved through this connection, and the level it is booked at.
    ///
    /// Booked against the connection rather than frozen into each
    /// [`Reservation`][crate::resource::memory::Reservation], since a
    /// connection outlives its level. See [`Conn::reconcile_ram`], which moves
    /// them.
    ram: AtomicU64,
    ram_level: AtomicU8,
    /// Dropped with the connection, releasing its slot with the IP limiter.
    _permit: ConnectionPermit<P>,
}

impl<P: ProvideGoalkeeper> Conn<P> {
    /// Creates a connection from `peer` holding `permit`, starting at
    /// [`Priority::New`].
    ///
    /// Returns the connection and the receiver [`ConnIo`] needs.
    pub fn new(peer: SocketAddr, permit: ConnectionPermit<P>) -> (Self, oneshot::Receiver<()>) {
        let (kill, killed) = oneshot::channel();
        let peer = canonize(peer);
        (
            Self(Arc::new(ConnState {
                peer,
                ip: peer.ip(),
                priority: SharedPriority::new(Priority::New),
                kill: Mutex::new(Some(kill)),
                tx: AtomicU64::new(0),
                rx: AtomicU64::new(0),
                pending: Default::default(),
                credit: Default::default(),
                reserved: Default::default(),
                reserved_level: Default::default(),
                reserved_epoch: Default::default(),
                strikes: bandwidth::Strikes::new(),
                tx_window: AtomicU64::new(0),
                tx_moved: AtomicU64::new(0),
                tx_moved_before: AtomicU64::new(0),
                tx_held_back: AtomicU64::new(0),
                ram: AtomicU64::new(0),
                ram_level: AtomicU8::new(Priority::New.level()),
                _permit: permit,
            })),
            killed,
        )
    }

    /// Records that this connection was throttled in `window`, returning how
    /// many consecutive windows that makes.
    pub(crate) fn strike(&self, window: u64) -> u32 {
        self.0.strikes.strike(window)
    }

    /// What this connection has been settled for sending in `window`, if that is
    /// the latest it sent anything in, and nothing otherwise.
    pub(crate) fn moved_in(&self, window: u64) -> u64 {
        if self.0.tx_window.load(Ordering::Relaxed) == window {
            self.0.tx_moved.load(Ordering::Relaxed)
        } else {
            0
        }
    }

    /// The most this connection has been settled for sending in `window` or the
    /// one before it: how much of a share it has lately had a use for.
    pub(crate) fn moved_lately(&self, window: u64) -> u64 {
        let last = self.0.tx_window.load(Ordering::Relaxed);
        let moved = self.0.tx_moved.load(Ordering::Relaxed);
        if last == window {
            moved.max(self.0.tx_moved_before.load(Ordering::Relaxed))
        } else if last.wrapping_add(1) == window {
            moved
        } else {
            0
        }
    }

    /// Counts `moved` as sent in `window`.
    fn moved(&self, window: u64, moved: u64) {
        let last = self.0.tx_window.load(Ordering::Relaxed);
        if last != window {
            let before = if last.wrapping_add(1) == window {
                self.0.tx_moved.load(Ordering::Relaxed)
            } else {
                0
            };
            self.0.tx_moved_before.store(before, Ordering::Relaxed);
            self.0.tx_moved.store(0, Ordering::Relaxed);
            self.0.tx_window.store(window, Ordering::Relaxed);
        }
        let now = self.0.tx_moved.load(Ordering::Relaxed);
        self.0.tx_moved.store(now + moved, Ordering::Relaxed);
    }

    /// As though this connection had been settled for `moved` in `window`.
    #[cfg(test)]
    pub(crate) fn set_moved(&self, window: u64, moved: u64) {
        self.moved(window, moved);
    }

    /// Records that this connection was held back from sending in `window`,
    /// returning the last window it was before, if ever: `Some(window)` if it
    /// has been in this one already.
    pub(crate) fn held_back_in(&self, window: u64) -> Option<u64> {
        // Windows start from one, so nothing is never.
        let last = self.0.tx_held_back.swap(window, Ordering::Relaxed);
        (last != 0).then_some(last)
    }
    /// Forgives past throttling, because this connection is within its ration.
    pub(crate) fn clear_strike(&self) {
        self.0.strikes.clear();
    }

    /// Returns where the connection came from, with any IPv4-in-IPv6 mapping
    /// undone.
    #[inline(always)]
    pub fn peer(&self) -> SocketAddr {
        self.0.peer
    }

    /// Returns the peer's address, which everything per-address is keyed on.
    #[inline(always)]
    pub fn ip(&self) -> IpAddr {
        self.0.ip
    }

    /// Returns this connection's priority, shared with every task serving it,
    /// so re-levelling here re-levels all of them.
    #[inline(always)]
    pub fn priority(&self) -> &SharedPriority {
        &self.0.priority
    }

    /// Changes what this connection is, absent anything depending on it.
    ///
    /// [`SharedPriority::set_base`], with this connection's booked RAM moved to
    /// the new level.
    pub fn set_base(&self, base: Priority) {
        self.0.priority.set_base(base);
        self.reconcile_ram();
    }

    /// Holds this connection at `level` until the guard falls.
    ///
    /// [`SharedPriority::boost`], with this connection's booked RAM moved to
    /// the new level. Dropping the guard gives the level back, and the booking
    /// follows within a window.
    #[must_use = "dropping the guard immediately gives the level back"]
    pub fn boost(&self, level: Priority) -> Boost {
        let boost = self.0.priority.boost(level);
        self.reconcile_ram();
        boost
    }

    /// Destroys the connection.
    ///
    /// Takes effect on the connection's next read. Idempotent, and a no-op if
    /// it is already gone.
    ///
    /// Reserved for a peer that has ignored being throttled; see
    /// [`crate::resource::bandwidth`].
    pub fn kill(&self) {
        if let Some(kill) = self.0.kill.lock().unwrap().take() {
            let _ = kill.send(());
        }
    }

    /// Returns bytes sent and received on this connection.
    pub fn bytes(&self) -> (u64, u64) {
        (
            self.0.tx.load(Ordering::Relaxed),
            self.0.rx.load(Ordering::Relaxed),
        )
    }

    /// Returns the instance this connection was admitted by, and gives its
    /// permit back to.
    pub fn provider(&self) -> &P {
        self.0._permit.provider()
    }

    /// Reserves `bytes` of RAM at this connection's level, or refuses.
    ///
    /// The guard releases them when it drops, and gives them back to the level
    /// they were taken from even if the connection has been re-levelled since.
    ///
    /// Coarse by design: one reservation per connection, buffer or session,
    /// never one per message. The bookkeeping is an atomic pair, which is
    /// nothing at connection granularity and ruinous per byte.
    pub fn try_reserve(&self, bytes: u64) -> Option<crate::resource::memory::Reservation<P>> {
        crate::resource::memory::reserve_for(self, bytes)
    }

    /// Where this connection's RAM is currently booked.
    pub(crate) fn ram_level(&self) -> u8 {
        self.0.ram_level.load(Ordering::Relaxed)
    }

    /// Charges `bytes` at the level this connection's RAM is booked at,
    /// reconciling that with its actual level first.
    pub(crate) fn charge_ram(&self, bytes: u64) -> Option<()> {
        self.reconcile_ram();
        let level = self.ram_level();
        self.provider()
            .limiter
            .with_process(|_, _, memory| memory.reserve(level, bytes))?;
        self.0.ram.fetch_add(bytes, Ordering::Relaxed);
        Some(())
    }

    /// Gives `bytes` back to wherever this connection's RAM is booked.
    pub(crate) fn release_ram(&self, bytes: u64) {
        let level = self.ram_level();
        self.0.ram.fetch_sub(bytes, Ordering::Relaxed);
        self.provider()
            .limiter
            .with_process(|_, _, memory| memory.release(level, bytes));
    }

    /// Moves everything this connection holds to the level it is now at.
    ///
    /// Cheap enough for any path that already touches the ledger. Called by
    /// [`Self::boost`] and [`Self::set_base`], and by the per-window socket
    /// reconfiguration, so a connection re-levelled by any other route still
    /// corrects within a window of doing anything at all.
    ///
    /// Safe to call from several threads at once: the booking and the amount
    /// are read under the ledger's lock rather than out here, so a concurrent
    /// [`Self::charge_ram`] cannot have its bytes moved to a level they were
    /// never charged at.
    ///
    /// An idle connection's booking may be stale until it next does something,
    /// which is harmless: its buffers are ones the controller may shrink
    /// freely.
    pub(crate) fn reconcile_ram(&self) {
        crate::resource::memory::rebook(
            self.provider(),
            &self.0.ram_level,
            &self.0.ram,
            self.priority().level(),
        );
    }

    /// The whole of this connection's level's allowance in `dir` this window,
    /// spent or not.
    ///
    /// Distinct from [`Self::ration`], which is what remains. For a caller
    /// sizing something that should be stable across a window, such as a
    /// flow-control window, which stalls in-flight data if it shrinks under it.
    pub fn allowance(&self, dir: Direction) -> u64 {
        bandwidth::allowance(self, dir)
    }

    /// What this connection's level may still move in `dir` this window.
    pub fn ration(&self, dir: Direction) -> u64 {
        bandwidth::ration(self, dir)
    }

    /// The rate the kernel should be told to hold this connection to: its share
    /// of its level's allowance, floored so that being outranked slows it rather
    /// than stopping it.
    pub fn paced_rate(&self, dir: Direction) -> u64 {
        bandwidth::pace_of(self, dir).rate
    }

    /// Reserves bytes to move in `dir`, or registers `cx` to be woken when the
    /// ledger next has some. See [`crate::resource::bandwidth::Grant`].
    pub fn lease(&self, dir: Direction, cx: &mut Context<'_>) -> Option<bandwidth::Grant> {
        bandwidth::lease(self, dir, cx)
    }

    /// Records `bytes` moved in `dir` against this connection, and, once a few
    /// kilobytes have gathered, against whatever ration applies to it.
    ///
    /// Every socket operation reaches this, and all but one in
    /// `FLUSH_BYTES / read size` of them do nothing but the counters here.
    #[inline]
    pub fn record(&self, dir: Direction, bytes: u64) {
        self.record_settling(dir, bytes);
    }

    /// As [`Self::record`], returning what the level may still move this window
    /// if that was asked of the ledger, which is every few kilobytes.
    #[inline]
    fn record_settling(&self, dir: Direction, bytes: u64) -> Option<u64> {
        match dir {
            Direction::Tx => self.0.tx.fetch_add(bytes, Ordering::Relaxed),
            Direction::Rx => self.0.rx.fetch_add(bytes, Ordering::Relaxed),
        };
        let index = dir as usize;
        // Spends the lease. Saturating, since a single write may overshoot what
        // was left of it, bounded by that one write.
        self.0.credit[index].update(Ordering::Relaxed, Ordering::Relaxed, |credit| {
            credit.saturating_sub(bytes)
        });
        let pending = self.0.pending[index].fetch_add(bytes, Ordering::Relaxed) + bytes;
        if pending >= FLUSH_BYTES || self.0.credit[index].load(Ordering::Relaxed) == 0 {
            self.settle(dir)
        } else {
            None
        }
    }

    /// Reports what this connection moved, gives back what it reserved and did
    /// not, and ends the lease.
    ///
    /// Ending the lease matters: refunding the reservation while leaving the
    /// credit standing would let the connection write against an allowance
    /// nobody is holding for it.
    ///
    /// Returns what the level may still move this window, unless there was
    /// nothing to settle.
    fn settle(&self, dir: Direction) -> Option<u64> {
        let index = dir as usize;
        let moved = self.0.pending[index].swap(0, Ordering::Relaxed);
        let bytes = self.0.reserved[index].swap(0, Ordering::Relaxed);
        self.0.credit[index].store(0, Ordering::Relaxed);
        if moved == 0 && bytes == 0 {
            return None;
        }
        // With a reservation outstanding, the bytes belong where it was taken
        // from. Without one, they belong at the connection's current level;
        // a stale reservation's level may be somewhere it has never been.
        let grant = if bytes > 0 {
            bandwidth::Grant {
                bytes,
                level: self.0.reserved_level[index].load(Ordering::Relaxed),
                epoch: self.0.reserved_epoch[index].load(Ordering::Relaxed),
            }
        } else {
            bandwidth::Grant {
                bytes: 0,
                level: self.0.priority.level(),
                epoch: 0,
            }
        };
        let (window, remaining) =
            bandwidth::settle_raw(self.provider(), grant, self.0.ip, dir, moved);
        if dir == Direction::Tx {
            self.moved(window, moved);
        }
        Some(remaining)
    }

    /// Whether this connection should stop moving bytes in `dir` for now.
    ///
    /// Answers from the outstanding lease while there is one, which is the
    /// common case and one relaxed load. Otherwise it settles up and asks the
    /// ledger for another, which is also what registers `cx` to be woken when
    /// the ration refills.
    pub fn throttled(&self, dir: Direction, cx: &mut Context<'_>) -> bool {
        let index = dir as usize;
        if self.0.credit[index].load(Ordering::Relaxed) > 0 {
            return false;
        }
        // Asked with the books straight, so the ledger sizes the next lease
        // against what this connection has really moved.
        self.settle(dir);
        match bandwidth::lease(self, dir, cx) {
            Some(grant) => {
                self.0.credit[index].store(grant.bytes, Ordering::Relaxed);
                self.0.reserved[index].store(grant.bytes, Ordering::Relaxed);
                self.0.reserved_level[index].store(grant.level, Ordering::Relaxed);
                self.0.reserved_epoch[index].store(grant.epoch, Ordering::Relaxed);
                false
            }
            None => true,
        }
    }

    /// Waits until this connection may move bytes in `dir`, then says how many.
    ///
    /// The `async` face of [`Self::throttled`], for a transport whose write
    /// method is an `async fn` rather than a `poll_write`, such as a QUIC
    /// stream. An `AsyncWrite` wrapper would force every error through
    /// `io::Error` and cost the caller the transport's own error type.
    pub async fn await_credit(&self, dir: Direction) -> u64 {
        std::future::poll_fn(|cx| {
            if self.throttled(dir, cx) {
                Poll::Pending
            } else {
                // At least one, so a caller always makes progress rather than
                // spinning on a zero-length write.
                Poll::Ready(self.credit(dir).max(1))
            }
        })
        .await
    }

    /// Bytes still leased in `dir`, which is the most a single write may carry.
    ///
    /// Clamping the write to the lease is what makes the accounting mean
    /// anything at low bandwidth. Otherwise a connection moving a kilobyte per
    /// window would write eight at a time and report nothing in the four
    /// windows either side, leaving the ledger to conclude the level is idle.
    pub(crate) fn credit(&self, dir: Direction) -> u64 {
        self.0.credit[dir as usize].load(Ordering::Relaxed)
    }
}

impl<P: ProvideGoalkeeper> Drop for ConnState<P> {
    /// Settles up.
    ///
    /// Without this a peer could move [`FLUSH_BYTES`] and hang up, over and
    /// over, and never be metered at all.
    fn drop(&mut self) {
        for dir in [Direction::Tx, Direction::Rx] {
            let index = dir as usize;
            let moved = self.pending[index].swap(0, Ordering::Relaxed);
            let bytes = self.reserved[index].swap(0, Ordering::Relaxed);
            if moved == 0 && bytes == 0 {
                continue;
            }
            // Refunds the outstanding lease as well as reporting the bytes, so
            // a connection dying mid-lease does not leave its level charged for
            // capacity nobody will use.
            let grant = if bytes > 0 {
                bandwidth::Grant {
                    bytes,
                    level: self.reserved_level[index].load(Ordering::Relaxed),
                    epoch: self.reserved_epoch[index].load(Ordering::Relaxed),
                }
            } else {
                bandwidth::Grant {
                    bytes: 0,
                    level: self.priority.level(),
                    epoch: 0,
                }
            };
            bandwidth::settle_raw(self._permit.provider(), grant, self.ip, dir, moved);
        }
    }
}

/// Undoes an IPv4-to-IPv6 mapping, so an address matches what other transports
/// report for the same peer, notably when used as a limiter key.
pub fn canonize(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::V4(SocketAddrV4::new(v4, v6.port()))
            } else if v6.ip().is_loopback() {
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, v6.port()))
            } else {
                addr
            }
        }
        addr => addr,
    }
}

/// A stream that answers to its [`Conn`]: killable, metered, and throttled.
///
/// Wraps the transport below TLS, so a kill destroys the whole connection
/// rather than one HTTP/2 stream, and so the byte counts are wire bytes rather
/// than plaintext.
///
/// Concrete over [`TcpStream`] rather than generic, since holding the socket is
/// what lets the ration be handed to the kernel as a pacing rate and a window
/// clamp. TLS layers above this, not below it.
#[pin_project::pin_project]
pub struct ConnIo<P: ProvideGoalkeeper = SystemGoalkeeper> {
    #[pin]
    stream: TcpStream,
    conn: Conn<P>,
    #[pin]
    killed: oneshot::Receiver<()>,
    /// Once fired, reads fail forever rather than being re-checked.
    dead: bool,
    /// What the kernel was last told, so it is only told again when it changes.
    /// A `setsockopt` per write would cost more than the pacing saves.
    applied: Applied,
}

/// The socket options currently set, as far as this stream knows.
///
/// Recomputed once per bandwidth window rather than per operation, since a
/// ration is a per-window quantity and a `setsockopt` on every write costs more
/// than the precision is worth. `epoch` is what enforces that cadence.
///
/// Recomputing is not the same as re-applying. A window is a cadence for asking
/// whether the answer has moved, and on a settled connection it has not: the
/// ration is the whole of its level's allowance, window after window, so the
/// clamp and the pacing rate come out the same every time. Handing the kernel a
/// number it already holds is a syscall for nothing, and at ten windows a second
/// across every connection a process carries, "for nothing" is most of what
/// this code does. So the values are remembered and only sent when they have
/// actually changed; see [`Applied::worth_applying`].
#[derive(Default)]
struct Applied {
    /// The window each direction was last configured for.
    epoch: [Option<u64>; 2],
    /// Whether the kernel accepted the job. When it did, the lease stands down:
    /// the kernel is doing the rationing, and more evenly. A write is parked
    /// only once it has handed over its budget at the kernel's rate, which the
    /// kernel could not have sent sooner anyway.
    kernel: [bool; 2],
    nodelay: Option<bool>,
    /// The receive-window clamp the kernel was last given, so an unchanged one
    /// is not given again.
    clamp: Option<u32>,
    /// Likewise the egress pacing rate.
    rate: Option<u64>,
    /// What a kernel-paced write may hand the kernel this window: enough to top
    /// the kernel up to [`PACED_WINDOWS`] windows' worth at the rate it is
    /// holding, net of what it still holds. See [`Applied::paced_allowance`].
    tx_budget: u64,
    /// Of [`Self::tx_budget`], what has been handed over.
    tx_written: u64,
    /// What a connection making full use of its share of the level's ration
    /// hands over in a window at the least, and so how much this one must have
    /// to be counted as held back by it. Nothing once what is left of the
    /// ration is what bounds it (see [`Self::limit_tx`]); `u64::MAX` if its
    /// address's allowance is what limits it.
    tx_share: u64,
    /// The last round trip read out of the kernel, and the window it was read
    /// in.
    ///
    /// Cached because it is the one *read* on this path — `TCP_INFO` copies a
    /// large struct out under the socket lock — and because it is the input
    /// that moves least: a path's round trip is a property of the path, not of
    /// this window's ration. Refreshed every [`RTT_WINDOWS`] windows, which on
    /// the shipped cadence is under a second.
    rtt: Option<(u64, Duration)>,
}

/// How many bandwidth windows a cached round trip is reused for.
///
/// The clamp is recomputed every window from the ration, which does move; only
/// the round trip is held. Eight windows is well inside the time a path's round
/// trip takes to change materially, and takes the `TCP_INFO` reads on an idle
/// connection from ten a second to rather over one.
const RTT_WINDOWS: u64 = 8;

/// How many windows' worth of its rate a kernel-paced connection keeps queued
/// in the kernel.
///
/// Each window the queue is topped up to this, net of what the kernel still
/// holds from before, so it neither drains, idling the link whenever the tick
/// that rolls the window comes late, nor grows past what the rate allows. One
/// window would drain it; one and a half leaves half a window of cover.
const PACED_WINDOWS: f64 = 1.5;

/// What pacing asks of a socket's kernel.
///
/// A [`TcpStream`] in earnest. The tests' simulation has one of its own, which
/// sends at the rate it is given and reports what it still holds as Linux
/// does, so that many windows of many connections take milliseconds to run.
trait PacedSocket {
    /// Holds the socket's egress to `bytes_per_second`, returning whether the
    /// kernel took the job. See [`crate::tokio_net::pace`].
    fn pace(&self, bytes_per_second: u64) -> bool;
    /// What has been written that the kernel has yet to send. See
    /// [`crate::tokio_net::queued`].
    fn queued(&self) -> Option<u64>;
    /// Turns Nagle's algorithm on or off.
    fn set_nodelay(&self, nodelay: bool);
}

impl PacedSocket for TcpStream {
    fn pace(&self, bytes_per_second: u64) -> bool {
        crate::tokio_net::pace(self, bytes_per_second)
    }

    fn queued(&self) -> Option<u64> {
        crate::tokio_net::queued(self)
    }

    fn set_nodelay(&self, nodelay: bool) {
        crate::tokio_net::set_nodelay(self, nodelay);
    }
}

/// What a connection holding `rate` may hand the kernel in one `window`, given
/// that it still holds `queued` bytes from before: enough to top it up to
/// [`PACED_WINDOWS`] windows' worth, and nothing if it is there already.
fn paced_budget(rate: u64, window: Duration, queued: u64) -> u64 {
    let target = rate as f64 * window.as_secs_f64() * PACED_WINDOWS;
    (target as u64).saturating_sub(queued)
}

/// How far the receive-window clamp may be from its target before it is
/// applied again: an eighth. It bounds what a peer may have in flight, which is
/// sized generously anyway.
const CLAMP_LEEWAY: u64 = 8;

/// How far the pacing rate may be from its target before it is applied again:
/// a sixty-fourth.
///
/// Tighter than the clamp because a rate held low is link left unused, window
/// after window, until something else moves it: at an eighth, a connection
/// finishing among nine others raised everybody's share by a ninth, which was
/// not enough to apply, and so the link ran at nine tenths. The rate is a share
/// of the level's allowance, which only moves when who is waiting does, so a
/// sixty-fourth seldom costs a syscall that an eighth would not.
const RATE_LEEWAY: u64 = 64;

impl Applied {
    /// Whether a newly computed value differs enough from the applied one to be
    /// worth a syscall: by more than `1 / leeway` of it, either way.
    ///
    /// Wide enough that a value wandering by a byte or two does not buy a
    /// syscall a window, forever, on every connection; see [`CLAMP_LEEWAY`] and
    /// [`RATE_LEEWAY`] for how wide each is.
    fn worth_applying(applied: Option<u64>, target: u64, leeway: u64) -> bool {
        let Some(applied) = applied else {
            return true;
        };
        applied.abs_diff(target) > applied / leeway
    }

    /// Readies `stream` to write, returning whether the kernel is pacing it.
    ///
    /// The uplink, rationed the same way the downlink is, since egress is
    /// usually the scarcer direction.
    ///
    /// Once per window, hand the rate to the kernel, which spaces the packets
    /// out itself rather than sending a response's worth and stopping. While it
    /// does, a write is not leased, but it is held to its budget each window
    /// (see [`Self::paced_allowance`]), so the connection is back each window to
    /// have its rate revisited.
    ///
    /// Nagle goes with it: a connection keeping up wants its writes out now,
    /// but one held to a low rate is better off coalescing them.
    ///
    /// The address's allowance holds it too, since a paced write never asks
    /// for the lease that would otherwise enforce it. While the address has
    /// plenty of burst left, its share is far past the level's ration, so a
    /// new visitor's first download goes as fast as the link and the ration
    /// allow; as the burst runs out, its connections settle on their shares of
    /// its steady rate rather than putting it over (see
    /// `bandwidth::address_rate`). Should it go over regardless, not paced at
    /// all: leased instead, which parks it until the allowance recovers.
    fn configure_tx<P: ProvideGoalkeeper, S: PacedSocket>(
        &mut self,
        stream: &S,
        conn: &Conn<P>,
    ) -> bool {
        let index = Direction::Tx as usize;
        let epoch = bandwidth::epoch_of(conn.provider());
        if self.epoch[index] != Some(epoch) {
            self.epoch[index] = Some(epoch);
            let pace = bandwidth::pace_of(conn, Direction::Tx);
            let (window, fair) = (pace.window, pace.rate);
            let address = bandwidth::address_rate(conn, Direction::Tx, window, epoch);
            let nodelay = if address.is_some_and(|address| address.rate == 0) {
                // Leased instead, and as held back as a connection gets, so
                // coalescing too.
                self.kernel[index] = false;
                false
            } else {
                let rate = fair.min(address.map_or(u64::MAX, |address| address.rate));
                // Only when it has actually moved. A settled connection
                // computes the same rate every window and the kernel is already
                // holding it, unless a window over its allowance stood the
                // kernel down. Except when what the kernel is holding would
                // spend more of its address's burst this window than is left:
                // that is a budget, and the eighth's leeway could overrun it
                // every window.
                let overrunning = address.is_some_and(|address| {
                    self.rate.is_some_and(|applied| applied > address.ceiling)
                });
                self.kernel[index] =
                    if overrunning || Self::worth_applying(self.rate, rate, RATE_LEEWAY) {
                        let set = stream.pace(rate);
                        if set {
                            self.rate = Some(rate);
                        }
                        set
                    } else {
                        true
                    };
                rate > bandwidth::MIN_PACED_RATE
            };
            if self.nodelay != Some(nodelay) {
                stream.set_nodelay(nodelay);
                self.nodelay = Some(nodelay);
            }
            self.tx_written = 0;
            self.tx_budget = match self.rate {
                Some(rate) => {
                    let queued = stream.queued().unwrap_or(0);
                    paced_budget(rate, window, queued)
                }
                None => u64::MAX,
            };
            // Half, since the kernel may have been holding some of it.
            let share = (fair as f64 * window.as_secs_f64() / 2.0) as u64;
            self.tx_share = if address.is_some_and(|address| address.rate < fair) {
                u64::MAX
            } else {
                share
            };
            // The rate is what it may have of the window; this is what there is.
            self.limit_tx(pace.remaining);
            // But never nothing, at first: being outranked, or merely late in a
            // busy window, slows a connection rather than stopping it.
            let crumb = (bandwidth::MIN_PACED_RATE as f64 * window.as_secs_f64()) as u64;
            if self.tx_budget < crumb && pace.remaining < crumb {
                self.tx_budget = crumb;
            }
        }
        self.kernel[index]
    }

    /// Holds the rest of this window's budget to `remaining`, what the level may
    /// still move in it. The rate alone bounds each connection but not how many
    /// of them there are.
    ///
    /// Whenever that is what bounds it, it is the level's ration holding this
    /// connection back, so if it parks it is counted among those waiting on it,
    /// however little it got. Not only once the ration has run out entirely: one
    /// cut short with a little left went uncounted, so the next window was
    /// divided among too few, and whoever was polled last as it opened found it
    /// spent, window after window.
    fn limit_tx(&mut self, remaining: u64) {
        let limit = self.tx_written.saturating_add(remaining);
        if limit < self.tx_budget {
            self.tx_budget = limit;
            self.tx_share = 0;
        }
    }

    /// One write through `stream`, rationed: held to this window's budget if the
    /// kernel paces it, leased otherwise. `write` hands over at most the bytes
    /// it is given; `empty` is whether there is nothing to hand over, which
    /// never parks, whatever the budget.
    ///
    /// What [`ConnIo`] does for every write, plain or vectored, and what a
    /// simulation in the tests drives against a socket of its own.
    fn poll_tx<P: ProvideGoalkeeper, S: PacedSocket>(
        &mut self,
        mut stream: Pin<&mut S>,
        conn: &Conn<P>,
        cx: &mut Context<'_>,
        empty: bool,
        write: impl FnOnce(Pin<&mut S>, &mut Context<'_>, usize) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if self.configure_tx(&*stream.as_mut(), conn) {
            if empty {
                return write(stream, cx, usize::MAX);
            }
            // Paced by the kernel, so not leased, but held to its budget each
            // window.
            let Some(allowed) = self.paced_allowance(conn, cx) else {
                return Poll::Pending;
            };
            let polled = write(stream, cx, allowed);
            if let Poll::Ready(Ok(written)) = &polled {
                self.wrote(conn, *written);
            }
            return polled;
        }

        // Parking a write leaves the data buffered above rather than dropping
        // it, and the waker fires when the ration refills.
        if conn.throttled(Direction::Tx, cx) {
            return Poll::Pending;
        }

        // A short write, which `AsyncWrite` permits and every caller handles.
        // See [`Conn::credit`].
        let allowed = conn.credit(Direction::Tx).max(1) as usize;
        let polled = write(stream, cx, allowed);
        if let Poll::Ready(Ok(written)) = &polled {
            conn.record(Direction::Tx, *written as u64);
        }
        polled
    }

    /// Counts `written` against this window's budget, and against the ledger.
    fn wrote<P: ProvideGoalkeeper>(&mut self, conn: &Conn<P>, written: usize) {
        self.tx_written += written as u64;
        if let Some(remaining) = conn.record_settling(Direction::Tx, written as u64) {
            self.limit_tx(remaining);
        }
    }

    /// How much a kernel-paced write may hand the kernel now, or `None` if this
    /// window's budget has been handed over already. Then `cx` is registered to
    /// be woken at the next window, or woken at once if this one has in fact
    /// ended since the connection was rated, so the next poll rates it afresh.
    ///
    /// The rate is only revisited when the connection writes, and the kernel's
    /// send buffer will take far more than a budget: a whole response, for one
    /// of a few megabytes. Handed it all at once, the kernel would send every
    /// byte at the rate of the window it was handed over in, however that rate
    /// moved after. So the kernel is kept at [`PACED_WINDOWS`] windows' worth
    /// queued, topped up each window rather than refilled by a fresh amount
    /// that would build a backlog, and the connection is back each window to be
    /// re-rated.
    ///
    /// At any rate a connection can sustain, a budget is far more than any one
    /// write, so nothing is fragmented but what is slow anyway.
    fn paced_allowance<P: ProvideGoalkeeper>(
        &mut self,
        conn: &Conn<P>,
        cx: &mut Context<'_>,
    ) -> Option<usize> {
        let left = self.tx_budget.saturating_sub(self.tx_written);
        if left > 0 {
            return Some(usize::try_from(left).unwrap_or(usize::MAX));
        }
        let epoch = self.epoch[Direction::Tx as usize]?;
        let held_back = self.tx_written >= self.tx_share;
        if !bandwidth::park_past(conn, epoch, held_back, cx) {
            // Rolled since this connection was rated: rated again, and given
            // a new budget, on the next poll.
            cx.waker().wake_by_ref();
        }
        None
    }
}

/// Writes the longest prefix of whole buffers in `bufs` that comes to no more
/// than `allowed`, or, if not even the first fits, `allowed` of it. A short
/// write, which `AsyncWrite` permits and every caller handles.
///
/// Prefixes of whole buffers, so a vectored write stays vectored where it can;
/// measured in bytes, since counting buffers instead would let one oversized
/// buffer through.
fn poll_write_vectored_within(
    stream: Pin<&mut TcpStream>,
    cx: &mut Context<'_>,
    bufs: &[io::IoSlice<'_>],
    allowed: usize,
) -> Poll<io::Result<usize>> {
    let mut fits = 0usize;
    let mut total = 0usize;
    for slice in bufs {
        if total + slice.len() > allowed {
            break;
        }
        total += slice.len();
        fits += 1;
    }
    if total > 0 {
        stream.poll_write_vectored(cx, &bufs[..fits])
    } else {
        let first = bufs
            .iter()
            .find(|slice| !slice.is_empty())
            .map(|slice| &slice[..slice.len().min(allowed)])
            .unwrap_or(&[]);
        stream.poll_write(cx, first)
    }
}

impl<P: ProvideGoalkeeper> ConnIo<P> {
    /// Wraps `stream` for `conn`.
    pub fn new(stream: TcpStream, conn: Conn<P>, killed: oneshot::Receiver<()>) -> Self {
        Self {
            stream,
            conn,
            killed,
            dead: false,
            applied: Applied::default(),
        }
    }

    /// The connection this stream belongs to.
    pub fn conn(&self) -> &Conn<P> {
        &self.conn
    }
}

impl<P: ProvideGoalkeeper> AsyncRead for ConnIo<P> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut this = self.project();

        // Read side only, which suffices: anything worth killing is waiting to
        // be read from.
        if *this.dead {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionAborted)));
        }
        if let Poll::Ready(Ok(())) = this.killed.as_mut().poll(cx) {
            *this.dead = true;
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionAborted)));
        }

        // Once per window: tell the peer how much it may have outstanding, so
        // it slows at the source rather than discovering the limit when our
        // socket buffer fills.
        let index = Direction::Rx as usize;
        let epoch = bandwidth::epoch_of(this.conn.provider());
        if this.applied.epoch[index] != Some(epoch) {
            // A connection re-levelled since the last window takes its memory
            // with it. Here, because this is the one place a live connection
            // reliably reaches once per window.
            this.conn.reconcile_ram();
            // Both ledgers bound this: bandwidth says how fast the peer may
            // send, memory how much the process can afford to have outstanding.
            // The smaller wins. Quantising keeps a drifting number from
            // spending a `setsockopt` a window; see `crate::memory`.
            //
            // The ration is per window and a clamp is bytes in flight, so it
            // only becomes one through the round trip. Without a measurement
            // there is no conversion to make, and the gate below rations
            // instead.
            // Read from the kernel every few windows rather than every one; see
            // `Applied::rtt`. A cached measurement is reused in between, and the
            // clamp is still recomputed each window, because the ration is the
            // input that actually moves.
            let rtt = match this.applied.rtt {
                Some((read_in, rtt)) if epoch.wrapping_sub(read_in) < RTT_WINDOWS => Some(rtt),
                _ => {
                    let read = crate::tokio_net::round_trip(&this.stream);
                    // Remembered only when there was something to remember. A
                    // connection with no sample yet is asked again next window,
                    // since its first sample is what starts the kernel rationing
                    // it at all.
                    if let Some(rtt) = read {
                        this.applied.rtt = Some((epoch, rtt));
                    }
                    read
                }
            };
            // The address's allowance bounds it too, as it does pacing (see
            // `Applied::configure_tx`): a clamped read never asks the lease
            // that would otherwise enforce it. While the address is over, the
            // gate below rations instead, which refuses it, so an upload is
            // slowed at the source rather than run on into debt that its
            // address's next connection could not handshake through.
            let window = bandwidth::window_of(this.conn.provider());
            let address = bandwidth::address_rate(this.conn, Direction::Rx, window, epoch)
                .map(|address| address.rate);
            this.applied.kernel[index] = match rtt {
                _ if address == Some(0) => false,
                Some(rtt) => {
                    let ration = bandwidth::ration(this.conn, Direction::Rx).min(
                        address
                            .map_or(u64::MAX, |rate| (rate as f64 * window.as_secs_f64()) as u64),
                    );
                    let flight = bandwidth::flight(ration, window, rtt);
                    let room = crate::resource::memory::window_ceiling(this.conn);
                    let clamp = crate::resource::memory::quantise(flight.min(room))
                        .clamp(MIN_CLAMP, MAX_CLAMP) as u32;
                    if Applied::worth_applying(
                        this.applied.clamp.map(u64::from),
                        u64::from(clamp),
                        CLAMP_LEEWAY,
                    ) {
                        let set = crate::tokio_net::clamp_receive_window(&this.stream, clamp);
                        // Only a clamp the kernel took is one it is holding, so
                        // only that is remembered — a refusal must not read as
                        // "already applied" next window.
                        if set {
                            this.applied.clamp = Some(clamp);
                        }
                        set
                    } else {
                        // Unchanged, so the kernel is already holding it and the
                        // gate below stays down.
                        true
                    }
                }
                None => false,
            };
            this.applied.epoch[index] = Some(epoch);
        }

        if this.applied.kernel[index] {
            // The kernel is holding the peer to the advertised window, so reads
            // are not gated here. The bytes are still counted below.
        } else if this.conn.throttled(Direction::Rx, cx) {
            // Backpressure, not loss: over its ration, the connection simply is
            // not read, and the peer's own flow control slows it at the source.
            // The waker is held by the bandwidth ledger and fired when the
            // ration refills, so this is a park rather than a spin.
            return Poll::Pending;
        }

        let before = buf.filled().len();
        let polled = this.stream.poll_read(cx, buf);
        if polled.is_ready() {
            let read = buf.filled().len().saturating_sub(before);
            if read > 0 {
                this.conn.record(Direction::Rx, read as u64);
            }
        }
        polled
    }
}

impl<P: ProvideGoalkeeper> AsyncWrite for ConnIo<P> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.project();
        this.applied.poll_tx(
            this.stream,
            this.conn,
            cx,
            buf.is_empty(),
            |stream, cx, allowed| stream.poll_write(cx, &buf[..buf.len().min(allowed)]),
        )
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().stream.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().stream.poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.project();
        // The same as `poll_write`, and not merely for symmetry: TLS writes
        // every record through here, so a connection under `tokio-rustls` would
        // otherwise never be paced, never have its Nagle setting follow its
        // rate, and be parked and truncated even with the kernel pacing it.
        let empty = bufs.iter().all(|slice| slice.is_empty());
        this.applied
            .poll_tx(this.stream, this.conn, cx, empty, |stream, cx, allowed| {
                poll_write_vectored_within(stream, cx, bufs, allowed)
            })
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

/// Anything byte-oriented, rationed against a [`Conn`].
///
/// [`ConnIo`] for transports that do not hand out a socket, notably QUIC
/// streams: `SO_MAX_PACING_RATE` cannot be set on one, and flow-control windows
/// pace by bytes in flight, so what they permit depends on the round trip and
/// below one datagram they stall rather than slow. Delaying the write is the
/// same lever TCP gets.
///
/// Every stream on a connection wraps the same `Conn` and shares one ration, so
/// a peer cannot buy bandwidth by opening more streams.
#[pin_project::pin_project]
pub struct Throttled<S, P: ProvideGoalkeeper = SystemGoalkeeper> {
    #[pin]
    stream: S,
    conn: Conn<P>,
}

impl<S, P: ProvideGoalkeeper> Throttled<S, P> {
    /// Rations `stream` against `conn`.
    pub fn new(stream: S, conn: Conn<P>) -> Self {
        Self { stream, conn }
    }

    /// The connection this stream is rationed against.
    pub fn conn(&self) -> &Conn<P> {
        &self.conn
    }

    /// The stream underneath, giving up the rationing.
    pub fn into_inner(self) -> S {
        self.stream
    }

    /// The stream underneath, for an operation this does not wrap, such as
    /// closing a QUIC stream.
    ///
    /// Bytes moved through here are neither counted nor rationed, so this is
    /// for control rather than for data.
    pub fn inner_mut(&mut self) -> &mut S
    where
        S: Unpin,
    {
        &mut self.stream
    }
}

impl<S: AsyncRead, P: ProvideGoalkeeper> AsyncRead for Throttled<S, P> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.project();
        if this.conn.throttled(Direction::Rx, cx) {
            return Poll::Pending;
        }
        let before = buf.filled().len();
        let polled = this.stream.poll_read(cx, buf);
        if polled.is_ready() {
            let read = buf.filled().len().saturating_sub(before);
            if read > 0 {
                this.conn.record(Direction::Rx, read as u64);
            }
        }
        polled
    }
}

impl<S: AsyncWrite, P: ProvideGoalkeeper> AsyncWrite for Throttled<S, P> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.project();
        if this.conn.throttled(Direction::Tx, cx) {
            return Poll::Pending;
        }
        // Clamped to the lease, so the ledger sees what was really moved
        // several times a window rather than one lump per lease. A short write
        // is permitted and every caller handles it.
        let allowed = this.conn.credit(Direction::Tx).max(1) as usize;
        let buf = &buf[..buf.len().min(allowed)];

        let polled = this.stream.poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = &polled {
            this.conn.record(Direction::Tx, *written as u64);
        }
        polled
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().stream.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().stream.poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.project();
        if this.conn.throttled(Direction::Tx, cx) {
            return Poll::Pending;
        }

        // The longest prefix of whole buffers the lease covers, measured in
        // *bytes*. Counting buffers instead would let one oversized buffer
        // through, and the clamp would never bite.
        let allowed = this.conn.credit(Direction::Tx).max(1) as usize;
        let mut fits = 0usize;
        let mut total = 0usize;
        for slice in bufs {
            if total + slice.len() > allowed {
                break;
            }
            total += slice.len();
            fits += 1;
        }

        let polled = if total > 0 {
            this.stream.poll_write_vectored(cx, &bufs[..fits])
        } else {
            // Not even the first buffer fits, so respect the lease with one
            // short write; the caller comes back for the rest.
            let first = bufs
                .iter()
                .find(|slice| !slice.is_empty())
                .map(|slice| &slice[..slice.len().min(allowed)])
                .unwrap_or(&[]);
            this.stream.poll_write(cx, first)
        };
        if let Poll::Ready(Ok(written)) = &polled {
            this.conn.record(Direction::Tx, *written as u64);
        }
        polled
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

#[cfg(test)]
mod sim;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ArcGoalkeeper, OwnedGoalkeeper};
    use std::net::Ipv6Addr;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A connection on an instance of its own.
    ///
    /// The instance is returned so it lives as long as the connection and so a
    /// case can read back the ledgers the connection wrote. Each case gets its
    /// own, so nothing one does rations another; a fixed address is therefore
    /// enough.
    fn conn() -> (OwnedGoalkeeper, Conn<ArcGoalkeeper>, oneshot::Receiver<()>) {
        let gk = OwnedGoalkeeper::new();
        let ip = IpAddr::from([10, 1, 0, 1]);
        let permit = gk
            .connection_permit(ip, "test")
            .expect("a first connection is always permitted");
        let (conn, killed) = Conn::new(SocketAddr::new(ip, 4000), permit);
        (gk, conn, killed)
    }

    #[test]
    fn ipv4_mapped_addresses_are_canonized() {
        let mapped = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from([0, 0, 0, 0, 0, 0xffff, 0x0102, 0x0304])),
            9,
        );
        assert_eq!(canonize(mapped).ip(), IpAddr::from([1, 2, 3, 4]));
        // Loopback too, so a local client looks the same over either family.
        let loopback = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9);
        assert_eq!(canonize(loopback).ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        // And an ordinary v6 address is left alone.
        let real = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            9,
        );
        assert_eq!(canonize(real), real);
    }

    /// A connected pair of real sockets.
    ///
    /// `tokio::io::duplex` would be lighter, but [`ConnIo`] is concrete over
    /// `TcpStream`, so a test that wants one has to have one.
    async fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (client.unwrap(), accepted.unwrap().0)
    }

    #[tokio::test]
    async fn a_stream_counts_what_passes_through_it() {
        let (client, server) = socket_pair().await;
        let (_gk, conn, killed) = conn();
        let mut io = ConnIo::new(server, conn.clone(), killed);

        let mut client = client;
        client.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        io.read_exact(&mut buf).await.unwrap();
        io.write_all(b"goodbye!").await.unwrap();

        let (tx, rx) = conn.bytes();
        assert_eq!(rx, 5);
        assert_eq!(tx, 8);
    }

    /// A paced connection answers to its address's allowance, which it never
    /// asks a lease of: paced past the address's steady rate while it has its
    /// burst to spend, but never so fast that a window would spend more than
    /// half of what is left, and while the address is over, not paced but
    /// leased, and so parked.
    ///
    /// Linux, where the kernel paces at all.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn pacing_answers_to_the_address() {
        let (gk, conn, killed) = conn();
        gk.set_address_bandwidth_limits(50_000, 50_000);
        let (_client, server) = socket_pair().await;
        let mut io = ConnIo::new(server, conn.clone(), killed);
        let tx = Direction::Tx as usize;

        io.write_all(b"x").await.unwrap();
        assert!(io.applied.kernel[tx], "not paced to begin with");
        // The level's ration on an idle host is far past both, so the burst
        // is what bounds it: 50KB/s, plus half the 50KB burst over a 100ms
        // window.
        let rate = io.applied.rate.expect("paced");
        assert!(
            rate > 50_000 && rate <= 300_000,
            "{rate}: not paced past the steady rate with its burst whole, or \
             paced past what a window could spend of it"
        );
        // Above the floor, so keeping up and wanting its writes out now.
        assert_eq!(io.applied.nodelay, Some(true));

        // Overdrawn, as if by the address's other connections: the first
        // spend is taken whole, and marks it over only once it is followed.
        gk.limiter.with(|limiter| {
            for _ in 0..2 {
                limiter.record_bandwidth(
                    conn.ip(),
                    Direction::Tx,
                    1_000_000,
                    std::time::Instant::now(),
                );
            }
        });
        // The next window.
        io.applied.epoch[tx] = None;
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            Pin::new(&mut io).poll_write(&mut cx, b"x").is_pending(),
            "wrote with the address over its allowance"
        );
        assert!(!io.applied.kernel[tx]);
        assert_eq!(
            io.applied.nodelay,
            Some(false),
            "held back, yet still not coalescing"
        );
    }

    /// Refused because its address is over, a connection is held back and no
    /// more. The allowance is the address's, not the connection's, and can be
    /// spent in its name by others (spoofed UDP, through
    /// `record_address_bandwidth`), so killing over it would let anyone who
    /// could do that disconnect it.
    #[tokio::test]
    async fn an_address_over_its_allowance_is_held_back_not_killed() {
        let (gk, conn, mut killed) = conn();
        gk.set_bandwidth_window(std::time::Duration::from_millis(20));
        gk.set_bandwidth_kill_after(Some(std::time::Duration::from_millis(60)));
        gk.set_address_bandwidth_limits(50_000, 50_000);
        gk.limiter.with(|limiter| {
            for _ in 0..2 {
                limiter.record_bandwidth(
                    conn.ip(),
                    Direction::Rx,
                    1_000_000,
                    std::time::Instant::now(),
                );
            }
        });
        let mut cx = Context::from_waker(std::task::Waker::noop());
        // Ten windows, well past the three `kill_after` allows.
        for _ in 0..10 {
            assert!(
                bandwidth::lease(&conn, Direction::Rx, &mut cx).is_none(),
                "leased with the address over its allowance"
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(killed.try_recv().is_err(), "killed for its address");
    }

    /// A clamped read answers to its address's allowance just as a paced write
    /// does: while the address is over, the read is gated, and so refused.
    ///
    /// Linux, where the kernel clamps at all.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn clamping_answers_to_the_address() {
        let (gk, conn, killed) = conn();
        gk.set_address_bandwidth_limits(50_000, 50_000);
        let (mut client, server) = socket_pair().await;
        let mut io = ConnIo::new(server, conn.clone(), killed);
        let rx = Direction::Rx as usize;

        client.write_all(b"x").await.unwrap();
        let mut byte = [0; 1];
        io.read_exact(&mut byte).await.unwrap();
        assert!(io.applied.kernel[rx], "not clamped to begin with");

        // Overdrawn, as if by an upload on the address's other connections.
        gk.limiter.with(|limiter| {
            for _ in 0..2 {
                limiter.record_bandwidth(
                    conn.ip(),
                    Direction::Rx,
                    1_000_000,
                    std::time::Instant::now(),
                );
            }
        });
        client.write_all(b"x").await.unwrap();
        // The next window.
        io.applied.epoch[rx] = None;
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut buf = ReadBuf::new(&mut byte);
        assert!(
            Pin::new(&mut io).poll_read(&mut cx, &mut buf).is_pending(),
            "read with the address over its allowance"
        );
        assert!(!io.applied.kernel[rx]);
    }

    /// A vectored write readies the socket exactly as a plain one does.
    ///
    /// TLS writes nothing else: rustls hands every record down as a vectored
    /// write, so a connection under TLS that skipped this was never paced and
    /// kept whatever Nagle setting it was accepted with.
    #[tokio::test]
    async fn a_vectored_write_configures_the_socket() {
        // A plain write on a connection of its own, for comparison.
        let (_plain_gk, plain_conn, plain_killed) = conn();
        let (_plain_client, plain_server) = socket_pair().await;
        let mut plain = ConnIo::new(plain_server, plain_conn, plain_killed);

        let (mut client, server) = socket_pair().await;
        let (_gk, conn, killed) = conn();
        let mut io = ConnIo::new(server, conn.clone(), killed);

        let written = io
            .write_vectored(&[io::IoSlice::new(b"good"), io::IoSlice::new(b"bye!")])
            .await
            .unwrap();
        plain.write_all(b"goodbye!").await.unwrap();

        let tx = Direction::Tx as usize;
        assert!(
            io.applied.epoch[tx].is_some(),
            "the window was never configured"
        );
        assert_eq!(io.applied.nodelay, plain.applied.nodelay);
        assert_eq!(io.applied.kernel[tx], plain.applied.kernel[tx]);
        assert_eq!(io.applied.rate, plain.applied.rate);

        let mut buf = vec![0; written];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf[..], &b"goodbye!"[..written]);
        assert_eq!(conn.bytes().0, written as u64, "the write was not counted");
    }

    #[tokio::test]
    async fn killing_aborts_the_next_read() {
        let (client, server) = socket_pair().await;
        let (_gk, conn, killed) = conn();
        let mut io = ConnIo::new(server, conn.clone(), killed);
        let _client = client;

        conn.kill();
        let mut buf = [0u8; 1];
        let error = io.read(&mut buf).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        // And stays dead rather than recovering.
        let again = io.read(&mut buf).await.unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test]
    async fn killing_twice_is_harmless() {
        let (_client, server) = socket_pair().await;
        let (_gk, conn, killed) = conn();
        let _io = ConnIo::new(server, conn.clone(), killed);
        conn.kill();
        conn.kill();
    }

    #[test]
    fn a_connection_starts_as_a_stranger_and_can_be_raised() {
        let (_gk, conn, _killed) = conn();
        assert_eq!(conn.priority().effective(), Priority::New);
        conn.set_base(Priority::User(crate::executor::priority::UserPriority::L0));
        assert_eq!(
            conn.priority().effective(),
            Priority::User(crate::executor::priority::UserPriority::L0)
        );
    }

    /// A connection's RAM follows it when it stops being a stranger.
    ///
    /// Freezing the level into the reservation, as a bandwidth grant does,
    /// would leave every established player holding its baseline buffers
    /// against `New` for life: strangers cut off early by memory that players
    /// hold, and the controller shrinking the players it was protecting.
    #[test]
    fn a_reservation_follows_its_connection_out_of_being_a_stranger() {
        use crate::executor::priority::UserPriority::L0;

        let (gk, conn, _killed) = conn();
        let held = gk.memory_usage();
        let stranger_before = held.held(Priority::New);
        let player_before = held.held(Priority::User(L0));

        let _ram = conn.try_reserve(64 * 1024).expect("an idle ledger admits");
        assert_eq!(
            gk.memory_usage().held(Priority::New) - stranger_before,
            64 * 1024,
            "a stranger's reservation was not charged to strangers"
        );

        // The connection authenticates.
        conn.set_base(Priority::User(L0));
        conn.reconcile_ram();

        let after = gk.memory_usage();
        assert_eq!(
            after.held(Priority::New),
            stranger_before,
            "an established player left its memory booked against strangers"
        );
        assert_eq!(
            after.held(Priority::User(L0)) - player_before,
            64 * 1024,
            "the player's memory did not arrive at the player's level"
        );
    }

    /// A settled connection stops paying for the window it is in.
    ///
    /// The window is a cadence for asking whether the ration has moved, not a
    /// licence to hand the kernel the same number ten times a second. Only a
    /// value that has actually changed is worth a syscall, and on a connection
    /// nothing is competing with, none of them change.
    #[test]
    fn an_unchanged_socket_option_is_not_applied_again() {
        for leeway in [CLAMP_LEEWAY, RATE_LEEWAY] {
            // The first number applied is always worth applying: nothing is held.
            assert!(
                Applied::worth_applying(None, 64 * 1024, leeway),
                "the first value must reach the kernel"
            );
            // The steady state: recomputed, identical, already held.
            assert!(
                !Applied::worth_applying(Some(64 * 1024), 64 * 1024, leeway),
                "an unchanged value bought a syscall"
            );
            // Drift of the kind a ration divided by a window produces.
            assert!(
                !Applied::worth_applying(Some(64 * 1024), 64 * 1024 + 96, leeway),
                "a few bytes of drift bought a syscall"
            );
            // A real move, in either direction.
            assert!(
                Applied::worth_applying(Some(64 * 1024), 32 * 1024, leeway),
                "halving should reach the kernel"
            );
            assert!(
                Applied::worth_applying(Some(64 * 1024), 128 * 1024, leeway),
                "doubling should reach the kernel"
            );
            // Zero applied is not "close to" anything: a connection released
            // from its ration has to be told.
            assert!(
                Applied::worth_applying(Some(0), 1, leeway),
                "a value must reach a socket holding zero"
            );
        }
        // One of ten waiting finishing raises the others' shares by a ninth,
        // which a rate must follow, or the link runs at nine tenths.
        let tenth = 100_000;
        assert!(
            Applied::worth_applying(Some(tenth), 1_000_000 / 9, RATE_LEEWAY),
            "a share raised by a ninth stayed where it was"
        );
    }

    /// A budget tops the kernel up to a window and a half of the rate, net of
    /// what it still holds, and is nothing once it holds that much.
    #[test]
    fn a_paced_budget_tops_the_kernel_up_to_a_window_and_a_half() {
        let window = Duration::from_secs(1);
        assert_eq!(paced_budget(1_000, window, 0), 1_500, "an empty kernel");
        assert_eq!(paced_budget(1_000, window, 400), 1_100, "part way there");
        assert_eq!(paced_budget(1_000, window, 1_500), 0, "already there");
        assert_eq!(paced_budget(1_000, window, 9_000), 0, "well past it");
    }

    /// A socket with nothing written has nothing queued, and the read says so
    /// rather than failing.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_idle_socket_has_nothing_queued() {
        let (_client, server) = socket_pair().await;
        assert_eq!(crate::tokio_net::queued(&server), Some(0));
    }

    /// An empty write has nothing to hand over, so an exhausted budget does
    /// not park it, though it still parks a write that has something to say.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_empty_write_is_not_parked_by_an_exhausted_budget() {
        let (_gk, conn, killed) = conn();
        let (_client, server) = socket_pair().await;
        let mut io = ConnIo::new(server, conn, killed);
        let tx = Direction::Tx as usize;
        let mut cx = Context::from_waker(std::task::Waker::noop());
        // A fresh socket is not known to be writable until the reactor says
        // so, which would park every write here whatever the budget.
        io.stream.writable().await.unwrap();

        // Configures the window, and so the kernel's pacing, without writing.
        assert!(
            Pin::new(&mut io).poll_write(&mut cx, b"").is_ready(),
            "an empty write on a writable socket was not written"
        );
        assert!(io.applied.kernel[tx], "not paced to begin with");

        io.applied.tx_written = io.applied.tx_budget;
        assert!(
            Pin::new(&mut io).poll_write(&mut cx, b"").is_ready(),
            "an empty write was parked by the budget"
        );
        assert!(
            Pin::new(&mut io).poll_write(&mut cx, b"x").is_pending(),
            "a write past the budget was not parked"
        );
    }

    /// A paced connection whose window's budget is in the kernel's queue is
    /// topped up in the next window, not refilled: the budget is what the queue
    /// is short of, so a full queue earns almost nothing more.
    ///
    /// Linux, where the kernel paces and reports what it holds.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_paced_queue_is_topped_up_not_refilled() {
        let (gk, conn, killed) = conn();
        // A window of 20ms, and a limit high enough that a window's ration is
        // a real burst, but low enough that the budget fits the send buffer.
        gk.set_bandwidth_window(std::time::Duration::from_millis(20));
        gk.set_bandwidth_limits(10_000_000, 10_000_000);
        // The peer never reads. What the kernel has sent leaves the queue, but
        // what it has yet to send stays counted, which is what a budget fills.
        let (_client, server) = socket_pair().await;
        let mut io = ConnIo::new(server, conn, killed);
        io.stream.writable().await.unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let tx = Direction::Tx as usize;

        // Configures the window, and so the kernel's pacing, rate and budget.
        assert!(Pin::new(&mut io).poll_write(&mut cx, b"").is_ready());
        assert!(io.applied.kernel[tx], "not paced to begin with");
        let rate = io.applied.rate.expect("paced");
        let first = io.applied.tx_budget;
        assert!(first > 0 && first < u64::MAX, "no budget: {first}");

        // Write one window's worth at the rate, and no more: a window spent at
        // exactly the steady rate leaves the rate where it was, so the next
        // window's budget differs only by what the kernel still holds.
        let steady = (rate as f64 * 0.02) as u64;
        let payload = vec![0u8; steady as usize];
        let mut written = 0u64;
        while written < steady {
            match Pin::new(&mut io).poll_write(&mut cx, &payload[written as usize..]) {
                Poll::Ready(Ok(n)) => written += n as u64,
                Poll::Ready(Err(error)) => panic!("write failed: {error}"),
                Poll::Pending => panic!(
                    "parked at {written} of {steady}: the kernel refused, or the budget {first} was too small"
                ),
            }
        }

        // Some of it is still in the kernel: the rest went out, the first few
        // segments of it at once, which on loopback are 64KB each.
        let held = crate::tokio_net::queued(&io.stream).expect("queued");
        assert!(held > 0, "nothing held of {steady} written");

        // The next window, as the executor would roll it. The limiter's view of
        // the burst moves the rate between windows, so the budget is checked
        // against the rate it was given and what the kernel held at the time.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        bandwidth::tick_of(&gk);
        let held_now = crate::tokio_net::queued(&io.stream).expect("queued");
        assert!(Pin::new(&mut io).poll_write(&mut cx, b"").is_ready());
        let next_rate = io.applied.rate.expect("paced");
        let next = io.applied.tx_budget;
        // What the kernel is short of, at the new rate. Within the drain since
        // the read; a budget that ignored what was held would be the whole
        // window's worth instead, which is far more.
        let expected = paced_budget(next_rate, std::time::Duration::from_millis(20), held_now)
            .min(io.conn.ration(Direction::Tx));
        assert!(
            next.abs_diff(expected) <= 16 * 1024,
            "budget {next} at rate {next_rate} with {held_now} held, expected {expected}"
        );
    }

    /// A connection that wrote in a window others had spent is at full speed
    /// in the next.
    ///
    /// Told to crawl for the window, it stayed at a crawl long after: the
    /// kernel raises a socket's rate to a higher limit only once something is
    /// next acknowledged, and until then spaces whatever it sends, here 64KB
    /// at once, by the old one. Five seconds of it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_spent_window_does_not_slow_the_next() {
        let (gk, conn, killed) = conn();
        // More than is sent, so that only the level's ration is in question.
        gk.set_address_bandwidth_limits(100_000_000, 100_000_000);
        let (mut client, server) = socket_pair().await;
        let mut io = ConnIo::new(server, conn.clone(), killed);
        let driven = gk.handle();
        driven
            .run_until(async {
                // Past its first ten segments, which the kernel does not pace.
                let (written, read) = tokio::join!(io.write_all(&[0; 2_000_000]), async {
                    client.read_exact(&mut vec![0; 2_000_000]).await
                });
                written.unwrap();
                read.unwrap();

                // A window it has not been rated in.
                let epoch = gk.bandwidth_epoch();
                while gk.bandwidth_epoch() == epoch {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                let spent = gk.budget_per_window(Direction::Tx);
                let (level, other) = (conn.priority().level(), IpAddr::from([10, 1, 0, 2]));
                bandwidth::record_raw(&gk, level, other, Direction::Tx, spent);
                let epoch = gk.bandwidth_epoch();
                io.write_all(&[0; 1_000]).await.unwrap();
                assert_eq!(gk.bandwidth_epoch(), epoch, "was not slowed to nothing");

                let start = Instant::now();
                let (written, read) = tokio::join!(io.write_all(&[0; 1_000_000]), async {
                    let mut got = vec![0; 1_001_000];
                    client.read_exact(&mut got).await
                });
                written.unwrap();
                read.unwrap();
                let took = start.elapsed();
                assert!(took < Duration::from_millis(500), "{took:?}");
            })
            .await;
    }

    /// The ration is all of them's, not each one's: however many write at once,
    /// what they hand the kernel comes to no more than a window of it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn many_paced_connections_share_one_ration() {
        let gk = OwnedGoalkeeper::new();
        // Long enough that this is all in the one.
        gk.set_bandwidth_window(Duration::from_secs(10));
        gk.set_bandwidth_limits(400_000, 400_000);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (mut clients, mut total) = (Vec::new(), 0);
        for n in 0..20 {
            let ip = IpAddr::from([10, 2, 0, n]);
            let permit = gk.connection_permit(ip, "test").unwrap();
            let (conn, killed) = Conn::new(SocketAddr::new(ip, 4000), permit);
            let (client, server) = socket_pair().await;
            let mut io = ConnIo::new(server, conn, killed);
            io.stream.writable().await.unwrap();
            while let Poll::Ready(written) = Pin::new(&mut io).poll_write(&mut cx, &[0; 16_000]) {
                total += written.unwrap();
            }
            assert!(io.applied.kernel[Direction::Tx as usize], "not paced");
            clients.push((client, io));
        }
        // And the crumb each is allowed regardless, 12KB/s over this window.
        let most = 4_000_000 + 20 * 120_000;
        assert!((3_900_000..=most).contains(&total), "{total}");
    }

    /// Whoever is parked is woken as each window ends, with nobody else about
    /// and however the executor's own windows fall among the ledger's.
    #[tokio::test]
    async fn every_window_wakes_whoever_is_parked() {
        let (gk, conn, _killed) = conn();
        gk.set_bandwidth_window(Duration::from_millis(20));
        let driven = gk.handle();
        let woken = async {
            let start = Instant::now();
            for _ in 0..20 {
                let epoch = gk.bandwidth_epoch();
                std::future::poll_fn(|cx| {
                    if gk.bandwidth_epoch() != epoch
                        || !bandwidth::park_past(&conn, epoch, false, cx)
                    {
                        return Poll::Ready(());
                    }
                    Poll::Pending
                })
                .await;
            }
            start.elapsed()
        };
        let took = driven.run_until(woken).await;
        assert!(
            took < Duration::from_millis(1_000),
            "20 windows took {took:?}"
        );
    }

    /// Shortening the window while something is parked on the long one wakes
    /// it as the short one ends, not the long one.
    #[tokio::test]
    async fn a_shortened_window_wakes_whoever_is_parked_on_time() {
        let (gk, conn, _killed) = conn();
        gk.set_bandwidth_window(Duration::from_secs(10));
        let driven = gk.handle();
        let woken = async {
            // Into the long window, with the heartbeat armed for its end.
            tokio::time::sleep(Duration::from_millis(20)).await;
            let start = Instant::now();
            // A task of its own, polled only when woken. Not the root, which
            // is polled every turn, and rolls the ledger each time it parks.
            let parked = gk.spawn(Priority::Main, async move {
                let gk = conn.provider().clone();
                let epoch = bandwidth::epoch_of(&gk);
                let mut shortened = false;
                std::future::poll_fn(|cx| {
                    if bandwidth::epoch_of(&gk) != epoch
                        || !bandwidth::park_past(&conn, epoch, false, cx)
                    {
                        return Poll::Ready(());
                    }
                    // From another thread, as a configuration change would come.
                    if !std::mem::replace(&mut shortened, true) {
                        let gk = gk.clone();
                        std::thread::spawn(move || {
                            gk.set_bandwidth_window(Duration::from_millis(20));
                        });
                    }
                    Poll::Pending
                })
                .await;
            });
            parked.await;
            start.elapsed()
        };
        let took = driven.run_until(woken).await;
        assert!(took < Duration::from_secs(1), "woken after {took:?}");
    }
}
