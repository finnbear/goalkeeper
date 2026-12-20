//! Many connections writing through [`Applied::poll_tx`], each to a socket
//! whose kernel is simulated, on a clock that only moves when told to.
//!
//! The real-socket tests can only see what loopback shows: no round trip to
//! speak of, a machine's scheduler in every timing, and seconds a case. Here a
//! window takes microseconds, a run comes out the same every time, and a path
//! can be as long as a real one. Every run is checked against what the
//! rationing promises (see [`Outcome::check`]):
//!
//! - **Cap.** No window hands the kernels more than the level's ration, give
//!   or take a write and a crumb a connection, and the wire carries no more
//!   than the rate over any run.
//! - **Liveness.** A connection parked on the ledger is woken when the window
//!   it parked in ends, whoever rolls it.
//! - **Throughput.** While there is more demand than the link carries, the
//!   link carries what the ration allows.
//! - **Fairness.** Connections asking for the same thing over the same path
//!   are sent about the same.
//!
//! The kernel ([`Socket`]) is a model of Linux's: it sends a segment at a time
//! at the pacing rate it holds, spacing each one from the last by the rate in
//! force when the last went (so a raised rate only shows from the segment
//! after next, which is what stalled a connection for seconds on loopback's
//! 64KB segments), and reports what it has yet to send as `SIOCOUTQNSD` does.

use super::*;
use crate::{ArcGoalkeeper, OwnedGoalkeeper};
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::AtomicBool;
use std::task::{Wake, Waker};
use std::time::Instant;

/// How far the clock moves at a time.
const STEP: Duration = Duration::from_micros(500);
/// What an application hands a stream at once.
const UNIT: u64 = 32 * 1024;
/// An Ethernet path's segment, and loopback's.
const MSS: u64 = 1448;
const LOOPBACK_MSS: u64 = 65483;

/// The kernel's half of a connection.
struct Socket {
    /// The pacing rate it holds; unpaced until told otherwise.
    rate: Cell<u64>,
    /// Written and yet to be sent.
    unsent: u64,
    /// Sent and yet to be acknowledged, and when each will be.
    in_flight: VecDeque<(Instant, u64)>,
    in_flight_bytes: u64,
    /// When the next segment may leave.
    next_departure: Instant,
    /// What it will hold, sent or not, before refusing a write.
    buffer: u64,
    mss: u64,
    round_trip: Duration,
    /// What the peer will take before its window closes, for one that never
    /// reads.
    peer_takes: u64,
    /// All it has sent.
    sent: u64,
    /// Whether [`PacedSocket::queued`] counts what is in flight too, as
    /// `SIOCOUTQ` did before it was found to hold long paths back.
    queued_counts_in_flight: bool,
}

impl Socket {
    fn new(spec: &PeerSpec, now: Instant) -> Self {
        Self {
            rate: Cell::new(u64::MAX),
            unsent: 0,
            in_flight: VecDeque::new(),
            in_flight_bytes: 0,
            next_departure: now,
            buffer: spec.buffer,
            mss: spec.mss,
            round_trip: spec.round_trip,
            peer_takes: if spec.stuck {
                6 * 1024 * 1024
            } else {
                u64::MAX
            },
            sent: 0,
            queued_counts_in_flight: false,
        }
    }

    /// Takes what fits of `bytes`, returning how much.
    fn write(&mut self, bytes: u64, now: Instant) -> u64 {
        let room = self
            .buffer
            .saturating_sub(self.unsent + self.in_flight_bytes);
        let taken = bytes.min(room);
        if self.unsent == 0 {
            // Idle, so nothing to space the first segment from.
            self.next_departure = self.next_departure.max(now);
        }
        self.unsent += taken;
        taken
    }

    fn room(&self) -> u64 {
        self.buffer
            .saturating_sub(self.unsent + self.in_flight_bytes)
    }

    /// Sends and acknowledges whatever falls due by `now`, returning what was
    /// sent.
    fn advance(&mut self, now: Instant) -> u64 {
        while let Some(&(at, bytes)) = self.in_flight.front() {
            if at > now {
                break;
            }
            self.in_flight.pop_front();
            self.in_flight_bytes -= bytes;
        }
        let mut sent = 0;
        while self.unsent > 0 && self.next_departure <= now && self.sent < self.peer_takes {
            let segment = self.unsent.min(self.mss).min(self.peer_takes - self.sent);
            let at = self.next_departure;
            self.unsent -= segment;
            self.sent += segment;
            sent += segment;
            self.in_flight.push_back((at + self.round_trip, segment));
            self.in_flight_bytes += segment;
            // Spaced by the rate in force as this one leaves, whatever the
            // rate is by the time the next does.
            let rate = self.rate.get();
            if rate != u64::MAX {
                self.next_departure = at + Duration::from_secs_f64(segment as f64 / rate as f64);
            }
        }
        sent
    }
}

impl PacedSocket for Socket {
    fn pace(&self, bytes_per_second: u64) -> bool {
        self.rate.set(bytes_per_second);
        true
    }

    fn queued(&self) -> Option<u64> {
        Some(if self.queued_counts_in_flight {
            self.unsent + self.in_flight_bytes
        } else {
            self.unsent
        })
    }

    fn set_nodelay(&self, _: bool) {}
}

/// Raised when a connection is woken, and checked to see that it was.
#[derive(Default)]
struct Flag(AtomicBool);

impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// One connection and the application writing to it.
#[derive(Clone)]
struct PeerSpec {
    round_trip: Duration,
    mss: u64,
    buffer: u64,
    /// Whether it never reads.
    stuck: bool,
    /// When the application has more for it, and how much.
    writes: Vec<(Duration, u64)>,
}

impl PeerSpec {
    /// A download of `bytes`, starting at `at`.
    fn download(at: Duration, bytes: u64) -> Self {
        Self {
            round_trip: Duration::from_millis(1),
            mss: MSS,
            buffer: 4 * 1024 * 1024,
            stuck: false,
            writes: vec![(at, bytes)],
        }
    }
}

/// A run: the configuration, the connections, and the executor's habits.
#[derive(Clone)]
struct Spec {
    window: Duration,
    /// The level's egress limit, in bytes a second.
    rate: u64,
    run: Duration,
    peers: Vec<PeerSpec>,
    /// How late the executor's refill timer may fire, at most.
    late: Duration,
    seed: u64,
}

impl Spec {
    fn new(peers: Vec<PeerSpec>) -> Self {
        Self {
            window: Duration::from_millis(100),
            rate: 112_500_000,
            run: Duration::from_secs(2),
            peers,
            late: Duration::ZERO,
            seed: 0,
        }
    }
}

enum State {
    Ready,
    /// Parked on the ledger in this window.
    Parked(u64),
    /// Waiting for room in the kernel.
    Blocked,
}

struct Peer {
    conn: Conn<ArcGoalkeeper>,
    _killed: oneshot::Receiver<()>,
    applied: Applied,
    socket: Socket,
    flag: Arc<Flag>,
    waker: Waker,
    writes: VecDeque<(Duration, u64)>,
    backlog: u64,
    state: State,
    /// Sent over the wire, a window of the clock at a time.
    sent: Vec<u64>,
    /// Whether it had something left to send throughout each window of the
    /// clock.
    backlogged: Vec<bool>,
    rates: Vec<(u64, u8)>,
    /// Handed to its kernel, a window of the clock at a time.
    took: Vec<u64>,
    finished: Option<Duration>,
}

/// Restarts this thread's clock when a run ends, however it ends.
struct Stopped;

impl Drop for Stopped {
    fn drop(&mut self) {
        crate::clock::set(None);
    }
}

/// What a run came to.
struct Outcome {
    spec: Spec,
    /// The process's budget per window, which no level exceeds.
    budget: u64,
    /// Handed to the kernels in each of the ledger's windows.
    handed: BTreeMap<u64, u64>,
    /// Per connection: sent, and backlogged, a window of the clock at a time.
    sent: Vec<Vec<u64>>,
    backlogged: Vec<Vec<bool>>,
    /// Per connection: the pacing rate its kernel held, and its level, at the
    /// end of each window of the clock.
    rates: Vec<Vec<(u64, u8)>>,
    /// Per connection: handed to its kernel, a window of the clock at a time.
    took: Vec<Vec<u64>>,
    finished: Vec<Option<Duration>>,
    /// Connections found parked past the end of their window, unwoken.
    lost_wakeups: Vec<String>,
}

fn run(spec: &Spec) -> Outcome {
    run_with(spec, |_| {})
}

/// Runs `spec`, with `adjust` given each socket before it is used.
fn run_with(spec: &Spec, adjust: impl Fn(&mut Socket)) -> Outcome {
    let base = Instant::now();
    crate::clock::set(Some(base));
    let _stopped = Stopped;
    let mut rng = StdRng::seed_from_u64(spec.seed);

    let gk = OwnedGoalkeeper::new();
    gk.set_bandwidth_window(spec.window);
    gk.set_bandwidth_limits(spec.rate, spec.rate);
    // Past anything sent, so that the level's ration is what is in question.
    gk.set_address_bandwidth_limits(u32::MAX, u32::MAX);
    let buckets = (spec.run.as_nanos() / spec.window.as_nanos()) as usize + 1;
    let mut peers: Vec<Peer> = spec
        .peers
        .iter()
        .enumerate()
        .map(|(n, peer)| {
            let ip = IpAddr::from([10, 1 + (n >> 8) as u8, n as u8, 1]);
            let permit = gk.connection_permit(ip, "sim").expect("permitted");
            let (conn, killed) = Conn::new(SocketAddr::new(ip, 4000), permit);
            let flag = Arc::new(Flag::default());
            let mut socket = Socket::new(peer, base);
            adjust(&mut socket);
            Peer {
                conn,
                _killed: killed,
                applied: Applied::default(),
                socket,
                waker: Waker::from(flag.clone()),
                flag,
                writes: peer.writes.iter().copied().collect(),
                backlog: 0,
                state: State::Ready,
                sent: vec![0; buckets],
                backlogged: vec![true; buckets],
                rates: vec![(0, 0); buckets],
                took: vec![0; buckets],
                finished: None,
            }
        })
        .collect();

    let mut handed = BTreeMap::<u64, u64>::new();
    let mut lost_wakeups = Vec::new();
    let late = |rng: &mut StdRng| {
        if spec.late.is_zero() {
            Duration::ZERO
        } else {
            rng.gen_range(Duration::ZERO..spec.late)
        }
    };
    // As the executor keeps it; see `Executor::run`.
    let mut refill_at = bandwidth::tick_of(&gk);
    let mut lateness = late(&mut rng);

    let mut order: Vec<usize> = (0..peers.len()).collect();
    let steps = (spec.run.as_nanos() / STEP.as_nanos()) as u32;
    for step in 0..steps {
        let elapsed = STEP * step;
        let now = base + elapsed;
        crate::clock::set(Some(now));
        let bucket = (elapsed.as_nanos() / spec.window.as_nanos()) as usize;

        if now >= refill_at + lateness {
            refill_at = bandwidth::tick_of(&gk).max(refill_at + Duration::from_millis(1));
            lateness = late(&mut rng);
        }

        // In no particular order, as an executor's queue would have them: in a
        // fixed one, whoever came last would always find the window spent.
        order.shuffle(&mut rng);
        for &n in &order {
            let peer = &mut peers[n];
            peer.sent[bucket] += peer.socket.advance(now);
            while peer.writes.front().is_some_and(|&(at, _)| at <= elapsed) {
                peer.backlog += peer.writes.pop_front().unwrap().1;
            }

            let woken = peer.flag.0.swap(false, Ordering::Relaxed);
            match peer.state {
                State::Parked(epoch) if !woken => {
                    if gk.bandwidth_epoch() != epoch {
                        lost_wakeups.push(format!(
                            "{n}: parked in window {epoch}, unwoken at {elapsed:?} in {}",
                            gk.bandwidth_epoch()
                        ));
                    }
                    continue;
                }
                State::Blocked if peer.socket.room() == 0 => continue,
                _ => peer.state = State::Ready,
            }
            drive(peer, &gk, now, bucket, &mut handed);
            if peer.backlog == 0 && peer.writes.is_empty() && peer.finished.is_none() {
                peer.finished = Some(elapsed);
            }
        }
        // Backlogged throughout a window only if it is at every step of it.
        for peer in &mut peers {
            if peer.backlog == 0 {
                peer.backlogged[bucket] = false;
            }
            peer.rates[bucket] = (peer.socket.rate.get(), peer.conn.priority().level());
        }
    }

    let outcome = Outcome {
        spec: spec.clone(),
        budget: gk.budget_per_window(Direction::Tx),
        handed,
        sent: peers.iter().map(|peer| peer.sent.clone()).collect(),
        backlogged: peers.iter().map(|peer| peer.backlogged.clone()).collect(),
        rates: peers.iter().map(|peer| peer.rates.clone()).collect(),
        took: peers.iter().map(|peer| peer.took.clone()).collect(),
        finished: peers.iter().map(|peer| peer.finished).collect(),
        lost_wakeups,
    };
    if std::env::var("SIM_TRACE").is_ok_and(|trace| trace == "always") {
        eprintln!("{}", outcome.dump());
    }
    outcome
}

/// Writes as much of `peer`'s backlog as it is let, as a task would on being
/// polled.
fn drive(
    peer: &mut Peer,
    gk: &OwnedGoalkeeper,
    now: Instant,
    bucket: usize,
    handed: &mut BTreeMap<u64, u64>,
) {
    let mut cx = Context::from_waker(&peer.waker);
    for _ in 0..100_000 {
        if peer.backlog == 0 {
            return;
        }
        let len = peer.backlog.min(UNIT);
        let mut full = false;
        let epoch = gk.bandwidth_epoch();
        let polled = peer.applied.poll_tx(
            Pin::new(&mut peer.socket),
            &peer.conn,
            &mut cx,
            false,
            |socket, _, allowed| {
                let taken = socket.get_mut().write(len.min(allowed as u64), now);
                if taken == 0 {
                    full = true;
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(taken as usize))
                }
            },
        );
        if std::env::var("SIM_TRACE").is_ok_and(|trace| trace == "polls") {
            eprintln!(
                "{polled:?} full {full} budget {} written {} kernel {:?} epoch {epoch} room {} unsent {}",
                peer.applied.tx_budget,
                peer.applied.tx_written,
                peer.applied.kernel,
                peer.socket.room(),
                peer.socket.unsent
            );
        }
        match polled {
            Poll::Ready(Ok(written)) => {
                peer.backlog -= written as u64;
                *handed.entry(epoch).or_default() += written as u64;
                peer.took[bucket] += written as u64;
            }
            Poll::Ready(Err(error)) => unreachable!("{error}"),
            Poll::Pending if full => {
                peer.state = State::Blocked;
                return;
            }
            Poll::Pending => {
                // Woken at once if the window had in fact ended: polled again
                // straight away, as an executor would.
                if peer.flag.0.swap(false, Ordering::Relaxed) {
                    continue;
                }
                peer.state = State::Parked(gk.bandwidth_epoch());
                return;
            }
        }
    }
    panic!("spinning: never parked nor ran out of backlog");
}

impl Outcome {
    /// Windows of the clock in which every one of `peers` was backlogged
    /// throughout, past the first, which they arrive in.
    fn busy(&self, peers: impl Fn(usize) -> bool) -> Vec<usize> {
        let buckets = self.sent.first().map_or(0, Vec::len);
        (1..buckets.saturating_sub(1))
            .filter(|&bucket| {
                (0..self.sent.len())
                    .filter(|&n| peers(n))
                    .all(|n| self.backlogged[n][bucket])
            })
            .collect()
    }

    /// Every window, for a human working out why a check failed.
    fn dump(&self) -> String {
        let mut out = format!("ration {} a window\nhanded by ledger window:", self.budget);
        for (epoch, handed) in &self.handed {
            out += &format!(" {epoch}:{handed}");
        }
        out += "\nsent by clock window (* backlogged throughout), then rate@level at its end:\n";
        for bucket in 0..self.sent.first().map_or(0, Vec::len) {
            let total: u64 = self.sent.iter().map(|sent| sent[bucket]).sum();
            out += &format!("  {bucket:>3} {total:>10} |");
            for (sent, backlogged) in self.sent.iter().zip(&self.backlogged) {
                let mark = if backlogged[bucket] { "*" } else { " " };
                out += &format!(" {:>9}{mark}", sent[bucket]);
            }
            out += " |";
            for rates in &self.rates {
                let (rate, level) = rates[bucket];
                out += &format!(" {rate:>9}@{level}");
            }
            out += "\n";
        }
        out
    }

    /// What the rationing promises, or what it broke. A saturated link is
    /// expected to carry the whole budget, give or take a twentieth: they are
    /// all at one level, which has nobody worse to keep the floor for (see
    /// [`a_lone_level_is_paced_to_the_whole_budget`]).
    fn check(&self) -> Result<(), String> {
        let spec = &self.spec;
        let peers = spec.peers.len() as u64;
        let crumb = (bandwidth::MIN_PACED_RATE as f64 * spec.window.as_secs_f64()) as u64;

        // Liveness.
        if let Some(lost) = self.lost_wakeups.first() {
            return Err(format!(
                "{} lost wakeups, first {lost}",
                self.lost_wakeups.len()
            ));
        }

        // Cap, by the ledger's windows: each connection may be a write and a
        // settlement past what it found left, and a crumb.
        let slack = peers * (UNIT + FLUSH_BYTES + crumb);
        for (epoch, &handed) in &self.handed {
            if handed > self.budget + slack {
                return Err(format!(
                    "window {epoch} handed the kernels {handed}, budget {} + slack {slack}",
                    self.budget
                ));
            }
        }
        // And on the wire, over the whole run: the rate, what the kernels may
        // have been handed ahead of it, and the crumbs.
        let sent: u64 = self.sent.iter().flatten().sum();
        let windows = spec.run.as_secs_f64() / spec.window.as_secs_f64();
        let most =
            (self.budget as f64 * (windows + PACED_WINDOWS)) as u64 + (windows as u64 + 2) * slack;
        if sent > most {
            return Err(format!("sent {sent} in {:?}, at most {most}", spec.run));
        }

        // Throughput, in saturated windows: those where the connections with
        // something to send throughout could, between them, take twice the
        // ration (a connection carries at most what its kernel holds, a round
        // trip at a time), and were the same ones in the two windows before.
        // Each window is shared among those that sent in the last (see
        // `Ledger::share`), so the first after any change in who is waiting is
        // allowed to fall short; and one that finishes part way through a
        // window sent in it, so counts in the next as well.
        //
        // Nor while a peer that has stopped reading is still being written to,
        // or was lately: nothing tells the server it has stopped but its
        // kernel's queue backing up, which takes as long as the kernel has
        // room, and until then it is counted among those waiting.
        let waiting = |bucket: usize| -> Vec<usize> {
            (0..spec.peers.len())
                .filter(|&n| self.backlogged[n][bucket] && !spec.peers[n].stuck)
                .collect()
        };
        let backing_up = |bucket: usize| {
            (0..spec.peers.len()).any(|n| {
                spec.peers[n].stuck
                    && self.backlogged[n][bucket]
                    && (bucket.saturating_sub(3)..=bucket).any(|b| self.took[n][b] > 0)
            })
        };
        let buckets = self.sent.first().map_or(0, Vec::len);
        let steady: Vec<usize> = (2..buckets.saturating_sub(1))
            .filter(|&bucket| !backing_up(bucket))
            .filter(|&bucket| {
                let now = waiting(bucket);
                let capacity: f64 = now
                    .iter()
                    .map(|&n| {
                        let peer = &spec.peers[n];
                        peer.buffer as f64 / peer.round_trip.as_secs_f64()
                    })
                    .sum();
                capacity >= 2.0 * spec.rate as f64
                    && now == waiting(bucket - 1)
                    && now == waiting(bucket - 2)
            })
            .collect();
        if !steady.is_empty() {
            let sent: u64 = steady
                .iter()
                .map(|&bucket| self.sent.iter().map(|sent| sent[bucket]).sum::<u64>())
                .sum();
            let expected = (self.budget * steady.len() as u64) as f64;
            if (sent as f64) < 0.95 * expected {
                return Err(format!(
                    "sent {sent}, {:.1}% of the {expected:.0} aimed at, over {} saturated windows {steady:?}",
                    100.0 * sent as f64 / expected,
                    steady.len()
                ));
            }
        }
        Ok(())
    }

    /// The most any of `peers` was sent, over the least, over the windows all
    /// of them were backlogged in.
    fn spread(&self, peers: impl Fn(usize) -> bool + Copy) -> f64 {
        self.spread_from(0, peers)
    }

    /// [`Self::spread`], over windows of the clock from `from` on.
    fn spread_from(&self, from: usize, peers: impl Fn(usize) -> bool + Copy) -> f64 {
        let mut busy = self.busy(peers);
        busy.retain(|&bucket| bucket >= from);
        let totals: Vec<u64> = (0..self.sent.len())
            .filter(|&n| peers(n))
            .map(|n| busy.iter().map(|&bucket| self.sent[n][bucket]).sum())
            .collect();
        let most = totals.iter().copied().max().unwrap_or(0) as f64;
        let least = totals.iter().copied().min().unwrap_or(0).max(1) as f64;
        most / least
    }
}

/// A run nobody could fault, as a baseline: one download, alone.
#[test]
fn one_download_goes_at_the_rate() {
    let spec = Spec::new(vec![PeerSpec::download(Duration::ZERO, 1 << 40)]);
    let outcome = run(&spec);
    outcome.check().unwrap();
}

/// A download, against a ration others are sharing, starts in a window others
/// have spent, and goes at its share from the next.
///
/// On loopback's 64KB segments, a connection told to crawl for the window it
/// first wrote in was held to the crawl for seconds: the kernel had spaced its
/// next segment by the crawl, and a raised rate only shows from the one after.
#[test]
fn a_download_starting_in_a_spent_window_is_not_stalled() {
    let mut late = PeerSpec::download(Duration::from_millis(250), 4_000_000);
    late.mss = LOOPBACK_MSS;
    let mut spec = Spec::new(vec![
        PeerSpec::download(Duration::ZERO, 1 << 40),
        PeerSpec::download(Duration::ZERO, 1 << 40),
        late,
    ]);
    spec.run = Duration::from_secs(1);
    let outcome = run(&spec);
    outcome.check().unwrap();
    // A third of the rate, after a window spent waiting on the others.
    let finished = outcome.finished[2].expect("never finished");
    assert!(
        finished < Duration::from_millis(250 + 300),
        "finished at {finished:?}"
    );
}

/// Connections asking for the same over the same path are sent the same, once
/// they have been about for a few windows.
///
/// Not from the first. Ten arriving at once find the first window divided
/// among nobody, so whoever is polled first takes it; and one that got next to
/// nothing in a window is only counted as wanting a whole share once it has
/// been held back two windows running (see `Ledger::wait`). The link is full
/// throughout; it is only who has it that takes a few windows to even out.
#[test]
fn equal_downloads_share_evenly() {
    let spec = Spec::new(
        (0..10)
            .map(|_| PeerSpec::download(Duration::ZERO, 1 << 40))
            .collect(),
    );
    let outcome = run(&spec);
    if let Err(error) = outcome.check() {
        panic!("{error}\n{}", outcome.dump());
    }
    let spread = outcome.spread_from(4, |_| true);
    assert!(spread < 1.05, "spread {spread}\n{}", outcome.dump());
    // And everybody has had a fair window's worth by the end of the next.
    for (n, sent) in outcome.sent.iter().enumerate() {
        let had: u64 = sent[..5].iter().sum();
        assert!(had > outcome.budget / 20, "{n} had {had} in five windows");
    }
}

/// Across a path of 80ms, a connection is held to what it has yet to send, not
/// what it has sent and is waiting to hear of: the latter is the length of the
/// path, and counting it held a distant peer to a fraction of the ration.
#[test]
fn a_long_path_is_not_held_back() {
    let mut far = PeerSpec::download(Duration::ZERO, 1 << 40);
    far.round_trip = Duration::from_millis(80);
    far.buffer = 64 * 1024 * 1024;
    let spec = Spec::new(vec![far]);
    run(&spec).check().unwrap();
    // And as it was, with `SIOCOUTQ`, it is.
    let outcome = run_with(&spec, |socket| socket.queued_counts_in_flight = true);
    let error = outcome
        .check()
        .expect_err("counting what is in flight passed");
    assert!(error.contains("saturated"), "{error}");
}

/// A download its own path holds to a tenth of the ration leaves the rest to
/// one beside it.
///
/// While those not held back counted for nothing, the link swung 1.08, 0.81 a
/// window, 94% on the whole: uncounted, the narrow one had the next window
/// paced as if it were not there, so the wide one spent it and held the
/// narrow one back, which was then counted as four times what it had, so the
/// wide one was paced to 0.70 of the window after. See `Ledger::share`.
#[test]
fn a_narrow_path_leaves_the_rest_to_a_wide_one() {
    let mut narrow = PeerSpec::download(Duration::ZERO, 1 << 40);
    narrow.round_trip = Duration::from_millis(27);
    narrow.buffer = 300_000;
    let wide = PeerSpec::download(Duration::ZERO, 1 << 40);
    let mut spec = Spec::new(vec![narrow, wide]);
    spec.run = Duration::from_secs(5);
    let outcome = run(&spec);
    if let Err(error) = outcome.check() {
        panic!("{error}\n{}", outcome.dump());
    }
}

/// One that never reads holds nobody else up.
#[test]
fn a_stuck_reader_holds_up_nobody() {
    let mut stuck = PeerSpec::download(Duration::ZERO, 1 << 40);
    stuck.stuck = true;
    let mut peers = vec![stuck];
    peers.extend((0..4).map(|_| PeerSpec::download(Duration::ZERO, 1 << 40)));
    let outcome = run(&Spec::new(peers));
    outcome.check().unwrap();
    let spread = outcome.spread(|n| n > 0);
    assert!(spread < 1.2, "spread {spread}\n{}", outcome.dump());
}

/// A game's updates, written into a window the downloads have spent, do not
/// cost the downloads the next.
///
/// Whenever the downloads spend a window early, each update after that finds
/// the ration spent, parks, and is counted among those held back as if it
/// wanted a full share: so the window after is divided among the downloads and
/// every update, and the downloads leave most of it unspent. Nobody is held
/// back in that one, so the next is the downloads' whole and spent early
/// again. The rates swing six times over from one window to the next.
///
/// Seed 2 of [`random_runs_keep_every_promise`], pinned, so it stays under
/// test whatever becomes of the defaults there. Simpler arrangements of the
/// same parts mostly recover within a window, which the aggregate check lets
/// through.
#[test]
fn updates_into_a_spent_window_do_not_starve_downloads() {
    let spec = random_spec(2);
    let outcome = run(&spec);
    if let Err(error) = outcome.check() {
        panic!("{error}\n{}", outcome.dump());
    }
}

/// Many players' updates, each more than a connection is let have regardless,
/// held back every window by downloads that spend each as it opens, cost the
/// downloads no more than the updates themselves take.
///
/// Held back two windows running, a connection is counted as wanting a whole
/// share (see `Ledger::wait`), which these updates do not; counted so, the
/// downloads would be left a sliver each.
#[test]
fn frequent_updates_among_downloads_leave_the_downloads_the_rest() {
    let mut peers: Vec<PeerSpec> = (0..2)
        .map(|_| PeerSpec::download(Duration::ZERO, 1 << 40))
        .collect();
    let every = Duration::from_millis(50);
    peers.extend((0..20).map(|_| PeerSpec {
        writes: (0..40).map(|tick| (every * tick, 4_000)).collect(),
        ..PeerSpec::download(Duration::ZERO, 0)
    }));
    let outcome = run(&Spec::new(peers));
    if let Err(error) = outcome.check() {
        panic!("{error}\n{}", outcome.dump());
    }
}

/// A level with the link to itself is paced to all of the budget, floor
/// included, as the ledger would let it have.
///
/// It once only had the floor after spending the rest of the budget in a
/// window, and its connections' rates and budgets are set as one opens, from
/// what it has then: so it was paced to `1 - floor` of the limit, 90% at the
/// defaults. See `Ledger::allowance`.
#[test]
fn a_lone_level_is_paced_to_the_whole_budget() {
    let spec = Spec::new(
        (0..10)
            .map(|_| PeerSpec::download(Duration::ZERO, 1 << 40))
            .collect(),
    );
    let outcome = run(&spec);
    if let Err(error) = outcome.check() {
        panic!("{error}\n{}", outcome.dump());
    }
}

/// A kernel-paced connection is topped up each window to a window and a half
/// at its rate, net of exactly what its kernel has yet to send.
#[test]
fn a_paced_queue_is_topped_up_exactly() {
    let base = Instant::now();
    crate::clock::set(Some(base));
    let _stopped = Stopped;
    let gk = OwnedGoalkeeper::new();
    let window = Duration::from_millis(100);
    gk.set_bandwidth_window(window);
    gk.set_bandwidth_limits(10_000_000, 10_000_000);
    gk.set_address_bandwidth_limits(u32::MAX, u32::MAX);
    let ip = IpAddr::from([10, 9, 0, 1]);
    let (conn, _killed) = Conn::new(
        SocketAddr::new(ip, 4000),
        gk.connection_permit(ip, "sim").unwrap(),
    );
    let mut socket = Socket::new(&PeerSpec::download(Duration::ZERO, 0), base);
    let mut applied = Applied::default();
    bandwidth::tick_of(&gk);

    assert!(applied.configure_tx(&socket, &conn), "not paced");
    let ration = bandwidth::allowance(&conn, Direction::Tx);
    let rate = socket.rate.get();
    assert_eq!(
        rate,
        (ration as f64 / window.as_secs_f64()) as u64,
        "the whole ration, alone"
    );
    assert_eq!(applied.tx_budget, paced_budget(rate, window, 0).min(ration));
    // A window's worth, and the kernel sends 40ms of it.
    let wrote = socket.write(ration, base);
    applied.wrote(&conn, wrote as usize);
    socket.advance(base + Duration::from_millis(40));
    let unsent = socket.queued().unwrap();
    assert!(unsent > 0 && unsent < wrote, "{unsent} of {wrote}");

    // The next window: topped up to a window and a half, less what is unsent,
    // and no more than the ration.
    crate::clock::set(Some(base + window));
    bandwidth::tick_of(&gk);
    assert!(applied.configure_tx(&socket, &conn));
    let rate = socket.rate.get();
    let expected = paced_budget(rate, window, unsent).min(ration);
    assert_eq!(applied.tx_budget, expected, "rate {rate}, {unsent} unsent");
}

/// Random runs, each checked against everything the rationing promises.
///
/// A failure names its seed; `SIM_SEED=<seed>` runs that one alone, and
/// `SIM_RUNS=<n>` runs more.
#[test]
fn random_runs_keep_every_promise() {
    let runs = std::env::var("SIM_RUNS").map_or(40, |runs| runs.parse().unwrap());
    let seeds: Vec<u64> = match std::env::var("SIM_SEED") {
        Ok(seed) => vec![seed.parse().unwrap()],
        Err(_) => (0..runs).collect(),
    };
    let single = seeds.len() == 1;
    let mut failures = Vec::new();
    for seed in seeds {
        let spec = random_spec(seed);
        let outcome = run(&spec);
        if let Err(error) = outcome.check() {
            if single {
                let dump = if std::env::var("SIM_TRACE").is_ok() {
                    outcome.dump()
                } else {
                    "SIM_TRACE=1 for every window".into()
                };
                panic!("seed {seed}: {error}\n{}{dump}", describe(&spec));
            }
            failures.push(format!("seed {seed}: {error}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {runs} failed; SIM_SEED=<seed> to see one\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn random_spec(seed: u64) -> Spec {
    let mut rng = StdRng::seed_from_u64(seed);
    let window = Duration::from_millis([20, 50, 100][rng.gen_range(0..3)]);
    let run = Duration::from_millis(rng.gen_range(1_000..3_000));
    let peers = (0..rng.gen_range(1..=30))
        .map(|_| {
            let ticking = rng.gen_bool(0.2);
            let writes = if ticking {
                // A game's updates: a little, often, from the start.
                let every = Duration::from_millis(50);
                (0..run.as_millis() as u32 / 50)
                    .map(|tick| (every * tick, 500))
                    .collect()
            } else {
                let at = Duration::from_millis(rng.gen_range(0..run.as_millis() as u64 / 2));
                vec![(at, rng.gen_range(100_000..20_000_000))]
            };
            PeerSpec {
                round_trip: Duration::from_micros(rng.gen_range(100..100_000)),
                mss: if rng.gen_bool(0.2) { LOOPBACK_MSS } else { MSS },
                buffer: rng.gen_range(256 * 1024..16 * 1024 * 1024),
                stuck: rng.gen_bool(0.1),
                writes,
            }
        })
        .collect();
    Spec {
        window,
        rate: rng.gen_range(1_000_000..200_000_000),
        run,
        peers,
        late: Duration::from_millis(rng.gen_range(0..=window.as_millis() as u64 / 4)),
        seed,
    }
}

fn describe(spec: &Spec) -> String {
    let mut out = format!(
        "window {:?}, rate {}, run {:?}, late up to {:?}\n",
        spec.window, spec.rate, spec.run, spec.late
    );
    for (n, peer) in spec.peers.iter().enumerate() {
        out += &format!(
            "  {n}: rtt {:?}, mss {}, buffer {}, stuck {}, {} writes from {:?}, {} bytes\n",
            peer.round_trip,
            peer.mss,
            peer.buffer,
            peer.stuck,
            peer.writes.len(),
            peer.writes.first().map(|write| write.0),
            peer.writes.iter().map(|write| write.1).sum::<u64>(),
        );
    }
    out
}
