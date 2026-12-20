//! Many connections, each sent a few megabytes at once, through a link that
//! can't carry them all at once: a game sending its world to everybody who just
//! joined.
//!
//! The server is goalkeeper's streams ([`ConnIo`] under TLS, and WebTransport)
//! over real loopback sockets, written in the units a game writes in, and the
//! clients are plain ones on a thread of their own.
//!
//! Segments are held to what a real path carries ([`MSS`]). Loopback's own are
//! 64KB, which at a low pacing rate take the kernel seconds each, so a mistake
//! about a rate shows up there many times over, and one test keeps them for
//! that.

#![cfg(feature = "web_transport")]

use goalkeeper::conn::{Conn, ConnIo};
use goalkeeper::executor::priority::{Priority, UserPriority};
use goalkeeper::web_transport::{ServeWebTransport, Session};
use goalkeeper::{ArcGoalkeeper, OwnedGoalkeeper, ProvideGoalkeeper};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

/// The shipped egress limit, in bytes a second.
const RATE: u64 = 112_500_000;
/// An Ethernet path's segment.
const MSS: u32 = 1448;
/// What a game writes at once.
const UNIT: usize = 32 * 1024;

/// A game's update, and how often it sends one.
const TICK: usize = 500;
const TICK_EVERY: Duration = Duration::from_millis(50);

/// How much of them is sent; nothing else sent is as little.
const TICKS: usize = 8 * TICK;
/// What they are timed from.
static EPOCH: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);

/// One at a time, since they are timed.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    (SERIAL.lock()).unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Tls,
    WebTransport,
}

#[derive(Clone)]
struct Setup {
    kind: Kind,
    rate: u64,
    /// Bytes sent to each client, and where it connects from.
    clients: Vec<(usize, IpAddr)>,
    /// How many of the first of them read nothing.
    stuck: usize,
    /// How long after the one before each is sent anything.
    stagger: Duration,
    /// Whether the last is instead sent a [`TICK`] at a time, as a player
    /// already in the game is.
    ticking: bool,
    /// The largest segment; see [`MSS`].
    mss: Option<u32>,
    /// The allowance and burst of one address.
    address: (u32, u32),
    limit: Duration,
}

/// An address for each, in networks of their own.
fn addresses(clients: usize, bytes: usize) -> Vec<(usize, IpAddr)> {
    let ip = |n: usize| Ipv4Addr::new(127, 1 + (n >> 8) as u8, n as u8, 1).into();
    (0..clients).map(|n| (bytes, ip(n))).collect()
}

impl Setup {
    fn new(kind: Kind, clients: usize, bytes: usize) -> Self {
        Self {
            kind,
            rate: RATE,
            clients: addresses(clients, bytes),
            stuck: 0,
            stagger: Duration::ZERO,
            ticking: false,
            mss: Some(MSS),
            address: (1_000_000, 250_000_000),
            limit: Duration::from_secs(20),
        }
    }
}

struct Outcome {
    /// When each had everything, from when the first was sent anything.
    finished: Vec<Option<Duration>>,
    /// Bytes that arrived in each [`SLOT`], at all of them.
    arrived: Vec<u64>,
    /// And at each, by the time the first had finished.
    at_first: Vec<u64>,
    /// How long each update took to arrive.
    ticks: Vec<Duration>,
}

/// The shipped bandwidth window.
const WINDOW: Duration = Duration::from_millis(100);
const SLOT: Duration = Duration::from_millis(50);

impl Outcome {
    fn report(&self, name: &str) {
        let mut done: Vec<u128> = self
            .finished
            .iter()
            .flatten()
            .map(Duration::as_millis)
            .collect();
        done.sort();
        eprintln!(
            "{name}: {} of {} finished, ms: first {:?} median {:?} last {:?}; MB per {SLOT:?}: {:?}",
            done.len(),
            self.finished.len(),
            done.first(),
            done.get(done.len() / 2),
            done.last(),
            self.arrived
                .iter()
                .take(40)
                .map(|b| (b / 100_000) as f32 / 10.0)
                .collect::<Vec<_>>()
        );
    }

    /// That the clients `setup` sent everything to were, as fast as its limit
    /// allows and no faster.
    fn check(&self, name: &str, setup: &Setup) {
        self.report(name);
        let reading = setup.clients.len() - setup.stuck;
        let finished = self.finished.iter().flatten().count();
        assert_eq!(finished, reading, "{name}: some never finished");

        let sent: usize = setup.clients[setup.stuck..].iter().map(|(b, _)| b).sum();
        let ideal = Duration::from_secs_f64(sent as f64 / setup.rate as f64);
        let last = self.finished.iter().flatten().max().unwrap();
        // Twice as long, and a few windows, is for a busy machine, which a debug
        // build's QUIC is slow on. A stall is many times that.
        let late = ideal * 2 + 5 * WINDOW;
        assert!(*last < late, "{name}: {last:?}, not {ideal:?}");

        // Whenever it is asked, no more than the rate since the start, and the
        // window that may have been about to end then.
        let mut total = 0;
        for (slot, bytes) in self.arrived.iter().enumerate() {
            total += bytes;
            let since = SLOT * (slot as u32 + 1) + 2 * WINDOW;
            let most = setup.rate as f64 * since.as_secs_f64() * 1.03;
            assert!(
                total as f64 <= most,
                "{name}: {total} bytes in the first {:?}, at {} a second",
                SLOT * (slot as u32 + 1),
                setup.rate
            );
        }
    }

    /// The least any client had when the first finished, of what that one had.
    fn fairness(&self) -> f64 {
        let most = *self.at_first.iter().max().unwrap();
        *self.at_first.iter().min().unwrap() as f64 / most as f64
    }
}

fn identity() -> (rustls::ServerConfig, Arc<rustls::ClientConfig>) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let identity = wtransport::Identity::self_signed(["localhost"]).unwrap();
    let chain: Vec<_> = (identity.certificate_chain().as_slice().iter())
        .map(|c| rustls::pki_types::CertificateDer::from(c.der().to_vec()))
        .collect();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain[0].clone()).unwrap();
    let key = identity.private_key().secret_der().to_vec().into();
    let server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, rustls::pki_types::PrivateKeyDer::Pkcs8(key))
        .unwrap();
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (server, Arc::new(client))
}

fn runtime() -> tokio::runtime::Runtime {
    (tokio::runtime::Builder::new_current_thread().enable_all())
        .build()
        .unwrap()
}

/// Sends updates, each starting with when it was sent.
async fn tick(mut stream: impl tokio::io::AsyncWrite + Unpin, bytes: usize, epoch: Instant) {
    for _ in 0..bytes / TICK {
        let mut update = [0; TICK];
        update[..8].copy_from_slice(&(epoch.elapsed().as_micros() as u64).to_le_bytes());
        if stream.write_all(&update).await.is_err() || stream.flush().await.is_err() {
            return;
        }
        tokio::time::sleep(TICK_EVERY).await;
    }
    std::future::pending::<()>().await
}

async fn send(mut stream: impl tokio::io::AsyncWrite + Unpin, bytes: usize) {
    let unit = vec![7u8; UNIT];
    let mut left = bytes;
    while left > 0 {
        let n = left.min(UNIT);
        if stream.write_all(&unit[..n]).await.is_err() || stream.flush().await.is_err() {
            return;
        }
        left -= n;
    }
    // Held open, as a game's is.
    std::future::pending::<()>().await
}

fn establish(conn: &Conn<ArcGoalkeeper>) {
    conn.set_base(Priority::User(UserPriority::L0));
}

fn download(setup: &Setup) -> Outcome {
    let _serial = serial();
    let owner = OwnedGoalkeeper::new();
    let gk = owner.handle();
    gk.set_bandwidth_limits(setup.rate, 4_000_000_000);
    gk.set_address_bandwidth_limits(setup.address.0, setup.address.1);
    gk.set_handshake_capacity(4096, 4096);
    gk.set_handshake_share(4096, 4096);
    gk.set_connections_per_active(1 << 20, 1 << 20);
    gk.set_total_connection_limits(1 << 20, 1 << 20);

    let runtime = runtime();
    let (server_tls, client_tls) = identity();
    let mss = setup.mss;
    // Everybody connected before anything is sent.
    let all = setup.clients.len();
    let ready = Arc::new(tokio::sync::Barrier::new(all + 1));
    let started = Arc::new(Mutex::new(Instant::now()));
    let (stop, mut stopped) = tokio::sync::watch::channel(false);
    let sizes: Arc<Mutex<Vec<(IpAddr, usize)>>> = Arc::new(Mutex::new(
        setup.clients.iter().map(|(b, ip)| (*ip, *b)).collect(),
    ));
    // What is for a client from `ip`, and when.
    let stagger = setup.stagger;
    let (ticking, epoch) = (setup.ticking, *EPOCH);
    let ticks = move |bytes: usize| ticking && bytes <= TICKS;
    let size = move |ip: IpAddr| {
        let mut sizes = sizes.lock().unwrap();
        let at = sizes.iter().position(|(at, _)| *at == ip).unwrap();
        (sizes.remove(at).1, stagger * sizes.len() as u32)
    };

    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let address = SocketAddr::from(([127, 0, 0, 1], port));

    let clients = {
        let (setup, started, ready) = (setup.clone(), started.clone(), ready.clone());
        std::thread::spawn(move || clients(setup, address, client_tls, mss, started, ready, stop))
    };

    let driven = gk.clone();
    runtime.block_on(driven.run_until(async move {
        let mut server = None;
        match setup.kind {
            Kind::Tls => {
                let socket = TcpSocket::new_v4().unwrap();
                if let Some(mss) = mss {
                    socket2::SockRef::from(&socket).set_mss(mss).unwrap();
                }
                socket.set_reuseaddr(true).unwrap();
                socket.bind(address).unwrap();
                let listener: TcpListener = socket.listen(1024).unwrap();
                let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
                let spawner = gk.clone();
                gk.spawn(Priority::Accept, async move {
                    loop {
                        let (stream, peer) = listener.accept().await.unwrap();
                        let permit = spawner.connection_permit(peer.ip(), "downloads").unwrap();
                        let (conn, killed) = Conn::new(peer, permit);
                        establish(&conn);
                        let (acceptor, ready) = (acceptor.clone(), ready.clone());
                        let (bytes, after) = size(peer.ip());
                        let priority = Priority::User(UserPriority::L0);
                        let serve = async move {
                            let io = ConnIo::new(stream, conn, killed);
                            let stream = acceptor.accept(io).await.unwrap();
                            ready.wait().await;
                            tokio::time::sleep(after).await;
                            if ticks(bytes) {
                                tick(stream, bytes, epoch).await
                            } else {
                                send(stream, bytes).await
                            }
                        };
                        spawner.spawn(priority, serve).detach();
                    }
                })
                .detach();
            }
            Kind::WebTransport => {
                let socket = std::net::UdpSocket::bind(address).unwrap();
                let tls = goalkeeper::http::tls::TlsConfig::new(Arc::new(server_tls));
                let size = Arc::new(size);
                let serve = gk.serve_web_transport(socket, tls, move |session: Session<_>| {
                    let (size, ready) = (size.clone(), ready.clone());
                    async move {
                        establish(session.conn());
                        let (bytes, after) = size(session.conn().ip());
                        let connection = session.accept().await.unwrap();
                        let stream = connection.open_uni().await.unwrap();
                        ready.wait().await;
                        tokio::time::sleep(after).await;
                        if ticks(bytes) {
                            tick(stream, bytes, epoch).await
                        } else {
                            send(stream, bytes).await
                        }
                    }
                });
                server = Some(serve.spawn().unwrap());
            }
        }
        let _ = stopped.wait_for(|stop| *stop).await;
        drop(server);
    }));
    clients.join().unwrap()
}

fn clients(
    setup: Setup,
    address: SocketAddr,
    tls: Arc<rustls::ClientConfig>,
    mss: Option<u32>,
    started: Arc<Mutex<Instant>>,
    ready: Arc<tokio::sync::Barrier>,
    stop: tokio::sync::watch::Sender<bool>,
) -> Outcome {
    let all = setup.clients.len();
    let slots = (setup.limit.as_millis() / SLOT.as_millis()) as usize + 1;
    let arrived: Arc<Vec<AtomicU64>> = Arc::new((0..slots).map(|_| AtomicU64::new(0)).collect());
    let each: Arc<Vec<AtomicU64>> = Arc::new((0..all).map(|_| AtomicU64::new(0)).collect());
    let at_first = Arc::new(Mutex::new(Vec::new()));
    let ticks = Arc::new(Mutex::new(Vec::new()));
    let finished = runtime().block_on(async {
        // The listener may not be up yet.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut tasks = tokio::task::JoinSet::new();
        for (n, &(bytes, ip)) in setup.clients.iter().enumerate() {
            let (tls, arrived, each) = (tls.clone(), arrived.clone(), each.clone());
            let (started, at_first) = (started.clone(), at_first.clone());
            let (ticks, ticking) = (ticks.clone(), setup.ticking && n + 1 == all);
            let (kind, stuck) = (setup.kind, n < setup.stuck);
            tasks.spawn(async move {
                let mut stream: Box<dyn tokio::io::AsyncRead + Send + Unpin> = match kind {
                    Kind::Tls => {
                        let socket = TcpSocket::new_v4().unwrap();
                        if let Some(mss) = mss {
                            socket2::SockRef::from(&socket).set_mss(mss).unwrap();
                        }
                        socket.bind(SocketAddr::new(ip, 0)).unwrap();
                        let stream: TcpStream = socket.connect(address).await.unwrap();
                        let name = "localhost".try_into().unwrap();
                        let connector = tokio_rustls::TlsConnector::from(tls);
                        Box::new(connector.connect(name, stream).await.unwrap())
                    }
                    Kind::WebTransport => {
                        let config = (wtransport::ClientConfig::builder())
                            .with_bind_address(SocketAddr::new(ip, 0))
                            .with_no_cert_validation()
                            .build();
                        let endpoint = wtransport::Endpoint::client(config).unwrap();
                        let url = format!("https://{address}/");
                        let connection = endpoint.connect(url).await.unwrap();
                        let stream = connection.accept_uni().await.unwrap();
                        // Both live as long as the test.
                        std::mem::forget((endpoint, connection));
                        Box::new(stream)
                    }
                };
                let mut buffer = vec![0u8; 64 * 1024];
                let mut got = 0;
                while ticking && got < bytes {
                    stream.read_exact(&mut buffer[..TICK]).await.unwrap();
                    let sent = u64::from_le_bytes(buffer[..8].try_into().unwrap());
                    let took = EPOCH.elapsed() - Duration::from_micros(sent);
                    ticks.lock().unwrap().push(took);
                    got += TICK;
                }
                while got < bytes {
                    if stuck {
                        std::future::pending::<()>().await;
                    }
                    let read = stream.read(&mut buffer).await.unwrap();
                    if read == 0 {
                        break;
                    }
                    got += read;
                    let since = started.lock().unwrap().elapsed();
                    let slot = (since.as_millis() / SLOT.as_millis()) as usize;
                    if let Some(slot) = arrived.get(slot) {
                        slot.fetch_add(read as u64, Ordering::Relaxed);
                    }
                    each[n].fetch_add(read as u64, Ordering::Relaxed);
                }
                let since = started.lock().unwrap().elapsed();
                let mut at_first = at_first.lock().unwrap();
                if at_first.is_empty() {
                    *at_first = (each.iter().map(|b| b.load(Ordering::Relaxed))).collect();
                }
                (n, since)
            });
        }
        // WebTransport's streams open only once written to, so its clients are
        // not waited for, only its sessions: what `ready` counts.
        let _ = tokio::time::timeout(Duration::from_secs(15), ready.wait())
            .await
            .expect("not everybody connected");
        *started.lock().unwrap() = Instant::now();
        let mut finished = vec![None; all];
        let deadline = tokio::time::Instant::now() + setup.limit;
        for _ in setup.stuck..all {
            match tokio::time::timeout_at(deadline, tasks.join_next()).await {
                Ok(Some(done)) => {
                    let (n, at) = done.unwrap();
                    finished[n] = Some(at);
                }
                _ => break,
            }
        }
        finished
    });
    let _ = stop.send(true);
    let at_first = at_first.lock().unwrap().clone();
    let ticks = ticks.lock().unwrap().clone();
    Outcome {
        ticks,
        finished,
        arrived: arrived.iter().map(|b| b.load(Ordering::Relaxed)).collect(),
        at_first,
    }
}

const KINDS: [(Kind, &str); 2] = [(Kind::Tls, "tls"), (Kind::WebTransport, "web_transport")];

/// Everybody at once, at the shipped limit.
#[test]
fn everybody_is_sent_their_world() {
    for (kind, name) in KINDS {
        let setup = Setup::new(kind, 20, 3_000_000);
        download(&setup).check(name, &setup);
    }
}

/// Much the same progress for each, rather than one after another.
#[test]
fn downloads_share_evenly() {
    for (kind, name) in KINDS {
        // Enough that the first window, which is whoever's comes first, is
        // little of it.
        let mut setup = Setup::new(kind, 10, 12_000_000);
        setup.rate = 60_000_000;
        let outcome = download(&setup);
        outcome.check(name, &setup);
        let fairness = outcome.fairness();
        eprintln!("{name}: the least had {fairness} of the most");
        assert!(fairness > 0.5, "{name}: the least had {fairness}");
    }
}

#[test]
fn a_hundred_are_sent_their_world() {
    for (kind, name) in KINDS {
        let setup = Setup::new(kind, 100, 1_000_000);
        download(&setup).check(name, &setup);
    }
}

/// A connection that starts sending in a window others have spent is sent on
/// its way in the next, rather than having been told to crawl.
#[test]
fn starting_in_a_spent_window_is_not_a_stall() {
    for (kind, name) in KINDS {
        let mut setup = Setup::new(kind, 20, 3_000_000);
        setup.stagger = Duration::from_millis(10);
        // So that a crawl, however brief, is seconds.
        setup.mss = None;
        download(&setup).check(name, &setup);
    }
}

/// All behind one address, whose allowance covers it: the same.
#[test]
fn sharing_an_address_changes_nothing_within_its_burst() {
    for (kind, name) in KINDS {
        let mut setup = Setup::new(kind, 20, 2_000_000);
        for (_, ip) in &mut setup.clients {
            *ip = IpAddr::from([127, 0, 0, 1]);
        }
        download(&setup).check(name, &setup);
    }
}

/// Clients that read nothing are sent what the network holds for them, and hold
/// up nobody else.
#[test]
fn a_stuck_reader_holds_up_nobody() {
    for (kind, name) in KINDS {
        let mut setup = Setup::new(kind, 20, 5_000_000);
        setup.stuck = 10;
        let outcome = download(&setup);
        outcome.check(name, &setup);
    }
}

/// Those already playing are sent their updates meanwhile, at the worst when
/// the next window starts.
#[test]
fn updates_go_out_among_downloads() {
    for (kind, name) in KINDS {
        let mut setup = Setup::new(kind, 21, 3_000_000);
        setup.ticking = true;
        setup.clients[20].0 = TICKS;
        let outcome = download(&setup);
        outcome.report(name);
        eprintln!("{name}: updates took {:?}", outcome.ticks);
        let worst = outcome.ticks.iter().max().unwrap();
        assert!(*worst < 2 * WINDOW, "{name}: an update took {worst:?}");
    }
}
