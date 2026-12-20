//! A paced download over a path with a real round trip: loopback, delayed by
//! `netem` in a network namespace of the test's own.
//!
//! Loopback alone has no round trip to speak of, so it cannot show a mistake
//! that only a long path does, such as counting what is in flight as backlog
//! (which held a peer 100ms away to half its rate). The simulation in
//! `src/conn/sim.rs` models that; this checks the model against Linux.
//!
//! Ignored, since it needs unprivileged user namespaces and `tc`:
//!
//! ```text
//! cargo test --test netem -- --ignored
//! ```
//!
//! It runs itself again under `unshare -rn`, where it is root of a network of
//! its own, and shapes that network's loopback.

#![cfg(target_os = "linux")]

use goalkeeper::conn::{Conn, ConnIo};
use goalkeeper::{OwnedGoalkeeper, ProvideGoalkeeper};
use std::io::Read;
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

/// Each way, so a round trip of 100ms.
const DELAY: &str = "50ms";
/// The egress limit, in bytes a second: low enough that slow start is over
/// well before half of [`BYTES`] has gone.
const RATE: u64 = 5_000_000;
const BYTES: usize = 12_000_000;
/// What an application hands a stream at once.
const UNIT: usize = 32 * 1024;
/// Set in the copy of this test running in its own namespace.
const INSIDE: &str = "GOALKEEPER_NETEM";

fn sh(program: &str, args: &[&str]) {
    // `tc` lives in `sbin`, which an unprivileged `PATH` often lacks.
    let found = ["/usr/sbin/", "/sbin/", ""]
        .iter()
        .map(|dir| format!("{dir}{program}"))
        .find(|path| !path.contains('/') || std::path::Path::new(path).exists())
        .unwrap();
    let status = Command::new(&found).args(args).status();
    assert!(
        status.as_ref().is_ok_and(|status| status.success()),
        "{found} {args:?}: {status:?}"
    );
}

#[test]
#[ignore = "needs user namespaces and tc: cargo test --test netem -- --ignored"]
fn a_long_path_is_paced_at_the_rate() {
    if std::env::var_os(INSIDE).is_none() {
        let status = Command::new("unshare")
            .arg("-rn")
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a_long_path_is_paced_at_the_rate",
                "--ignored",
                "--nocapture",
            ])
            .env(INSIDE, "1")
            .status()
            .expect("unshare");
        assert!(status.success(), "in its own namespace: {status}");
        return;
    }
    sh("ip", &["link", "set", "lo", "up"]);
    sh(
        "tc",
        &["qdisc", "add", "dev", "lo", "root", "netem", "delay", DELAY],
    );

    let owner = OwnedGoalkeeper::new();
    let gk = owner.handle();
    gk.set_bandwidth_limits(RATE, 4_000_000_000);
    // Past anything sent, so that the level's ration is what is in question.
    gk.set_address_bandwidth_limits(u32::MAX, u32::MAX);
    // The whole of it, floor included, since nobody worse is about; see
    // `a_lone_level_is_paced_to_the_whole_budget`.
    let aimed = RATE as f64;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    // The second half of it, after slow start: when it began, and ended.
    let client = std::thread::spawn(move || {
        let mut stream = std::net::TcpStream::connect(address).unwrap();
        let mut buf = vec![0; 64 * 1024];
        let (mut read, mut half) = (0, None);
        while read < BYTES {
            let n = stream.read(&mut buf).unwrap();
            assert!(n > 0, "closed at {read}");
            read += n;
            if half.is_none() && read >= BYTES / 2 {
                half = Some((Instant::now(), read));
            }
        }
        let (at, from) = half.unwrap();
        (read - from, at.elapsed())
    });

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let driven = gk.clone();
    runtime.block_on(driven.run_until(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let (stream, peer) = listener.accept().await.unwrap();
        let permit = gk.connection_permit(peer.ip(), "netem").unwrap();
        let (conn, killed) = Conn::new(peer, permit);
        let mut io = ConnIo::new(stream, conn, killed);
        let unit = vec![7u8; UNIT];
        let mut left = BYTES;
        while left > 0 {
            let n = left.min(UNIT);
            io.write_all(&unit[..n]).await.unwrap();
            left -= n;
        }
        io.flush().await.unwrap();
        // Until it is all read, or the kernel would be left holding it.
        tokio::time::sleep(Duration::from_secs(1)).await;
    }));

    let (bytes, took) = client.join().unwrap();
    let rate = bytes as f64 / took.as_secs_f64();
    eprintln!("{rate:.0} bytes a second over the second half, aimed at {aimed:.0}");
    assert!(
        rate >= 0.85 * aimed,
        "held back: {rate:.0}, aimed at {aimed:.0}"
    );
    assert!(
        rate <= 1.1 * RATE as f64,
        "over the limit: {rate:.0} of {RATE}"
    );
}
