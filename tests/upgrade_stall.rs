//! An HTTP/1 WebSocket upgrade whose peer will not take the `101`.
//!
//! hyper hands an upgraded connection over only once the `101 Switching
//! Protocols` has been flushed, so a peer that stops reading holds the upgrade
//! — and the application's callback, unrun — for as long as TCP lets it, which
//! with zero-window probes answered is forever. `on_upgrade` bounds that with a
//! handshake deadline, abandons the callback and kills the connection.
//!
//! The kill only lands because hyper is still polling the connection's read
//! side (for an early EOF) while its flush is stuck, and `ConnIo` checks for a
//! kill on read. That is what the first test is for: if hyper stopped reading
//! in that state, the callback would be dropped but the connection would stay
//! open, and the permit with it.
//!
//! The `101` is padded with headers to well past what loopback buffers hold,
//! which stalls the flush deterministically against a client that never reads.

#![cfg(feature = "web_socket")]

use axum::http::HeaderValue;
use goalkeeper::executor::priority::{Priority, UserPriority};
use goalkeeper::http::ServeHttp;
use goalkeeper::http::web_socket::WebSocketUpgrade;
use goalkeeper::{ArcGoalkeeper, OwnedGoalkeeper};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};

/// Short, so the test is quick; `HANDSHAKE_TIMEOUT` itself is 20s.
const DEADLINE: Duration = Duration::from_millis(500);

/// How long after the deadline the connection has to be gone by.
const GRACE: Duration = Duration::from_secs(5);

/// Padding on the stalled `101`: far more than a loopback send buffer and a
/// small receive buffer hold between them.
const PAD_HEADERS: usize = 256;
const PAD_LEN: usize = 64 * 1024;

const HANDSHAKE: &str = "Host: stall\r\n\
     Connection: Upgrade\r\n\
     Upgrade: websocket\r\n\
     Sec-WebSocket-Version: 13\r\n\
     Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";

fn app(ran: Arc<AtomicBool>) -> axum::Router {
    use axum::routing::any;

    async fn upgrade(
        upgrade: WebSocketUpgrade<ArcGoalkeeper>,
        axum::Extension(ran): axum::Extension<Arc<AtomicBool>>,
        pad: bool,
    ) -> axum::response::Response {
        let mut response = upgrade.handshake_timeout(DEADLINE).on_upgrade(
            Priority::User(UserPriority::L1),
            move |mut socket| async move {
                ran.store(true, Ordering::SeqCst);
                while let Some(Ok(message)) = socket.recv().await {
                    if message.is_close() {
                        break;
                    }
                }
            },
        );
        if pad {
            let value = HeaderValue::from_str(&"a".repeat(PAD_LEN)).unwrap();
            for i in 0..PAD_HEADERS {
                response.headers_mut().append(
                    axum::http::HeaderName::try_from(format!("x-pad-{i}")).unwrap(),
                    value.clone(),
                );
            }
        }
        response
    }

    async fn stall(
        u: WebSocketUpgrade<ArcGoalkeeper>,
        e: axum::Extension<Arc<AtomicBool>>,
    ) -> axum::response::Response {
        upgrade(u, e, true).await
    }

    async fn ws(
        u: WebSocketUpgrade<ArcGoalkeeper>,
        e: axum::Extension<Arc<AtomicBool>>,
    ) -> axum::response::Response {
        upgrade(u, e, false).await
    }

    axum::Router::new()
        .route("/stall", any(stall))
        .route("/ws", any(ws))
        .layer(axum::Extension(ran))
}

fn generous(gk: &ArcGoalkeeper) {
    const PLENTY: u32 = 1_000_000_000;
    gk.set_connections_per_active(PLENTY, PLENTY);
    gk.set_total_connection_limits(PLENTY, PLENTY);
    gk.set_address_bandwidth_limits(PLENTY, PLENTY);
    gk.set_bandwidth_limits(u64::from(PLENTY), u64::from(PLENTY));
}

fn run(test: impl AsyncFnOnce(ArcGoalkeeper, std::net::SocketAddr, Arc<AtomicBool>)) {
    let owner = OwnedGoalkeeper::new();
    let gk = owner.handle();
    let driven = gk.clone();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(driven.run_until(async move {
            generous(&gk);
            let ran = Arc::new(AtomicBool::new(false));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let _server = gk.serve_http(listener, app(Arc::clone(&ran))).spawn();
            test(gk, addr, ran).await;
        }));
}

/// Polls `condition` until it holds or `within` passes.
async fn eventually(within: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let until = Instant::now() + within;
    while Instant::now() < until {
        if condition() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    condition()
}

#[test]
fn a_stalled_upgrade_is_abandoned_and_its_connection_killed() {
    run(async |gk, addr, ran| {
        let socket = TcpSocket::new_v4().unwrap();
        // As small as the kernel allows, so the padded `101` cannot fit.
        socket.set_recv_buffer_size(1).unwrap();
        let mut stream = socket.connect(addr).await.unwrap();
        stream
            .write_all(format!("GET /stall HTTP/1.1\r\n{HANDSHAKE}").as_bytes())
            .await
            .unwrap();

        // Still open just short of the deadline, so what closes it below is the
        // deadline and not something else going wrong with the answer.
        tokio::time::sleep(DEADLINE * 4 / 5).await;
        assert_eq!(
            gk.total_connections(),
            1,
            "the connection should be open and stalled"
        );
        assert!(
            !ran.load(Ordering::SeqCst),
            "the callback must not have run"
        );
        assert!(
            eventually(DEADLINE + GRACE, || gk.total_connections() == 0).await,
            "the connection should be killed after the deadline, with the client never reading"
        );
        assert!(!ran.load(Ordering::SeqCst), "the callback must never run");

        // And the client sees it end, once it does read.
        let mut buffer = vec![0u8; 64 * 1024];
        let ended = tokio::time::timeout(GRACE, async {
            loop {
                match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
        assert!(ended.is_ok(), "the client should see the connection end");
        assert!(!ran.load(Ordering::SeqCst), "the callback must never run");
    });
}

#[test]
fn a_completed_upgrade_outlives_the_deadline() {
    run(async |gk, addr, ran| {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(format!("GET /ws HTTP/1.1\r\n{HANDSHAKE}").as_bytes())
            .await
            .unwrap();
        let mut buffer = [0u8; 1024];
        let n = stream.read(&mut buffer).await.unwrap();
        assert!(
            buffer[..n].starts_with(b"HTTP/1.1 101"),
            "expected a 101, got {:?}",
            String::from_utf8_lossy(&buffer[..n])
        );
        assert!(
            eventually(GRACE, || ran.load(Ordering::SeqCst)).await,
            "the callback should run"
        );

        // Well past the deadline, the socket is the application's and stays.
        tokio::time::sleep(DEADLINE * 3).await;
        assert_eq!(
            gk.total_connections(),
            1,
            "a live socket must not be killed"
        );
    });
}
