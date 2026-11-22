//! A WebSocket extractor that keeps its connection's scheduling honest.
//!
//! [`WebSocketUpgrade::on_upgrade`] joins the socket task to the connection's
//! [`SharedPriority`][crate::executor::priority::SharedPriority] and hands back
//! a [`GovernedSocket`], whose boost lifts the whole connection for as long as
//! it is held. Over HTTP/2 the socket is a stream inside a longer-lived
//! connection (RFC 8441), so hyper's driver must be raised with it.

use crate::conn::Conn;
use crate::executor::priority::Priority;
use crate::resource::ip_limiter::ActiveSession;
use crate::{ProvideGoalkeeper, SystemGoalkeeper};
use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use log::warn;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

pub use axum_tws::{CloseCode, Limits, Message, WebSocket, WebSocketError};

/// An offered WebSocket upgrade, with the connection it arrived on.
pub struct WebSocketUpgrade<P: ProvideGoalkeeper = SystemGoalkeeper> {
    inner: axum_tws::WebSocketUpgrade,
    conn: Conn<P>,
    /// Over HTTP/1, how long the handshake may take; `None` over HTTP/2, where
    /// it cannot stall. See [`HANDSHAKE_TIMEOUT`].
    handshake_timeout: Option<Duration>,
}

/// Why an upgrade could not be extracted.
pub enum UpgradeError {
    /// The request was not a WebSocket upgrade.
    NotAnUpgrade(WebSocketError),
    /// The request did not arrive through [`crate::http`], so there is no
    /// connection to attach the socket to.
    NoConnection,
}

impl IntoResponse for UpgradeError {
    fn into_response(self) -> Response {
        match self {
            Self::NotAnUpgrade(rejection) => rejection.into_response(),
            Self::NoConnection => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "not served by goalkeeper",
            )
                .into_response(),
        }
    }
}

impl<S: Send + Sync, P: ProvideGoalkeeper> FromRequestParts<S> for WebSocketUpgrade<P> {
    type Rejection = UpgradeError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        // Taken before the upgrade, which consumes the parts' extensions in
        // some axum versions.
        let conn = parts
            .extensions
            .get::<Conn<P>>()
            .cloned()
            .ok_or(UpgradeError::NoConnection)?;
        // Read before the upgrade too, for the same reason.
        let handshake_timeout =
            (parts.version <= axum::http::Version::HTTP_11).then_some(HANDSHAKE_TIMEOUT);
        let inner = axum_tws::WebSocketUpgrade::from_request_parts(parts, state)
            .await
            .map_err(UpgradeError::NotAnUpgrade)?;
        Ok(Self {
            inner,
            conn,
            handshake_timeout,
        })
    }
}

impl<P: ProvideGoalkeeper> WebSocketUpgrade<P> {
    /// Bounds what a peer may send in one message.
    pub fn limits(mut self, limits: Limits) -> Self {
        self.inner = self.inner.limits(limits);
        self
    }

    /// Returns the connection this upgrade arrived on.
    pub fn conn(&self) -> &Conn<P> {
        &self.conn
    }

    /// Replaces [`HANDSHAKE_TIMEOUT`] for this upgrade. No effect over HTTP/2,
    /// which has no handshake to bound.
    pub fn handshake_timeout(mut self, timeout: Duration) -> Self {
        if self.handshake_timeout.is_some() {
            self.handshake_timeout = Some(timeout);
        }
        self
    }

    /// Completes the upgrade, running `callback` at `priority`.
    ///
    /// The socket task joins the connection's priority handle, so everything
    /// serving that connection is held at `priority` for as long as the
    /// [`GovernedSocket`] lives.
    ///
    /// Takes an [`ActiveSession`] for the peer's address, widening that
    /// address's bandwidth allowance. Taken at the upgrade rather than at
    /// accept, so an address cannot mint headroom with offers it never
    /// completes.
    pub fn on_upgrade<F, Fut>(self, priority: Priority, callback: F) -> Response
    where
        F: FnOnce(GovernedSocket<P>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let Self {
            inner,
            conn,
            handshake_timeout,
        } = self;
        let shared = conn.priority().clone();
        // `axum_tws` would otherwise `tokio::spawn` this, leaving the socket
        // the one task in the process outside the schedule.
        let executor =
            crate::http::PrioritisedExecutor::new(conn.provider().clone(), shared.clone());
        let started = Arc::new(AtomicBool::new(false));
        let deadline = handshake_timeout.map(|timeout| HandshakeDeadline {
            inner: executor.clone(),
            conn: conn.clone(),
            started: Arc::clone(&started),
            timeout,
        });
        let callback = move |socket| {
            // Before anything else, so the deadline never abandons a socket
            // the callback has been handed.
            started.store(true, Ordering::Relaxed);
            callback(GovernedSocket {
                socket,
                _boost: shared.boost(priority),
                _active: conn.provider().clone().active_session(conn.ip()),
                conn,
            })
        };
        match deadline {
            Some(deadline) => inner.on_upgrade_with(deadline, callback),
            None => inner.on_upgrade_with(executor, callback),
        }
    }
}

/// Longest an accepted HTTP/1 upgrade may take to become a socket.
///
/// An HTTP/1 upgrade completes only once the `101 Switching Protocols` is
/// flushed: hyper hands the connection over when both directions are closed,
/// and the read direction closes only after a successful flush. A peer that
/// stops reading with our send buffer full holds it there for as long as it
/// keeps answering the kernel's zero-window probes, which TCP allows
/// indefinitely, and the header timeout covers reading the request, not
/// writing the answer. Until then the callback is held unrun, and with it
/// whatever the application gave it to carry into the socket. Past this the
/// handshake is abandoned, which drops the callback, and the connection is
/// killed.
///
/// HTTP/2 has no such wait — hyper fulfils the upgrade as soon as the response
/// is queued with `send_response` — so it gets no deadline, and a kill there
/// would take every other stream on the connection with it.
///
/// Measured from when the handler hands over the upgrade, so it also covers
/// any middleware and the paced write of the `101`. Goalkeeper holds a
/// connection back rather than killing it when it is over its allowance, and
/// does not bound how long. Twenty seconds is when Firefox gives up on an
/// opening handshake (`network.websocket.timeout.open`), so a connection held
/// that long without its answer has, from at least that client, nobody left
/// waiting on it.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);

/// [`crate::http::PrioritisedExecutor`] with a deadline on the handshake half
/// of an upgrade task, and none on the socket it becomes.
///
/// `axum_tws` hands over one future for both halves, so the boundary between
/// them is the callback being called, which [`WebSocketUpgrade::on_upgrade`]
/// reports through `started`.
struct HandshakeDeadline<P: ProvideGoalkeeper> {
    inner: crate::http::PrioritisedExecutor<P>,
    conn: Conn<P>,
    started: Arc<AtomicBool>,
    timeout: Duration,
}

impl<P: ProvideGoalkeeper, F> hyper::rt::Executor<F> for HandshakeDeadline<P>
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, future: F) {
        let conn = self.conn.clone();
        let started = Arc::clone(&self.started);
        let timeout = self.timeout;
        hyper::rt::Executor::execute(&self.inner, async move {
            let mut future = std::pin::pin!(future);
            tokio::select! {
                () = &mut future => return,
                () = tokio::time::sleep(timeout) => {}
            }
            if started.load(Ordering::Relaxed) {
                // A socket by now: from here it is the application's, and
                // runs for as long as it likes.
                future.await;
            } else {
                // Dropping the future drops the unrun callback. The kill takes
                // effect on the connection's next read, which hyper is waiting
                // on (for an early EOF) while the flush is stuck; see
                // `tests/upgrade_stall.rs`.
                warn!("{}: upgrade handshake timed out", conn.ip());
                conn.kill();
            }
        });
    }
}

/// An upgraded WebSocket, governed for as long as it is held.
///
/// Used exactly like the [`WebSocket`] it derefs to. Dropping it returns the
/// connection to being a stranger and gives back the address's extra bandwidth
/// allowance, so hold it for the whole session.
pub struct GovernedSocket<P: ProvideGoalkeeper = SystemGoalkeeper> {
    socket: WebSocket,
    conn: Conn<P>,
    _boost: crate::executor::priority::Boost,
    _active: ActiveSession<P>,
}

impl<P: ProvideGoalkeeper> GovernedSocket<P> {
    /// Returns the connection this socket runs on, for re-levelling it as the
    /// peer becomes more or less established.
    pub fn conn(&self) -> &Conn<P> {
        &self.conn
    }

    /// The bare socket, giving up the boost and the active session.
    pub fn into_inner(self) -> WebSocket {
        self.socket
    }
}

impl<P: ProvideGoalkeeper> std::ops::Deref for GovernedSocket<P> {
    type Target = WebSocket;

    fn deref(&self) -> &Self::Target {
        &self.socket
    }
}

impl<P: ProvideGoalkeeper> std::ops::DerefMut for GovernedSocket<P> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.socket
    }
}

// `WebSocket` is driven through these as often as through its inherent methods,
// and `Deref` forwards only the latter.
impl<P: ProvideGoalkeeper> futures_core::Stream for GovernedSocket<P> {
    type Item = Result<Message, WebSocketError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.get_mut().socket).poll_next(cx)
    }
}

impl<P: ProvideGoalkeeper> futures_sink::Sink<Message> for GovernedSocket<P> {
    type Error = WebSocketError;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.get_mut().socket).poll_ready(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        Pin::new(&mut self.get_mut().socket).start_send(item)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.get_mut().socket).poll_close(cx)
    }
}
