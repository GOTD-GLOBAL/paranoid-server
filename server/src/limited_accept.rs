//! Bounded sockets: how many the server holds, how many one address may
//! hold, and how long one lives.
//!
//! A socket *retires* when it is `lifetime` old (120 seconds in production):
//! it takes no further request. A request that is being served at that
//! moment, a long poll that waits included, is answered in full with
//! `Connection: close`, and a socket that is idle is closed. Whatever
//! happens on it, a socket is cut `GRACE` after it retired, which is longer
//! than the server gives any request.
//!
//! There is no queue of waiting permits: a connection beyond a limit is
//! closed at once, before its TLS handshake.
use axum::http::{header::CONNECTION, HeaderValue, Request, Response};
use axum_server::accept::Accept;
use http_body::Body as HttpBody;
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::IpAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

/// Sockets the server holds at a time, handshakes included. A phone holds
/// two or three while its app is open.
pub const SOCKETS: usize = 4096;
/// Sockets one address may hold: an eighth of the server, so that one
/// address cannot take every permit, and enough for the phones of a large
/// household or office behind one address.
pub const SOCKETS_PER_ADDRESS: usize = 512;
/// How long after it retired a socket is cut. The longest request the
/// server serves has 60 seconds (`self_service_http::routes`).
pub const GRACE: Duration = Duration::from_secs(75);

#[derive(Clone)]
pub struct LimitedAccept<A> {
    inner: A,
    permits: Arc<Semaphore>,
    addresses: Arc<Mutex<HashMap<IpAddr, usize>>>,
    per_address: usize,
    lifetime: Duration,
}
impl<A> LimitedAccept<A> {
    /// The production limits, with sockets that retire after `lifetime`.
    pub fn new(inner: A, lifetime: Duration) -> Self {
        Self::with_limits(inner, lifetime, SOCKETS, SOCKETS_PER_ADDRESS)
    }

    /// At most `sockets` concurrent sockets, `per_address` of them from one
    /// address, each retired after `lifetime`.
    pub fn with_limits(inner: A, lifetime: Duration, sockets: usize, per_address: usize) -> Self {
        Self {
            inner,
            permits: Arc::new(Semaphore::new(sockets)),
            addresses: Arc::new(Mutex::new(HashMap::new())),
            per_address,
            lifetime,
        }
    }
}

/// One address's place among the sockets, given back when the socket goes.
struct Place {
    addresses: Arc<Mutex<HashMap<IpAddr, usize>>>,
    address: IpAddr,
}
impl Place {
    fn take(
        addresses: &Arc<Mutex<HashMap<IpAddr, usize>>>,
        address: IpAddr,
        limit: usize,
    ) -> Option<Self> {
        let mut held = addresses.lock().ok()?;
        let count = held.entry(address).or_insert(0);
        if *count >= limit {
            return None;
        }
        *count += 1;
        Some(Self {
            addresses: addresses.clone(),
            address,
        })
    }
}
impl Drop for Place {
    fn drop(&mut self) {
        if let Ok(mut held) = self.addresses.lock() {
            if let Some(count) = held.get_mut(&self.address) {
                *count -= 1;
                if *count == 0 {
                    held.remove(&self.address);
                }
            }
        }
    }
}

/// What a socket and the service on it share: when it retires and how many
/// requests are being served on it (their response bodies included).
struct Shared {
    retires: Instant,
    busy: AtomicUsize,
}
impl Shared {
    fn retired(&self) -> bool {
        Instant::now() >= self.retires
    }
}

/// One request being served; ends when its response body is dropped, or
/// with the request when it never got a response.
struct Busy(Arc<Shared>);
impl Busy {
    fn new(shared: &Arc<Shared>) -> Self {
        shared.busy.fetch_add(1, Ordering::SeqCst);
        Self(shared.clone())
    }
}
impl Drop for Busy {
    fn drop(&mut self) {
        self.0.busy.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct LimitedStream<I> {
    inner: I,
    _permit: OwnedSemaphorePermit,
    _place: Place,
    shared: Arc<Shared>,
    /// Fires when the socket retires, so that an idle one is closed then.
    retire: Pin<Box<tokio::time::Sleep>>,
    /// Fires when the socket is cut.
    deadline: Pin<Box<tokio::time::Sleep>>,
    /// Bytes of a response are on their way out.
    writing: bool,
    /// The socket was closed as idle: every later read says so again.
    closed: bool,
}

impl<I> LimitedStream<I> {
    fn cut(&mut self, cx: &mut Context<'_>) -> Option<io::Error> {
        self.deadline
            .as_mut()
            .poll(cx)
            .is_ready()
            .then(|| io::Error::new(io::ErrorKind::TimedOut, "connection lifetime"))
    }
}

impl<A, S> Accept<TcpStream, S> for LimitedAccept<A>
where
    A: Accept<TcpStream, S> + Clone + Send + 'static,
    A::Future: Send,
    A::Stream: Send + 'static,
    A::Service: Send + 'static,
    S: Send + 'static,
{
    type Stream = LimitedStream<A::Stream>;
    type Service = Retiring<A::Service>;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;
    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let permit = self.permits.clone().try_acquire_owned();
        let peer = stream.peer_addr().ok().map(|peer| peer.ip().to_canonical());
        let place = peer.map(|address| Place::take(&self.addresses, address, self.per_address));
        let inner = self.inner.clone();
        let lifetime = self.lifetime;
        Box::pin(async move {
            let permit = permit.map_err(|_| io::Error::other("connection limit"))?;
            let address = peer.ok_or_else(|| io::Error::other("no peer address"))?;
            let place = place
                .flatten()
                .ok_or_else(|| io::Error::other("address connection limit"))?;
            let (inner, service) =
                tokio::time::timeout(Duration::from_secs(8), inner.accept(stream, service))
                    .await
                    .map_err(|_| io::Error::other("handshake timeout"))??;
            let retires = Instant::now() + lifetime;
            let shared = Arc::new(Shared {
                retires,
                busy: AtomicUsize::new(0),
            });
            Ok((
                LimitedStream {
                    inner,
                    _permit: permit,
                    _place: place,
                    shared: shared.clone(),
                    retire: Box::pin(tokio::time::sleep_until(retires)),
                    deadline: Box::pin(tokio::time::sleep_until(retires + GRACE)),
                    writing: false,
                    closed: false,
                },
                Retiring {
                    inner: service,
                    shared,
                    address,
                },
            ))
        })
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for LimitedStream<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(cut) = self.cut(cx) {
            return Poll::Ready(Err(cut));
        }
        if self.closed {
            return Poll::Ready(Ok(()));
        }
        // Polled also before it fires: that is what wakes an idle socket
        // when it retires.
        if self.retire.as_mut().poll(cx).is_ready()
            && !self.writing
            && self.shared.busy.load(Ordering::SeqCst) == 0
        {
            // Retired with no request on it: the end of the stream, which
            // closes an idle HTTP connection in order.
            self.closed = true;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl<I: AsyncWrite + Unpin> AsyncWrite for LimitedStream<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(cut) = self.cut(cx) {
            return Poll::Ready(Err(cut));
        }
        // Written bytes count as on their way until a flush completes.
        self.writing = true;
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(cut) = self.cut(cx) {
            return Poll::Ready(Err(cut));
        }
        let flushed = Pin::new(&mut self.inner).poll_flush(cx);
        if matches!(flushed, Poll::Ready(Ok(()))) {
            self.writing = false;
        }
        flushed
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(cut) = self.cut(cx) {
            return Poll::Ready(Err(cut));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The service of one socket: a response that is ready after the socket
/// retired says `Connection: close`, so the connection ends with it instead
/// of being cut under the next request.
#[derive(Clone)]
pub struct Retiring<S> {
    inner: S,
    shared: Arc<Shared>,
    /// Where the socket came from, told to every request on it
    /// (`ingress::Client`).
    address: IpAddr,
}

impl<S, Q, B> tower_service::Service<Request<Q>> for Retiring<S>
where
    S: tower_service::Service<Request<Q>, Response = Response<B>>,
    S::Future: Send + 'static,
{
    type Response = Response<Served<B>>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<Q>) -> Self::Future {
        request
            .extensions_mut()
            .insert(crate::ingress::Client(self.address));
        let busy = Busy::new(&self.shared);
        let shared = self.shared.clone();
        let response = self.inner.call(request);
        Box::pin(async move {
            let mut response = response.await?;
            if shared.retired() {
                response
                    .headers_mut()
                    .insert(CONNECTION, HeaderValue::from_static("close"));
            }
            Ok(response.map(|inner| Served { inner, _busy: busy }))
        })
    }
}

/// A response body that keeps its socket busy until it is dropped.
pub struct Served<B> {
    inner: B,
    _busy: Busy,
}

impl<B: HttpBody + Unpin> HttpBody for Served<B> {
    type Data = B::Data;
    type Error = B::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}
