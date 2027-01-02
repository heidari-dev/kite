//! One yamux tunnel to the relay, in which every local connection becomes a new stream. In proxy mode
//! they come to a local port; in TUN mode tun2proxy hands them over in memory. The relay speaks
//! SOCKS5 on each stream, so this side never parses it.

use crate::data::{Data, Way};
use kite_link::dot::{self, Question};
use kite_relay::steady::Wish;
use kite_relay::{net, Muxed};
use std::convert::Infallible;
use std::future::{poll_fn, Future};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::task::JoinSet;
use tokio::time::{Instant, Sleep};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

/// Most concurrent streams, with a phone that takes as many. The relay may keep a stream for a moment
/// after this side dropped it, hence the headroom.
pub const MAX_STREAMS: usize = kite_relay::MAX_STREAMS - HEADROOM;
const HEADROOM: usize = 32;

/// The cap until the phone says what it takes: older ones close the whole tunnel past 256.
const OLD_PHONE: usize = 256 - HEADROOM;

/// Copy buffer per direction per connection, and what an in-memory flow holds per direction.
const BUF: usize = 16 * 1024;

/// A local client must send its first bytes within this time, or it gives up its slot.
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a write may wait without moving once the target has ended.
const STUCK: Duration = Duration::from_secs(40);
/// How long the programs' connections get to end after the tunnel did.
const FAREWELL: Duration = Duration::from_millis(300);
/// What a program sent before it ended in order gets this long to reach the relay.
const LINGER: Duration = Duration::from_secs(5);

/// The relay closes a tunnel that carried no stream for 5 minutes (`kite_relay::Config`). An idle
/// proxy would end that way, so a stream is opened and dropped well before then.
const KEEPALIVE: Duration = Duration::from_secs(120);

/// How long a program may hold a connection to port 53 without a question.
const QUESTION_TIMEOUT: Duration = Duration::from_secs(30);

type OpenRequest = oneshot::Sender<yamux::Stream>;

/// Encrypted DNS: whether it is on, and why it does not answer if it does not. While it is on, every
/// flow to port 53 is answered by [`dot`] through the same tunnel, and none of them goes on as it is.
pub struct Dns {
    on: watch::Sender<bool>,
    /// With when it began.
    error: Mutex<Option<(String, Instant)>>,
    /// "Block Microsoft connections" is up: the names of its list do not exist, encrypted or not.
    refuses: AtomicBool,
}

impl Default for Dns {
    fn default() -> Self {
        Self {
            on: watch::channel(false).0,
            error: Mutex::default(),
            refuses: AtomicBool::new(false),
        }
    }
}

impl Dns {
    pub fn refuse_microsoft(&self, on: bool) {
        self.refuses.store(on, Ordering::Relaxed);
    }

    pub fn refuses(&self) -> bool {
        self.refuses.load(Ordering::Relaxed)
    }

    /// The answer to a lookup that does not go on.
    fn refusal(&self, message: &[u8]) -> Option<Vec<u8>> {
        if !self.refuses() || !crate::microsoft::refused(&dot::name(message)?) {
            return None;
        }
        dot::no_such_name(message)
    }

    pub fn set(&self, on: bool) {
        self.on.send_replace(on);
        self.say(None);
    }

    fn on(&self) -> bool {
        *self.on.borrow()
    }

    /// Completes once it is on.
    async fn turned_on(&self) {
        // The sender is in `self`, so this does not fail.
        let _ = self.on.subscribe().wait_for(|on| *on).await;
    }

    /// Why no server answers, while it is on and has been so for `lasting`.
    pub fn error(&self, lasting: Duration) -> Option<String> {
        let error = self.error.lock().unwrap_or_else(PoisonError::into_inner);
        let (why, since) = error.as_ref().filter(|_| self.on())?;
        (since.elapsed() >= lasting).then(|| why.clone())
    }

    fn say(&self, error: Option<String>) {
        let mut now = self.error.lock().unwrap_or_else(PoisonError::into_inner);
        let since = now.as_ref().map_or_else(Instant::now, |(_, since)| *since);
        *now = error.map(|why| (why, since));
    }
}

/// What the phone last said of its Internet on this tunnel, see `kite_relay::net`, and "Phone VPN only",
/// which the whole session has in common.
pub struct PhoneNet {
    facts: AtomicU8,
    /// "Phone VPN only" is on, and the user did not go on without the VPN.
    steady: watch::Sender<bool>,
    /// The phone of this session knows of it, and a VPN carried the session since.
    known: AtomicBool,
    seen: AtomicBool,
    /// The phone does not take that wish: its app is older than the option, or it cannot.
    refuses: AtomicBool,
    /// What the phone said last of its VPN, over a lost link too, and word of each change.
    last_vpn: AtomicU8,
    vpn_changed: Notify,
}

impl Default for PhoneNet {
    fn default() -> Self {
        Self {
            facts: AtomicU8::new(0),
            steady: watch::channel(false).0,
            known: AtomicBool::new(false),
            seen: AtomicBool::new(false),
            refuses: AtomicBool::new(false),
            last_vpn: AtomicU8::new(0),
            vpn_changed: Notify::new(),
        }
    }
}

impl PhoneNet {
    /// Set once the phone said something; one from before it never does.
    const TOLD: u8 = 0x80;

    /// `None` once nothing is known any more.
    pub fn hear(&self, facts: Option<u8>) {
        let refuses = self.refuses.load(Ordering::Relaxed);
        if facts.is_some_and(|f| f & net::VPN != 0) && *self.steady.borrow() && !refuses {
            self.seen.store(true, Ordering::Relaxed);
        }
        if let Some(facts) = facts {
            let vpn = facts & (net::VPN | net::HOLDS) | Self::TOLD;
            let last = self.last_vpn.swap(vpn, Ordering::Relaxed);
            if last != 0 && last != vpn {
                self.vpn_changed.notify_one();
            }
        }
        let facts = facts.map_or(0, |facts| facts | Self::TOLD);
        self.facts.store(facts, Ordering::Relaxed);
    }

    fn has(&self, fact: u8) -> bool {
        self.facts.load(Ordering::Relaxed) & fact != 0
    }

    pub fn told(&self) -> bool {
        self.has(Self::TOLD)
    }

    pub fn vpn(&self) -> bool {
        self.has(net::VPN)
    }

    pub fn no_internet(&self) -> bool {
        self.has(net::NO_INTERNET)
    }

    /// The phone's VPN is gone, and nothing goes out without it.
    pub fn holds(&self) -> bool {
        self.has(net::HOLDS)
    }

    /// That has lasted, so the user is asked.
    pub fn waits(&self) -> bool {
        self.has(net::WAITS)
    }

    pub fn set_steady(&self, on: bool) {
        self.steady.send_if_modified(|steady| {
            let news = *steady != on;
            if news {
                self.forget();
                // The phone says it again only when it changes.
                self.seen.store(on && self.vpn(), Ordering::Relaxed);
            }
            *steady = on;
            news
        });
    }

    /// For a connection that starts by itself. `before` ended with a lost link, or there is none and the phone
    /// remembers: this computer, or Kite on it, may have crashed.
    pub fn follow(&self, before: Option<&Self>) {
        self.known.store(true, Ordering::Relaxed);
        if before.is_some_and(|b| *b.steady.borrow() && b.seen.load(Ordering::Relaxed)) {
            self.seen.store(true, Ordering::Relaxed);
        }
    }

    /// The connection is over, and the next one starts from nothing.
    pub fn forget(&self) {
        self.known.store(false, Ordering::Relaxed);
        self.seen.store(false, Ordering::Relaxed);
    }

    /// The phone is too old for the option.
    pub fn cannot_hold(&self) -> bool {
        self.has(net::CANNOT_HOLD)
    }

    /// The option is on, and the phone's app does not know it.
    pub fn old_app(&self) -> bool {
        let refuses = self.refuses.load(Ordering::Relaxed);
        *self.steady.borrow() && refuses && !self.cannot_hold()
    }

    fn wish(&self) -> Wish {
        let is = |flag: &AtomicBool| flag.load(Ordering::Relaxed);
        match *self.steady.borrow() {
            false => Wish::Off,
            true if is(&self.seen) => Wish::AgainInVpn,
            true if is(&self.known) => Wish::Again,
            true => Wish::On,
        }
    }
}

/// Bytes carried since the session began, as seen at the streams to the relay; clients turn the
/// difference between two readings into a speed.
#[derive(Default)]
pub struct Bytes {
    /// From the computer to the phone.
    pub up: AtomicU64,
    /// From the phone to the computer.
    pub down: AtomicU64,
    /// Counts the same bytes over all sessions, and may slow them down.
    pub data: Arc<Data>,
}

/// Where local connections come from.
pub enum Source {
    /// Programs that connect to this port.
    Port(TcpListener),
    /// Flows from [`flow`], in memory.
    Flows(mpsc::Receiver<Flow>),
}

impl Source {
    async fn accept(&mut self) -> io::Result<Local> {
        match self {
            Self::Port(listener) => {
                let (stream, _) = listener.accept().await?;
                let _ = stream.set_nodelay(true);
                Ok(Local::Port(stream))
            }
            Self::Flows(flows) => match flows.recv().await {
                Some(flow) => Ok(Local::Flow(flow)),
                // The TUN side ended; the caller's shutdown follows.
                None => std::future::pending().await,
            },
        }
    }

    /// Closes local connections as they come, so programs fail at once while nothing carries them.
    pub async fn refuse(&mut self) -> Infallible {
        loop {
            match self.accept().await {
                Ok(local) => drop(local),
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }
}

enum Local {
    Port(TcpStream),
    Flow(Flow),
}

/// This side of an in-memory flow, for [`Source::Flows`].
pub struct Flow {
    pub stream: DuplexStream,
    /// Completes when the other side is dropped.
    pub gone: oneshot::Receiver<Infallible>,
    broken: Arc<AtomicBool>,
}

/// The program's side of an in-memory flow. Dropped before the target's end of stream, it is a reset
/// connection: the flow ends at once, whatever the target does.
#[derive(Debug)]
pub struct FlowStream {
    inner: DuplexStream,
    _gone: oneshot::Sender<Infallible>,
    /// The end of the data is not the target's: it was cut off.
    broken: Arc<AtomicBool>,
}

/// A new in-memory flow.
pub fn flow() -> (FlowStream, Flow) {
    let (inner, stream) = tokio::io::duplex(BUF);
    let (_gone, gone) = oneshot::channel();
    let broken = Arc::<AtomicBool>::default();
    let theirs = FlowStream {
        inner,
        _gone,
        broken: broken.clone(),
    };
    (
        theirs,
        Flow {
            stream,
            gone,
            broken,
        },
    )
}

impl AsyncRead for FlowStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        std::task::ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        let end = buf.filled().len() == before && buf.remaining() > 0;
        if end && self.broken.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for FlowStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A stream to the relay that adds what passes through it to [`Bytes`] and keeps the speed limit.
struct Counted<T> {
    inner: T,
    bytes: Arc<Bytes>,
    /// The target sent everything.
    ended: Arc<AtomicBool>,
    /// The first bytes of the phone: its answers to the greeting and to the request.
    head: Vec<u8>,
    /// The phone reached the target. Before that, what it sends is why it did not, and has to arrive.
    reached: Arc<AtomicBool>,
    /// A write that waits after the target ended: the phone may have dropped the stream without a word.
    stuck: Option<Pin<Box<Sleep>>>,
    /// Name lookups are counted but never wait, so that a slow connection still answers.
    lookup: bool,
    /// The speed limit's turn, one per [`Way`].
    turn: [Option<Pin<Box<Sleep>>>; 2],
}

impl<T> Counted<T> {
    fn new(inner: T, bytes: Arc<Bytes>, lookup: bool) -> Self {
        Self {
            inner,
            bytes,
            ended: Arc::default(),
            head: Vec::with_capacity(4),
            reached: Arc::default(),
            stuck: None,
            lookup,
            turn: [None, None],
        }
    }

    fn poll_turn(&mut self, way: Way, cx: &mut Context<'_>) -> Poll<()> {
        if let Some(turn) = &mut self.turn[way as usize] {
            std::task::ready!(turn.as_mut().poll(cx));
            self.turn[way as usize] = None;
        }
        Poll::Ready(())
    }

    fn wait(&mut self, way: Way, until: Option<Instant>) {
        if let Some(until) = until.filter(|_| !self.lookup) {
            self.turn[way as usize] = Some(Box::pin(tokio::time::sleep_until(until)));
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Counted<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_turn(Way::Down, cx));
        let room = buf.remaining().min(self.bytes.data.share());
        let mut part = ReadBuf::new(buf.initialize_unfilled_to(room));
        let r = Pin::new(&mut self.inner).poll_read(cx, &mut part);
        let n = part.filled().len();
        if self.head.len() < 4 {
            let more = 4 - self.head.len();
            self.head.extend(part.filled().iter().take(more));
            self.reached
                .store(self.head[..] == [5, 0, 5, 0], Ordering::Relaxed);
        }
        buf.advance(n);
        if r.is_ready() {
            let n = n as u64;
            self.bytes.down.fetch_add(n, Ordering::Relaxed);
            let until = self.bytes.data.count(Way::Down, n);
            self.wait(Way::Down, until);
            if n == 0 && matches!(r, Poll::Ready(Ok(()))) {
                self.ended.store(true, Ordering::Relaxed);
            }
        }
        r
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        std::task::ready!(self.poll_turn(Way::Up, cx));
        let data = &data[..data.len().min(self.bytes.data.share())];
        let r = Pin::new(&mut self.inner).poll_write(cx, data);
        if r.is_ready() {
            self.stuck = None;
        } else if self.ended.load(Ordering::Relaxed) {
            let stuck = self
                .stuck
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(STUCK)));
            std::task::ready!(stuck.as_mut().poll(cx));
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        if let Poll::Ready(Ok(n)) = r {
            self.bytes.up.fetch_add(n as u64, Ordering::Relaxed);
            let until = self.bytes.data.count(Way::Up, n as u64);
            self.wait(Way::Up, until);
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Serves local connections from `source` through a tunnel to the relay until the tunnel fails
/// or `shutdown` completes (`Ok`). `active` tracks the number of open streams and `bytes` what
/// they carry. `dns` decides what happens to in-memory flows to port 53, and `net` gets what the phone says of
/// its Internet. The source stays open when
/// this returns, so the caller can serve it through a new tunnel.
pub async fn run<T>(
    tunnel: T,
    source: &mut Source,
    active: Arc<AtomicUsize>,
    bytes: Arc<Bytes>,
    dns: Arc<Dns>,
    net: Arc<PhoneNet>,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    net.hear(None);
    let (opener, requests) = mpsc::channel::<OpenRequest>(1);
    let driver = drive(tunnel, requests);
    tokio::pin!(driver, shutdown);
    let mut conns = JoinSet::new();
    let cap = Arc::new(AtomicUsize::new(OLD_PHONE));
    let (asker, answer) = (opener.clone(), cap.clone());
    conns.spawn(async move {
        if let Some(limit) = ask_limit(asker).await {
            let limit = limit.saturating_sub(HEADROOM);
            answer.store(limit.clamp(1, MAX_STREAMS), Ordering::Relaxed);
        }
    });
    let (ask, questions) = mpsc::channel(32);
    // Not among the connections: it is there all the time, and does nothing without a question.
    let mut resolver = JoinSet::new();
    resolver.spawn(resolve(
        questions,
        opener.clone(),
        bytes.clone(),
        dns.clone(),
    ));
    let (ask_plain, questions) = mpsc::channel(32);
    resolver.spawn(resolve_plain(
        questions,
        opener.clone(),
        bytes.clone(),
        dns.clone(),
    ));
    resolver.spawn(hear_phone(opener.clone(), net.clone()));
    #[cfg(any(target_os = "linux", windows))]
    if matches!(source, Source::Flows(_)) {
        resolver.spawn(forget_old_names(net.clone()));
    }
    let (settled, mut settles) = oneshot::channel();
    resolver.spawn(keep_steady(opener.clone(), net.clone(), settled));
    resolver.spawn(tell_name(opener.clone()));
    let mut ready = false;
    let ask = Askers {
        net: net.clone(),
        encrypted: ask,
        plain: ask_plain,
    };
    loop {
        active.store(conns.len(), Ordering::Relaxed);
        tokio::select! {
            r = &mut driver => {
                // Each sees that its stream is gone, and tells its program that the data is not all.
                let end = async { while conns.join_next().await.is_some() {} };
                let _ = tokio::time::timeout(FAREWELL, end).await;
                return r;
            }
            Some(_) = conns.join_next() => {}
            r = &mut settles, if !ready => {
                if r.is_err() {
                    return Err(io::Error::other("the phone did not say that it keeps to its VPN"));
                }
                ready = true;
            }
            // At the cap new connections wait: in the kernel's accept queue, or in tun2proxy.
            accepted = source.accept(), if ready && conns.len() < cap.load(Ordering::Relaxed) => match accepted {
                Ok(local) => {
                    let (opener, bytes) = (opener.clone(), bytes.clone());
                    match local {
                        Local::Port(s) => {
                            let cut = |s: &TcpStream| {
                                let _ = s.set_zero_linger();
                            };
                            conns.spawn(pipe(s, None, None, cut, opener, bytes))
                        }
                        Local::Flow(f) => {
                            let dns = Some((dns.clone(), ask.clone()));
                            let cut = move |_: &DuplexStream| f.broken.store(true, Ordering::Relaxed);
                            conns.spawn(pipe(f.stream, Some(f.gone), dns, cut, opener, bytes))
                        }
                    };
                }
                Err(e) => {
                    eprintln!("kite: accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            () = &mut shutdown => {
                conns.shutdown().await;
                resolver.shutdown().await;
                // The user ended it, so the phone need not remember that a VPN carried it.
                if *net.steady.borrow() {
                    let off = ask_phone(&opener, Wish::Off.code());
                    tokio::select! {
                        _ = &mut driver => return Ok(()),
                        _ = tokio::time::timeout(Duration::from_millis(500), off) => {}
                    }
                }
                drop(opener);
                // The relay gets a clean close unless it stopped answering.
                let _ = tokio::time::timeout(Duration::from_secs(2), driver).await;
                return Ok(());
            }
        }
    }
}

/// A new stream to the relay; `None` once the tunnel is gone.
async fn open(opener: &mpsc::Sender<OpenRequest>) -> Option<Muxed> {
    let (tx, rx) = oneshot::channel();
    opener.send(tx).await.ok()?;
    Some(Muxed::new(rx.await.ok()?))
}

/// Asks the phone how many streams it takes; `None` from one that does not know the question.
async fn ask_limit(opener: mpsc::Sender<OpenRequest>) -> Option<usize> {
    let ask = async {
        let mut s = open(&opener).await?;
        let SocketAddr::V4(to) = kite_relay::LIMIT_ADDR else {
            return None;
        };
        let mut request = vec![5, 1, 0, 5, 1, 0, 1];
        request.extend_from_slice(&to.ip().octets());
        request.extend_from_slice(&to.port().to_be_bytes());
        s.write_all(&request).await.ok()?;
        let mut reply = [0; 12];
        s.read_exact(&mut reply).await.ok()?;
        (reply[3] == 0 && reply[5] == 1 && reply[6..10] == to.ip().octets())
            .then(|| usize::from(u16::from_be_bytes([reply[10], reply[11]])))
    };
    tokio::time::timeout(Duration::from_secs(15), ask)
        .await
        .ok()?
}

/// Keeps `net` at what the phone says of its Internet, until the tunnel is gone. A phone that does not know
/// the question is asked once.
async fn hear_phone(opener: mpsc::Sender<OpenRequest>, net: Arc<PhoneNet>) {
    let mut knows = false;
    loop {
        let next = Instant::now() + Duration::from_secs(10);
        match ask_phone(&opener, kite_relay::TELL_NET).await {
            Answer::Yes(mut s) => {
                knows = true;
                let mut said = [0; 64];
                // Only the last byte counts, however many it sends.
                while let Ok(n @ 1..) = s.read(&mut said).await {
                    net.hear(said[..n].last().copied());
                }
            }
            _ if knows => net.hear(None),
            _ => return,
        }
        // The phone ends the stream after minutes, so one that ends it at once is not asked all the time.
        tokio::time::sleep_until(next).await;
    }
}

/// The system keeps the addresses of names for as long as the answers say. Those from before the phone's VPN
/// came or went may lead to a blocked page, or to a server that is only right for the other way out.
#[cfg(any(target_os = "linux", windows))]
async fn forget_old_names(net: Arc<PhoneNet>) {
    loop {
        net.vpn_changed.notified().await;
        if let Err(e) = crate::tun::forget_names().await {
            eprintln!("kite: the system keeps old names: {e}");
        }
        // Changes in this time count as one.
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// Tells the phone of "Phone VPN only" before anything goes out, and whenever it changes. Drops `settled` if
/// the phone does not answer: then nothing may go out. One that refuses is used as without the option.
async fn keep_steady(
    opener: mpsc::Sender<OpenRequest>,
    net: Arc<PhoneNet>,
    settled: oneshot::Sender<()>,
) {
    let mut steady = net.steady.subscribe();
    let mut settled = Some(settled);
    let mut told = false;
    loop {
        steady.mark_unchanged();
        let wish = net.wish();
        if told || wish != Wish::Off {
            match ask_phone(&opener, wish.code()).await {
                Answer::Yes(_) => {
                    told = true;
                    net.refuses.store(false, Ordering::Relaxed);
                    net.known.store(wish != Wish::Off, Ordering::Relaxed);
                    if wish != Wish::Off && net.vpn() {
                        // It may have said so before this.
                        net.seen.store(true, Ordering::Relaxed);
                    }
                }
                Answer::No => {
                    // Nothing that it would go on waiting for after a lost link.
                    net.refuses.store(true, Ordering::Relaxed);
                    net.seen.store(false, Ordering::Relaxed);
                }
                Answer::Nothing if settled.is_some() => return,
                Answer::Nothing => {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            }
        }
        if let Some(settled) = settled.take() {
            let _ = settled.send(());
        }
        if steady.changed().await.is_err() {
            return;
        }
    }
}

/// Tells the phone what this computer is called, for its list of computers. One whose app does not know this drops
/// the stream, and nothing is lost.
async fn tell_name(opener: mpsc::Sender<OpenRequest>) {
    let Some(name) = own_name() else {
        return;
    };
    if let Answer::Yes(mut s) = ask_phone(&opener, kite_relay::MY_NAME).await {
        let mut said = vec![name.len() as u8];
        said.extend_from_slice(name.as_bytes());
        let _ = async {
            s.write_all(&said).await?;
            s.flush().await?;
            // The phone ends the stream once it has read the name.
            s.read(&mut [0]).await
        }
        .await;
    }
}

/// The computer's name as its user knows it. Nothing on macOS, where the system's file has none.
fn own_name() -> Option<String> {
    #[cfg(windows)]
    let name = std::env::var("COMPUTERNAME").ok();
    #[cfg(not(windows))]
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").ok();
    kite_relay::pair::clean_name(&name?)
}

/// What comes back to a question of Kite itself.
enum Answer {
    Yes(Muxed),
    /// The phone does not know it, or refuses.
    No,
    /// Nothing in time, or the tunnel is gone.
    Nothing,
}

/// Opens a stream for Kite itself, see [`kite_relay::OWN`].
async fn ask_phone(opener: &mpsc::Sender<OpenRequest>, what: u8) -> Answer {
    let request = [kite_relay::OWN, what];
    let ask = async {
        let mut s = open(opener).await?;
        let answer = async {
            s.write_all(&request).await?;
            s.flush().await?;
            let mut reply = [0; 2];
            s.read_exact(&mut reply).await?;
            io::Result::Ok(reply)
        };
        if answer.await.is_ok_and(|reply| reply == request) {
            return Some(Answer::Yes(s));
        }
        // The phone ended the stream, unless they all ended with the tunnel.
        open(opener).await.map(|_| Answer::No)
    };
    let answer = tokio::time::timeout(Duration::from_secs(15), ask).await;
    answer.ok().flatten().unwrap_or(Answer::Nothing)
}

/// The server of `kite0`, which gets the lookups of programs that name none.
const OURS: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);

/// Who is asked instead of [`OURS`] when that does not answer: some networks let nothing through to it. The
/// phone itself knows addresses only, so it is not the first choice, but it always has a way.
const PLAIN: [dot::Server; 4] = [
    dot::Server::plain(OURS),
    dot::Server::plain(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53)),
    dot::Server::plain(kite_relay::DNS_ADDR),
    dot::Server::plain(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 53)),
];

/// As [`resolve`], without encryption, while encrypted DNS is off. What is still open when that is turned
/// on is dropped.
async fn resolve_plain(
    mut questions: mpsc::Receiver<Question>,
    opener: mpsc::Sender<OpenRequest>,
    bytes: Arc<Bytes>,
    dns: Arc<Dns>,
) {
    let mut on = dns.on.subscribe();
    loop {
        let off = tokio::select! {
            biased;
            off = on.wait_for(|on| !on) => off.is_ok(),
            question = questions.recv() => match question {
                Some(_) => continue,
                None => return,
            },
        };
        if !off {
            return;
        }
        tokio::select! {
            biased;
            () = dns.turned_on() => {}
            () = dot::run(&mut questions, &PLAIN, || Ok(None), dialler(&opener, &bytes), |error| {
                if let Some(e) = error {
                    let now = crate::session::stamp();
                    eprintln!("kite: {now} names: no server answers: {e}");
                }
            }) => return,
        }
    }
}

/// Opens connections of the phone.
fn dialler(
    opener: &mpsc::Sender<OpenRequest>,
    bytes: &Arc<Bytes>,
) -> impl Fn(SocketAddr) -> BoxFuture<io::Result<Counted<Muxed>>> + Sync {
    let (opener, bytes) = (opener.clone(), bytes.clone());
    move |to| {
        let (opener, bytes) = (opener.clone(), bytes.clone());
        Box::pin(async move {
            let inner = open(&opener).await.ok_or(io::ErrorKind::NotConnected)?;
            let mut stream = Counted::new(inner, bytes, true);
            connect(&mut stream, to).await?;
            Ok(stream)
        })
    }
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Answers questions with [`dot`], whose only way to a server is a stream of this tunnel: the phone
/// connects, as for any program.
async fn resolve(
    mut questions: mpsc::Receiver<Question>,
    opener: mpsc::Sender<OpenRequest>,
    bytes: Arc<Bytes>,
    dns: Arc<Dns>,
) {
    let tls = || dot::public_tls().map(Some);
    let dial = dialler(&opener, &bytes);
    dot::run(&mut questions, &dot::SERVERS, tls, dial, |error| {
        if let Some(e) = &error {
            let now = crate::session::stamp();
            eprintln!("kite: {now} encrypted DNS: no server answers: {e}");
        }
        dns.say(error.map(|e| e.to_string()));
    })
    .await;
}

/// Asks the relay at the other end of `s` to connect to `to`.
async fn connect<S>(s: &mut S, to: SocketAddr) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let SocketAddr::V4(to) = to else {
        return Err(io::ErrorKind::Unsupported.into());
    };
    let mut request = vec![5, 1, 0, 5, 1, 0, 1];
    request.extend_from_slice(&to.ip().octets());
    request.extend_from_slice(&to.port().to_be_bytes());
    s.write_all(&request).await?;
    s.flush().await?;
    connected(s).await
}

/// Reads the answers to a SOCKS5 greeting and request sent in one piece.
async fn connected<S>(s: &mut S) -> io::Result<()>
where
    S: AsyncRead + Unpin,
{
    let mut reply = [0; 6];
    s.read_exact(&mut reply).await?;
    let address = match (reply[3], reply[5]) {
        (0, 1) => 6,
        (0, 4) => 18,
        (5, _) => return Err(io::ErrorKind::ConnectionRefused.into()),
        (4, _) => return Err(io::ErrorKind::TimedOut.into()),
        _ => return Err(io::Error::other("the phone could not connect")),
    };
    s.read_exact(&mut [0; 18][..address]).await?;
    Ok(())
}

/// Copy buffer per direction for a UDP flow: most of them are quiet, and nearly every datagram is smaller. A larger
/// one goes in parts.
const UDP_BUF: usize = 2 * 1024;

/// How a request of tun2proxy for [`kite_relay::udpgw::ADDR`] ends.
const TO_UDPGW: [u8; 10] = [5, 1, 0, 1, 192, 0, 2, 1, 0x1c, 0x84];

/// How a request of tun2proxy for [`OURS`] ends.
const TO_OURS: [u8; 10] = [5, 1, 0, 1, 1, 1, 1, 1, 0, 53];

/// Whether what tun2proxy sends first, its SOCKS5 greeting and request in one piece, asks for port 53.
/// `None` for anything else.
fn asks_dns(first: &[u8]) -> Option<bool> {
    let [5, methods, rest @ ..] = first else {
        return None;
    };
    match rest.get(usize::from(*methods)..)? {
        [5, 1, 0, 1, _, _, _, _, port @ ..]
        | [5, 1, 0, 4, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, port @ ..]
            if port.len() == 2 =>
        {
            Some(port == [0, 53])
        }
        _ => None,
    }
}

/// The answer to tun2proxy's greeting, then to its request: connected.
const CONNECTED: [u8; 12] = [5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

/// What a program said to port 53 next, by its length with the 2 bytes in front.
enum Said {
    /// A question that goes on.
    Asked(usize),
    /// A question that does not, and the answer to it.
    Refused(usize, Vec<u8>),
    /// Not all of it is here yet.
    Part,
    /// Something else than DNS.
    Other,
}

fn look(said: &[u8], dns: &Dns) -> Said {
    let Some((len, rest)) = said.split_first_chunk::<2>() else {
        return Said::Part;
    };
    let len = usize::from(u16::from_be_bytes(*len));
    if len > dot::MAX_QUESTION {
        return Said::Other;
    }
    let Some(message) = rest.get(..len) else {
        return Said::Part;
    };
    match dns.refusal(message) {
        Some(no) => Said::Refused(2 + len, framed(&no)),
        None if dot::name(message).is_some() => Said::Asked(2 + len),
        None => Said::Other,
    }
}

fn framed(message: &[u8]) -> Vec<u8> {
    let mut framed = (message.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(message);
    framed
}

/// Answers the refused questions of a plain lookup until there is something for the phone: what the
/// program said, and whether it is DNS. A program that says nothing at first waits for its server to
/// speak, which DNS does not do.
async fn screen<L>(local: &mut L, dns: &Dns) -> io::Result<(Vec<u8>, bool)>
where
    L: AsyncRead + AsyncWrite + Unpin,
{
    local.write_all(&CONNECTED).await?;
    let mut said = Vec::new();
    let mut wait = Duration::from_secs(1);
    loop {
        match look(&said, dns) {
            Said::Asked(_) => return Ok((said, true)),
            Said::Other => return Ok((said, false)),
            Said::Refused(len, no) => {
                said.drain(..len);
                local.write_all(&no).await?;
                wait = QUESTION_TIMEOUT;
            }
            Said::Part => {
                said.reserve(512);
                match tokio::time::timeout(wait, local.read_buf(&mut said)).await {
                    Ok(Ok(1..)) => wait = QUESTION_TIMEOUT,
                    Err(_) if wait < QUESTION_TIMEOUT => return Ok((said, false)),
                    _ => return Err(io::ErrorKind::UnexpectedEof.into()),
                }
            }
        }
    }
}

/// Passes on a plain lookup, `said` first, but for the refused questions. Whole messages at a time, so
/// that an answer made here never lands inside one of the server's.
async fn screened<L, S>(local: &mut L, server: &mut S, dns: &Dns, said: &[u8]) -> io::Result<()>
where
    L: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut said, mut answers, mut asking) = (said.to_vec(), Vec::new(), true);
    loop {
        loop {
            let len = match look(&said, dns) {
                Said::Asked(len) => {
                    server.write_all(&said[..len]).await?;
                    len
                }
                Said::Refused(len, no) => {
                    local.write_all(&no).await?;
                    len
                }
                Said::Part => break,
                Said::Other => return Err(io::ErrorKind::InvalidData.into()),
            };
            said.drain(..len);
        }
        server.flush().await?;
        while let Some(answer) = dot::unframe(&mut answers) {
            local.write_all(&framed(&answer)).await?;
        }
        said.reserve(512);
        answers.reserve(BUF);
        tokio::select! {
            n = local.read_buf(&mut said), if asking => if n? == 0 {
                asking = false;
                server.shutdown().await?;
            },
            n = server.read_buf(&mut answers) => if n? == 0 {
                return local.shutdown().await;
            },
        }
    }
}

/// Where the questions of programs go.
#[derive(Clone)]
struct Askers {
    net: Arc<PhoneNet>,
    encrypted: mpsc::Sender<Question>,
    plain: mpsc::Sender<Question>,
}

/// Serves a flow to port 53 itself: DNS over TCP, with as many questions as the program sends. `said` is
/// what it sent already.
async fn lookups<L>(
    local: L,
    dns: &Dns,
    (ask, net): (mpsc::Sender<Question>, Arc<PhoneNet>),
    said: &[u8],
) -> io::Result<()>
where
    L: AsyncRead + AsyncWrite + Unpin,
{
    let (r, mut w) = tokio::io::split(local);
    let mut r = said.chain(r);
    let (answer, mut answers) = mpsc::channel::<Vec<u8>>(16);
    let asked = async move {
        loop {
            let read = async {
                let len = usize::from(r.read_u16().await?);
                // One byte too long is refused below.
                let mut message = vec![0; len.min(dot::MAX_QUESTION + 1)];
                r.read_exact(&mut message).await?;
                io::Result::Ok(message)
            };
            let Ok(Ok(message)) = tokio::time::timeout(QUESTION_TIMEOUT, read).await else {
                return;
            };
            if let Some(no) = dns.refusal(&message) {
                if answer.send(no).await.is_err() {
                    return;
                }
                continue;
            }
            // Not DNS: it must not go out as it is, and no resolver can answer it.
            let Some(question) = Question::new(message, answer.clone()) else {
                return;
            };
            if ask.send(question).await.is_err() {
                return;
            }
        }
    };
    // Ends when every question is answered or dropped, and `asked` is done.
    let told = async {
        while let Some(message) = answers.recv().await {
            // SERVFAIL: the program would give up. Without an answer it asks again until the VPN is back.
            if net.holds() && message.get(3).is_some_and(|code| code & 15 == 2) {
                continue;
            }
            // It came with a 2-byte length.
            w.write_all(&framed(&message)).await?;
        }
        io::Result::Ok(())
    };
    tokio::join!(asked, told).1
}

/// Pipes one local connection into a new stream until both sides are done, or the program is `gone`.
/// With `dns`, the flow comes from tun2proxy, and one to port 53 is answered there while that is on.
/// `cut` is called before `local` ends although the target did not: the program must not take what it has for
/// everything.
async fn pipe<L>(
    mut local: L,
    gone: Option<oneshot::Receiver<Infallible>>,
    dns: Option<(Arc<Dns>, Askers)>,
    cut: impl FnOnce(&L),
    opener: mpsc::Sender<OpenRequest>,
    bytes: Arc<Bytes>,
) where
    L: AsyncRead + AsyncWrite + Unpin,
{
    // No stream is opened before the client speaks, so idle connections cannot hold slots forever.
    let mut first = [0u8; 512];
    let n = match tokio::time::timeout(FIRST_BYTE_TIMEOUT, local.read(&mut first)).await {
        // Only SOCKS5 goes on: what Kite itself asks of the phone starts otherwise.
        Ok(Ok(n)) if n > 0 && first[0] == 5 => n,
        _ => return,
    };
    let gone = async {
        match gone {
            Some(gone) => drop(gone.await),
            // A TCP connection reports its own end.
            None => std::future::pending().await,
        }
    };
    // Set for a plain lookup, which ends when encrypted DNS is turned on.
    let mut plain = None;
    // What it said, and whether that is DNS, if it had to be looked at first.
    let mut said = None;
    if let Some((dns, ask)) = dns {
        match asks_dns(&first[..n]) {
            Some(false) => {}
            Some(true) if dns.on() => {
                if local.write_all(&CONNECTED).await.is_ok() {
                    tokio::select! {
                        () = gone => {}
                        _ = lookups(local, &dns, (ask.encrypted, ask.net), &[]) => {}
                    }
                }
                return;
            }
            Some(true) => {
                let ours = first[..n].ends_with(&TO_OURS);
                if ours || dns.refuses() {
                    match screen(&mut local, &dns).await {
                        Ok((first, true)) if ours => {
                            tokio::select! {
                                biased;
                                () = dns.turned_on() => {}
                                () = gone => {}
                                _ = lookups(local, &dns, (ask.plain, ask.net), &first) => {}
                            }
                            return;
                        }
                        Ok(first) => said = Some(first),
                        Err(_) => return,
                    }
                }
                plain = Some(dns);
            }
            // What cannot be told apart from a lookup does not go on.
            None if dns.on() => return,
            None => {}
        }
    }
    let encrypted = async {
        match &plain {
            Some(dns) => dns.turned_on().await,
            None => std::future::pending().await,
        }
    };
    let Some(stream) = open(&opener).await else {
        return;
    };
    let mut stream = Counted::new(stream, bytes, plain.is_some());
    let (ended, reached) = (stream.ended.clone(), stream.reached.clone());
    let failed = {
        let copy = async {
            stream.write_all(&first[..n]).await?;
            if let (Some((said, is_dns)), Some(dns)) = (&said, &plain) {
                stream.flush().await?;
                // The program has this answer already.
                connected(&mut stream).await?;
                if *is_dns {
                    return screened(&mut local, &mut stream, dns, said).await;
                }
                stream.write_all(said).await?;
            }
            stream.flush().await?;
            let buf = if first[..n].ends_with(&TO_UDPGW) {
                UDP_BUF
            } else {
                BUF
            };
            tokio::io::copy_bidirectional_with_sizes(&mut local, &mut stream, buf, buf)
                .await
                .map(drop)
        };
        tokio::pin!(copy);
        tokio::select! {
            // First: a reset also ends the program's data. If `copy` saw that end before, it would pass on
            // an orderly one, and the phone would keep the connection for a target that says nothing.
            biased;
            () = encrypted => return,
            () = gone => {
                // A program that ends in order stays for the target's end of stream. After that it may leave
                // with data still on its way; before that it was reset, and nothing of it goes on.
                if ended.load(Ordering::Relaxed) {
                    let _ = tokio::time::timeout(LINGER, copy).await;
                }
                return;
            }
            r = &mut copy => r.is_err(),
        }
    };
    // Once the target sent everything, the program has to get all of it, whatever became of its own data.
    if failed && reached.load(Ordering::Relaxed) && !ended.load(Ordering::Relaxed) {
        cut(&local);
    }
}

/// The tunnel ended because the phone's user ended it, not because the link was lost.
#[derive(Debug)]
pub struct PhoneLeft;

impl std::fmt::Display for PhoneLeft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the phone disconnected")
    }
}

impl std::error::Error for PhoneLeft {}

impl PhoneLeft {
    pub fn is(e: &io::Error) -> bool {
        e.get_ref().is_some_and(|e| e.is::<Self>())
    }
}

/// Runs the yamux client on `tunnel` and opens a stream for each request. Closes the tunnel cleanly
/// once every request sender is gone; an error if the relay closed it or it failed.
async fn drive<T>(tunnel: T, mut requests: mpsc::Receiver<OpenRequest>) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut cfg = yamux::Config::default();
    // The headroom is for what is not counted as a connection: the resolver's streams and the keepalive.
    cfg.set_max_num_streams(MAX_STREAMS + HEADROOM);
    // Same per-tunnel limit as the relay.
    cfg.set_max_connection_receive_window(Some(
        (MAX_STREAMS + HEADROOM) * yamux::DEFAULT_CREDIT as usize + kite_relay::SPARE_WINDOW,
    ));
    let mut conn = yamux::Connection::new(tunnel.compat(), cfg, yamux::Mode::Client);
    let mut waiting: Option<OpenRequest> = None;
    let mut keepalive =
        tokio::time::interval_at(tokio::time::Instant::now() + KEEPALIVE, KEEPALIVE);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ping = false;
    poll_fn(|cx| loop {
        if keepalive.poll_tick(cx).is_ready() {
            ping = true;
        }
        if ping {
            match conn.poll_new_outbound(cx) {
                Poll::Ready(Ok(stream)) => {
                    ping = false;
                    // The relay learns of a stream with its first frame, so send a SOCKS5
                    // greeting and close. It restarts the relay's idle timer; its reply is dropped.
                    tokio::spawn(async move {
                        let mut stream = stream.compat();
                        let _ = stream.write_all(&[5, 1, 0]).await;
                        let _ = stream.shutdown().await;
                    });
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                Poll::Pending => {}
            }
        }
        if waiting.is_none() {
            match requests.poll_recv(cx) {
                Poll::Ready(Some(tx)) => waiting = Some(tx),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => {}
            }
        }
        if let Some(tx) = waiting.take() {
            match conn.poll_new_outbound(cx) {
                Poll::Ready(Ok(stream)) => {
                    let _ = tx.send(stream);
                    continue;
                }
                // The stream cap keeps this below yamux's own limit, so any error is fatal.
                Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                Poll::Pending => waiting = Some(tx),
            }
        }
        // Polling inbound is what moves bytes. The relay opens a stream only to say goodbye.
        match conn.poll_next_inbound(cx) {
            Poll::Ready(Some(Ok(_))) => return Poll::Ready(Err(io::Error::other(PhoneLeft))),
            Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io::Error::other(e))),
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the relay closed the tunnel",
                )))
            }
            Poll::Pending => return Poll::Pending,
        }
    })
    .await?;
    // shortcut: a relay that hangs but keeps TCP open is not noticed (yamux 0.14 has no keepalive
    // ping), and over USB the adb server keeps its socket open while the phone app is wedged; add
    // a liveness check with the encrypted session layer (#9).
    poll_fn(|cx| conn.poll_close(cx))
        .await
        .map_err(io::Error::other)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// What a phone that takes 256 leaves.
    const CAP: usize = 224;
    use tokio::io::duplex;
    use tokio::task::JoinHandle;

    async fn echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        addr
    }

    /// A relay on one end of an in-memory tunnel; the other end is for the client.
    fn relay() -> (DuplexStream, JoinHandle<io::Result<()>>) {
        let (client, server) = duplex(64 * 1024);
        let cfg = kite_relay::Config {
            allow_loopback: true,
            max_streams: CAP + HEADROOM,
            ..kite_relay::Config::default()
        };
        (client, tokio::spawn(kite_relay::serve(server, cfg)))
    }

    struct Proxy {
        addr: SocketAddr,
        active: Arc<AtomicUsize>,
        bytes: Arc<Bytes>,
        dns: Arc<Dns>,
        stop: oneshot::Sender<()>,
        task: JoinHandle<io::Result<()>>,
    }

    async fn proxy<T>(tunnel: T) -> Proxy
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        serve(tunnel, Source::Port(listener), addr)
    }

    /// TUN mode's proxy, and where its flows go in.
    fn flow_proxy<T>(tunnel: T) -> (Proxy, mpsc::Sender<Flow>)
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, rx) = mpsc::channel(1);
        let nowhere = SocketAddr::from(([0, 0, 0, 0], 0));
        (serve(tunnel, Source::Flows(rx), nowhere), tx)
    }

    fn serve<T>(tunnel: T, mut source: Source, addr: SocketAddr) -> Proxy
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let active = Arc::new(AtomicUsize::new(0));
        let bytes = Arc::new(Bytes::default());
        let (stop, stopped) = oneshot::channel::<()>();
        let dns = Arc::new(Dns::default());
        let (a, b, d) = (active.clone(), bytes.clone(), dns.clone());
        let net = Arc::default();
        let task = tokio::spawn(async move {
            run(tunnel, &mut source, a, b, d, net, async {
                let _ = stopped.await;
            })
            .await
        });
        Proxy {
            addr,
            active,
            bytes,
            dns,
            stop,
            task,
        }
    }

    /// SOCKS5 greeting and CONNECT to `to` in one write; returns the reply code.
    async fn socks_connect<S>(s: &mut S, to: SocketAddr) -> u8
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let SocketAddr::V4(to) = to else {
            panic!("IPv4 only")
        };
        let mut req = vec![5, 1, 0, 5, 1, 0, 1];
        req.extend_from_slice(&to.ip().octets());
        req.extend_from_slice(&to.port().to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut resp = [0u8; 12];
        s.read_exact(&mut resp).await.unwrap();
        resp[1]
    }

    async fn echoes<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, msg: &[u8]) {
        s.write_all(msg).await.unwrap();
        let mut back = vec![0u8; msg.len()];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(back, msg);
    }

    /// Where a phone was asked to connect to, and what was sent there.
    pub type Noted = Arc<Mutex<Vec<(SocketAddr, Vec<u8>)>>>;

    /// A phone that notes what it is asked to connect to and everything sent there. It says yes to all
    /// but its own limit, takes `TAKEN` bytes and closes.
    pub fn noting_phone(tunnel: DuplexStream) -> Noted {
        const TAKEN: usize = 48;
        let noted = Noted::default();
        let notes = noted.clone();
        tokio::spawn(async move {
            let cfg = yamux::Config::default();
            let mut conn = yamux::Connection::new(tunnel.compat(), cfg, yamux::Mode::Server);
            while let Some(Ok(stream)) = poll_fn(|cx| conn.poll_next_inbound(cx)).await {
                let notes = notes.clone();
                tokio::spawn(async move {
                    let mut s = stream.compat();
                    let mut greeting = [0; 2];
                    s.read_exact(&mut greeting).await.unwrap();
                    let mut request = vec![0; usize::from(greeting[1]) + 4];
                    s.read_exact(&mut request).await.unwrap();
                    let to = if request.ends_with(&[5, 1, 0, 1]) {
                        let mut ip = [0; 4];
                        s.read_exact(&mut ip).await.unwrap();
                        SocketAddr::from((ip, s.read_u16().await.unwrap()))
                    } else {
                        let mut ip = [0; 16];
                        s.read_exact(&mut ip).await.unwrap();
                        SocketAddr::from((ip, s.read_u16().await.unwrap()))
                    };
                    if to == kite_relay::LIMIT_ADDR {
                        return;
                    }
                    let granted = [5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
                    s.write_all(&granted).await.unwrap();
                    let mut sent = vec![0; TAKEN];
                    let _ = s.read_exact(&mut sent).await;
                    notes.lock().unwrap().push((to, sent));
                    let _ = s.shutdown().await;
                });
            }
        });
        noted
    }

    /// "secret" with the type A, as DNS over TCP.
    pub const LOOKUP: &[u8] = b"\0\x18\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x06secret\0\0\x01\0\x01";

    /// With encrypted DNS on nothing asks the phone for port 53, whatever server the program chose, and
    /// the name is in nothing that goes to the phone. The phone's connections to the resolvers are the
    /// only way out: they come to nothing here, and the lookup fails instead of going out plain.
    #[tokio::test]
    async fn encrypted_lookups_leave_through_the_phone_and_never_plain() {
        let (tunnel, phone) = duplex(64 * 1024);
        let noted = noting_phone(phone);
        let (p, flows) = flow_proxy(tunnel);
        p.dns.set(true);
        for server in ["1.1.1.1:53", "192.0.2.9:53"] {
            let mut s = open_flow(&flows, server.parse().unwrap()).await;
            s.write_all(LOOKUP).await.unwrap();
            let mut answer = vec![0; LOOKUP.len()];
            s.read_exact(&mut answer).await.unwrap();
            // The same question, as an answer that says the server failed.
            assert_eq!(answer[..4], LOOKUP[..4]);
            assert_eq!(answer[4..6], [0x81, 0x82]);
            assert_eq!(answer[6..], LOOKUP[6..]);
        }
        assert!(p.dns.error(Duration::ZERO).is_some());
        let seen = std::mem::take(&mut *noted.lock().unwrap());
        assert!(seen.len() >= 3);
        for (to, sent) in seen {
            assert!(dot::SERVERS.iter().any(|s| s.at == to));
            // A TLS handshake record.
            assert_eq!(sent[..2], [0x16, 3]);
            assert!(!sent.windows(6).any(|w| w == b"secret"));
        }

        // Other traffic is not touched.
        let web = "192.0.2.9:443".parse().unwrap();
        let mut s = open_flow(&flows, web).await;
        s.write_all(LOOKUP).await.unwrap();
        s.shutdown().await.unwrap();
        assert_eq!(s.read(&mut [0; 1]).await.unwrap(), 0);
        // Off, for the running tunnel: as before.
        p.dns.set(false);
        assert_eq!(p.dns.error(Duration::ZERO), None);
        let plain = "192.0.2.9:53".parse().unwrap();
        let mut s = open_flow(&flows, plain).await;
        s.write_all(LOOKUP).await.unwrap();
        s.shutdown().await.unwrap();
        assert_eq!(s.read(&mut [0; 1]).await.unwrap(), 0);
        // One that is open when it is turned on again ends, and other traffic does not.
        let mut old = open_flow(&flows, plain).await;
        let mut other = open_flow(&flows, web).await;
        p.dns.set(true);
        assert_eq!(old.read(&mut [0; 1]).await.unwrap(), 0);
        let mut byte = [0; 1];
        let open = tokio::time::timeout(Duration::from_millis(200), other.read(&mut byte));
        assert!(open.await.is_err());
        let to: Vec<_> = noted.lock().unwrap().iter().map(|(to, _)| *to).collect();
        assert_eq!(to[..2], [web, plain]);
    }

    /// A phone in a network that lets nothing through to public resolvers. It answers lookups itself.
    fn cut_off_phone(tunnel: DuplexStream) -> Arc<Mutex<Vec<SocketAddr>>> {
        let asked = Arc::<Mutex<Vec<SocketAddr>>>::default();
        let notes = asked.clone();
        tokio::spawn(async move {
            let cfg = yamux::Config::default();
            let mut conn = yamux::Connection::new(tunnel.compat(), cfg, yamux::Mode::Server);
            while let Some(Ok(stream)) = poll_fn(|cx| conn.poll_next_inbound(cx)).await {
                let notes = notes.clone();
                tokio::spawn(async move {
                    let mut s = stream.compat();
                    let mut request = [0; 13];
                    s.read_exact(&mut request).await.unwrap();
                    let ip = [request[7], request[8], request[9], request[10]];
                    let to = SocketAddr::from((ip, u16::from_be_bytes([request[11], request[12]])));
                    if to == kite_relay::LIMIT_ADDR {
                        return;
                    }
                    notes.lock().unwrap().push(to);
                    let code = if to == kite_relay::DNS_ADDR { 0 } else { 5 };
                    s.write_all(&[5, 0, 5, code, 0, 1, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                    if code != 0 {
                        return;
                    }
                    while let Ok(len) = s.read_u16().await {
                        let mut m = vec![0; usize::from(len)];
                        s.read_exact(&mut m).await.unwrap();
                        m[2] |= 0x80;
                        s.write_all(&framed(&m)).await.unwrap();
                    }
                });
            }
        });
        asked
    }

    #[test]
    fn a_change_of_the_phones_vpn_is_noticed_once() {
        let net = PhoneNet::default();
        let changed = || {
            let word = std::pin::pin!(net.vpn_changed.notified());
            word.poll(&mut Context::from_waker(std::task::Waker::noop()))
                .is_ready()
        };
        // What it says first is no change, and neither is the Internet or a lost link.
        for facts in [Some(0), Some(net::NO_INTERNET), Some(0), None, Some(0)] {
            net.hear(facts);
        }
        assert!(!changed());
        net.hear(Some(net::VPN));
        assert!(changed() && !changed());
        // It went while the link was lost.
        net.hear(None);
        net.hear(Some(0));
        assert!(changed());
        for facts in [net::VPN, 0, net::VPN, 0] {
            net.hear(Some(facts));
        }
        assert!(changed() && !changed());
    }

    #[test]
    fn only_a_connection_that_starts_by_itself_goes_on_waiting() {
        let steady = || {
            let net = PhoneNet::default();
            net.set_steady(true);
            net
        };
        let net = steady();
        assert_eq!(net.wish(), Wish::On);
        net.hear(Some(net::VPN));
        // The link is lost.
        net.hear(None);
        assert_eq!(net.wish(), Wish::AgainInVpn);
        let next = steady();
        next.follow(Some(&net));
        assert_eq!(next.wish(), Wish::AgainInVpn);
        // "Go on without VPN", or a Disconnect.
        net.set_steady(false);
        next.forget();
        for before in [net, next] {
            let next = steady();
            next.follow(Some(&before));
            assert_eq!(next.wish(), Wish::Again);
        }
        // Turned on while a VPN is there.
        let net = PhoneNet::default();
        net.hear(Some(net::VPN));
        net.set_steady(true);
        assert_eq!(net.wish(), Wish::AgainInVpn);
    }

    /// A phone that says yes to what Kite itself asks, says no, or nothing, as `how` says.
    fn asked_phone(how: &Arc<AtomicUsize>) -> mpsc::Sender<OpenRequest> {
        let (client, phone) = duplex(64 * 1024);
        let (opener, requests) = mpsc::channel(1);
        tokio::spawn(drive(client, requests));
        let how = how.clone();
        tokio::spawn(async move {
            let cfg = yamux::Config::default();
            let mut conn = yamux::Connection::new(phone.compat(), cfg, yamux::Mode::Server);
            while let Some(Ok(stream)) = poll_fn(|cx| conn.poll_next_inbound(cx)).await {
                let how = how.clone();
                tokio::spawn(async move {
                    let (mut s, mut asked) = (stream.compat(), [0; 2]);
                    if s.read_exact(&mut asked).await.is_err() {
                        return;
                    }
                    match how.load(Ordering::Relaxed) {
                        YES => s.write_all(&asked).await.unwrap(),
                        NO => {}
                        _ => std::future::pending().await,
                    }
                });
            }
        });
        opener
    }
    const YES: usize = 0;
    const NO: usize = 1;
    const SILENT: usize = 2;

    #[tokio::test(start_paused = true)]
    async fn only_a_phone_that_refuses_is_not_held_to_its_vpn() {
        let how = Arc::new(AtomicUsize::new(NO));
        let wait = || tokio::time::sleep(Duration::from_secs(1));
        let start = |net: &Arc<PhoneNet>| {
            let (settled, settles) = oneshot::channel();
            let task = tokio::spawn(keep_steady(asked_phone(&how), net.clone(), settled));
            (task, settles)
        };
        // It said that it has a VPN, and then refuses.
        let net = Arc::new(PhoneNet::default());
        net.set_steady(true);
        net.hear(Some(net::VPN));
        let (_running, settles) = start(&net);
        settles.await.unwrap();
        assert!(net.old_app());
        net.hear(Some(net::VPN | net::CANNOT_HOLD));
        assert!(net.cannot_hold() && !net.old_app());
        for on in [false, true] {
            net.set_steady(on);
            wait().await;
        }
        assert!(!net.seen.load(Ordering::Relaxed), "would be waited for");

        // Another one took the wish, and the link is lost. Without an answer nothing may go out.
        how.store(YES, Ordering::Relaxed);
        let (_running, settles) = start(&net);
        settles.await.unwrap();
        assert!(net.seen.load(Ordering::Relaxed) && !net.old_app());
        net.hear(None);
        how.store(SILENT, Ordering::Relaxed);
        let (_running, settles) = start(&net);
        assert!(settles.await.is_err());
        assert_eq!(net.wish(), Wish::AgainInVpn);

        // Turned on while it runs, and the answer comes late.
        let net = Arc::new(PhoneNet::default());
        net.hear(Some(net::VPN));
        let (_running, settles) = start(&net);
        settles.await.unwrap();
        net.set_steady(true);
        tokio::time::sleep(Duration::from_secs(40)).await;
        assert_eq!(net.wish(), Wish::AgainInVpn);
        assert!(!net.known.load(Ordering::Relaxed));
        how.store(YES, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert!(net.known.load(Ordering::Relaxed));
    }

    #[test]
    fn a_udp_flow_is_known_by_its_request() {
        let SocketAddr::V4(to) = kite_relay::udpgw::ADDR else {
            unreachable!()
        };
        assert_eq!(TO_UDPGW[4..8], to.ip().octets());
        assert_eq!(TO_UDPGW[8..], to.port().to_be_bytes());
    }

    /// What Kite itself asks of the phone is out of reach for programs, a web page's included.
    #[tokio::test]
    async fn programs_reach_the_phone_with_socks5_only() {
        let (tunnel, _relay) = relay();
        let p = proxy(tunnel).await;
        let mut s = TcpStream::connect(p.addr).await.unwrap();
        s.write_all(&[kite_relay::OWN, kite_relay::TELL_NET])
            .await
            .unwrap();
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got).await;
        assert!(got.is_empty(), "{got:?}");
    }

    #[tokio::test]
    async fn plain_lookups_find_another_way() {
        let (tunnel, phone) = duplex(64 * 1024);
        let asked = cut_off_phone(phone);
        let (p, flows) = flow_proxy(tunnel);
        let mut answer = LOOKUP.to_vec();
        answer[4] |= 0x80;
        for _ in 0..3 {
            let mut s = open_flow(&flows, OURS).await;
            // Two questions at once.
            s.write_all(&[LOOKUP, LOOKUP].concat()).await.unwrap();
            for _ in 0..2 {
                let mut got = vec![0; LOOKUP.len()];
                s.read_exact(&mut got).await.unwrap();
                assert_eq!(got, answer);
            }
        }
        // Found once, then kept: one connection for all.
        let found = [OURS, PLAIN[1].at, kite_relay::DNS_ADDR];
        assert_eq!(*asked.lock().unwrap(), found);
        // A server that a program chose is the one that is asked.
        let other = "192.0.2.9:53".parse().unwrap();
        let mut s = open_flow(&flows, other).await;
        // The phone does not reach it, so the flow may have ended by now.
        let _ = s.write_all(LOOKUP).await;
        let _ = s.read_to_end(&mut Vec::new()).await;
        // What is not DNS goes on to where it was sent.
        let mut s = open_flow(&flows, OURS).await;
        s.write_all(b"SSH-2.0-").await.unwrap();
        let _ = s.read_to_end(&mut Vec::new()).await;
        assert_eq!(asked.lock().unwrap()[3..], [other, OURS]);
        // An open flow ends when encrypted DNS is turned on, and nothing is asked in plain any more.
        let mut s = open_flow(&flows, OURS).await;
        s.write_all(LOOKUP).await.unwrap();
        s.read_exact(&mut vec![0; LOOKUP.len()]).await.unwrap();
        p.dns.set(true);
        assert_eq!(s.read(&mut [0; 1]).await.unwrap(), 0);
        let mut s = open_flow(&flows, OURS).await;
        s.write_all(LOOKUP).await.unwrap();
        s.read_exact(&mut vec![0; LOOKUP.len()]).await.unwrap();
        let asked = asked.lock().unwrap();
        assert!(asked.len() > 5);
        assert!(asked[5..].iter().all(|to| to.port() != 53));
    }

    /// A name that "block Microsoft connections" refuses never leaves the computer, and every other lookup
    /// goes on as it was asked.
    #[tokio::test]
    async fn refused_names_do_not_exist_and_others_go_on() {
        // V10.events.data.microsoft.com, type A.
        let mut refused = b"\0\x2f\x12\x34\x01\0\0\x01\0\0\0\0\0\0".to_vec();
        for label in ["V10", "events", "data", "microsoft", "com"] {
            refused.push(label.len() as u8);
            refused.extend_from_slice(label.as_bytes());
        }
        refused.extend_from_slice(b"\0\0\x01\0\x01");
        assert_eq!(refused.len(), 2 + 0x2f);
        let mut answer = refused.clone();
        answer[4..6].copy_from_slice(&[0x81, 0x83]);

        let (tunnel, phone) = duplex(64 * 1024);
        let noted = noting_phone(phone);
        let (p, flows) = flow_proxy(tunnel);
        let server = "192.0.2.9:53".parse().unwrap();
        let sent = |i: usize| noted.lock().unwrap().get(i).map(|(_, sent)| sent.clone());

        p.dns.refuse_microsoft(true);
        let mut s = open_flow(&flows, server).await;
        for _ in 0..2 {
            s.write_all(&refused).await.unwrap();
            let mut got = vec![0; answer.len()];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, answer);
        }
        assert_eq!(sent(0), None);
        // Others of the same flow go on, and one between them still does not.
        s.write_all(&[LOOKUP, &refused, LOOKUP].concat())
            .await
            .unwrap();
        let mut got = vec![0; answer.len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, answer);
        assert_eq!(s.read(&mut [0; 1]).await.unwrap(), 0);
        assert_eq!(sent(0).unwrap(), [LOOKUP, LOOKUP].concat()[..48]);

        p.dns.set(true);
        let mut s = open_flow(&flows, server).await;
        s.write_all(&refused).await.unwrap();
        let mut got = vec![0; answer.len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, answer);
        assert_eq!(sent(1), None);
        p.dns.set(false);

        // Something else on that port goes on as it is, also when its server is to speak first.
        for first in [&b"SSH-2.0-"[..], b""] {
            let i = noted.lock().unwrap().len();
            let mut s = open_flow(&flows, server).await;
            s.write_all(first).await.unwrap();
            if first.is_empty() {
                tokio::time::sleep(Duration::from_millis(1200)).await;
            }
            s.write_all(&[7; 48][first.len()..]).await.unwrap();
            assert_eq!(s.read(&mut [0; 1]).await.unwrap(), 0);
            let sent = sent(i).unwrap();
            assert_eq!(sent, [first, &[7; 48][first.len()..]].concat());
        }

        // Off: it goes to the phone like any other.
        p.dns.refuse_microsoft(false);
        let mut s = open_flow(&flows, server).await;
        s.write_all(&refused).await.unwrap();
        s.shutdown().await.unwrap();
        assert_eq!(s.read(&mut [0; 1]).await.unwrap(), 0);
        // All that this phone takes.
        assert_eq!(sent(3).unwrap(), refused[..48]);
    }

    /// With encrypted DNS on, a flow that does not say where it goes, or that is not DNS on port 53,
    /// ends here.
    #[tokio::test]
    async fn what_could_be_a_plain_lookup_does_not_go_on() {
        let (tunnel, phone) = duplex(64 * 1024);
        let noted = noting_phone(phone);
        let (p, flows) = flow_proxy(tunnel);
        p.dns.set(true);
        let name = [5, 1, 0, 5, 1, 0, 3, 1, b'x', 0, 53];
        let long = [5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 9, 0, 80, 0];
        for first in [&[5, 1, 0][..], &[5, 255], &[4, 1], &name, &long] {
            let (mut s, ours) = flow();
            s.write_all(first).await.unwrap();
            flows.send(ours).await.ok().unwrap();
            assert_eq!(s.read(&mut [0; 1]).await.unwrap(), 0);
        }
        let mut s = open_flow(&flows, "192.0.2.9:53".parse().unwrap()).await;
        s.write_all(&[0, 14, 0x38, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        assert_eq!(s.read(&mut [0; 1]).await.unwrap(), 0);
        assert!(noted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn pipes_a_local_connection_through_the_relay() {
        let echo = echo_server().await;
        let (tunnel, _relay) = relay();
        let p = proxy(tunnel).await;
        let mut s = TcpStream::connect(p.addr).await.unwrap();
        assert_eq!(socks_connect(&mut s, echo).await, 0);
        let data: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
        let (mut r, mut w) = s.into_split();
        let sent = data.clone();
        let writer = tokio::spawn(async move { w.write_all(&sent).await.unwrap() });
        let mut back = vec![0u8; data.len()];
        r.read_exact(&mut back).await.unwrap();
        writer.await.unwrap();
        assert!(back == data, "echoed bytes differ");
        // The SOCKS5 request and reply count too, so a little more than the payload.
        for counter in [&p.bytes.up, &p.bytes.down] {
            let n = counter.load(Ordering::Relaxed);
            assert!((300_000..300_100).contains(&n), "{n}");
        }
    }

    #[tokio::test]
    async fn holds_connections_past_the_cap_until_a_stream_frees() {
        let echo = echo_server().await;
        let (tunnel, relay) = relay();
        let p = proxy(tunnel).await;
        let mut open = Vec::new();
        for _ in 0..CAP {
            let mut s = TcpStream::connect(p.addr).await.unwrap();
            assert_eq!(socks_connect(&mut s, echo).await, 0);
            open.push(s);
        }
        assert_eq!(p.active.load(Ordering::Relaxed), CAP);

        // One more connects in the kernel but gets no stream yet.
        let mut extra = TcpStream::connect(p.addr).await.unwrap();
        let waiting =
            tokio::time::timeout(Duration::from_millis(300), socks_connect(&mut extra, echo));
        assert!(waiting.await.is_err(), "served past the cap");

        // Its request is already sent; closing one stream lets it through.
        let mut first = open.remove(0);
        first.shutdown().await.unwrap();
        let mut resp = [0u8; 12];
        extra.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp[1], 0);
        echoes(&mut extra, b"after the cap").await;
        echoes(&mut open[0], b"tunnel still up").await;
        assert!(!relay.is_finished(), "relay closed the tunnel");
    }

    #[tokio::test(start_paused = true)]
    async fn drops_a_silent_local_client() {
        let (tunnel, _relay) = relay();
        let p = proxy(tunnel).await;
        let mut s = TcpStream::connect(p.addr).await.unwrap();
        let mut buf = [0u8; 1];
        // The paused clock jumps past the first-byte timeout while nothing else can run.
        assert!(matches!(s.read(&mut buf).await, Ok(0) | Err(_)));
        // The run loop refreshes `active` when it collects the finished connection, a pass after
        // the client sees the close; wait for that, not for a guess of how long it takes.
        let gone = async {
            while p.active.load(Ordering::Relaxed) != 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        assert!(
            tokio::time::timeout(Duration::from_secs(1), gone)
                .await
                .is_ok(),
            "the dropped client still counts as active"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_tunnel_outlives_the_relays_idle_timeout() {
        let (tunnel, relay) = relay();
        let p = proxy(tunnel).await;
        // The relay's idle timeout is 5 minutes; the clock is paused, so this takes no real time.
        tokio::time::sleep(Duration::from_secs(1000)).await;
        assert!(!relay.is_finished(), "the relay closed an idle tunnel");
        assert!(!p.task.is_finished(), "the proxy ended");
    }

    #[tokio::test]
    async fn ends_when_the_relay_closes_the_tunnel() {
        let (tunnel, relay) = duplex(1024);
        let p = proxy(tunnel).await;
        drop(relay);
        assert!(p.task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn a_phone_that_is_turned_off_says_so_also_under_load() {
        let echo = echo_server().await;
        // Real sockets: closing one with unread data resets it, which must not hide the goodbye.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (far, _) = listener.accept().await.unwrap();
        let (off, left) = oneshot::channel::<()>();
        let cfg = kite_relay::Config {
            allow_loopback: true,
            ..kite_relay::Config::default()
        };
        let relay = tokio::spawn(kite_relay::serve_until(far, cfg, async {
            let _ = left.await;
        }));
        let p = proxy(near).await;
        let mut s = TcpStream::connect(p.addr).await.unwrap();
        assert_eq!(socks_connect(&mut s, echo).await, 0);
        let (mut back, mut there) = s.into_split();
        tokio::spawn(async move { while there.write_all(&[7; 32 * 1024]).await.is_ok() {} });
        let mut buf = vec![0; 256 * 1024];
        back.read_exact(&mut buf).await.unwrap();
        tokio::spawn(async move { while matches!(back.read(&mut buf).await, Ok(1..)) {} });
        off.send(()).unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(5), p.task).await;
        let e = ended.expect("still up").unwrap().unwrap_err();
        assert!(PhoneLeft::is(&e), "{e}");
        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn shutdown_closes_the_tunnel_cleanly() {
        let echo = echo_server().await;
        let (tunnel, relay) = relay();
        let p = proxy(tunnel).await;
        let mut s = TcpStream::connect(p.addr).await.unwrap();
        assert_eq!(socks_connect(&mut s, echo).await, 0);
        p.stop.send(()).unwrap();
        p.task.await.unwrap().unwrap();
        // The relay sees the tunnel end and the local connection is closed.
        relay.await.unwrap().unwrap();
        let mut buf = [0u8; 1];
        assert!(matches!(s.read(&mut buf).await, Ok(0) | Err(_)));
    }

    /// Opens an in-memory flow to `to`.
    async fn open_flow(flows: &mpsc::Sender<Flow>, to: SocketAddr) -> FlowStream {
        let (mut s, ours) = flow();
        flows.send(ours).await.unwrap();
        assert_eq!(socks_connect(&mut s, to).await, 0);
        s
    }

    async fn until_idle(p: &Proxy, within: Duration) {
        let idle = async {
            while p.active.load(Ordering::Relaxed) != 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let r = tokio::time::timeout(within, idle).await;
        assert!(r.is_ok(), "a flow is still open");
    }

    #[tokio::test]
    async fn carries_a_flow_in_memory() {
        let echo = echo_server().await;
        let (tunnel, _relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        let s = open_flow(&flows, echo).await;
        let data: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
        let (mut r, mut w) = tokio::io::split(s);
        let sent = data.clone();
        let writer = tokio::spawn(async move { w.write_all(&sent).await.unwrap() });
        let mut back = vec![0u8; data.len()];
        r.read_exact(&mut back).await.unwrap();
        writer.await.unwrap();
        assert!(back == data, "echoed bytes differ");
        for counter in [&p.bytes.up, &p.bytes.down] {
            let n = counter.load(Ordering::Relaxed);
            assert!((300_000..300_100).contains(&n), "{n}");
        }
    }

    /// A VPN client closes a program's connection so that nothing of it goes on outside the VPN.
    #[tokio::test]
    async fn a_dropped_flow_ends_at_once_while_the_target_is_silent() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = target.local_addr().unwrap();
        let (tunnel, _relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        let mut s = open_flow(&flows, to).await;
        s.write_all(b"hello").await.unwrap();
        let (mut remote, _) = target.accept().await.unwrap();
        let mut buf = [0u8; 5];
        remote.read_exact(&mut buf).await.unwrap();

        drop(s);
        until_idle(&p, Duration::from_secs(1)).await;
        let end = tokio::time::timeout(Duration::from_secs(1), remote.read(&mut buf)).await;
        assert!(matches!(end, Ok(Ok(0) | Err(_))), "the target was not told");
    }

    /// The same while the target reads nothing, so data is stuck on the way to it.
    #[tokio::test]
    async fn a_dropped_flow_ends_at_once_while_its_data_is_stuck() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = target.local_addr().unwrap();
        let (tunnel, _relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        let mut s = open_flow(&flows, to).await;
        let _remote = target.accept().await.unwrap();
        let chunk = [0u8; 16 * 1024];
        while tokio::time::timeout(Duration::from_millis(300), s.write_all(&chunk))
            .await
            .is_ok()
        {}
        drop(s);
        until_idle(&p, Duration::from_secs(1)).await;
    }

    /// The target ends first, reads slowly, and the program leaves as soon as it sent everything.
    #[tokio::test]
    async fn an_orderly_end_delivers_everything() {
        const SIZE: usize = 1 << 20;
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = target.local_addr().unwrap();
        let (tunnel, _relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        let mut s = open_flow(&flows, to).await;
        let (mut remote, _) = target.accept().await.unwrap();
        remote.shutdown().await.unwrap();
        assert_eq!(s.read(&mut [0; 1]).await.unwrap(), 0);
        let program = tokio::spawn(async move {
            s.write_all(&vec![7; SIZE]).await.unwrap();
            s.shutdown().await.unwrap();
        });
        let mut got = 0;
        let mut buf = vec![0; 64 * 1024];
        loop {
            match remote.read(&mut buf).await.unwrap() {
                0 => break,
                n => got += n,
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        program.await.unwrap();
        assert_eq!(got, SIZE);
        until_idle(&p, Duration::from_secs(1)).await;
    }

    /// tun2proxy ends the program's data also when the connection was reset, and then drops the flow.
    #[tokio::test]
    async fn a_shut_down_flow_that_is_dropped_ends_at_once() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = target.local_addr().unwrap();
        let (tunnel, _relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        // A silent target, with nothing on its way and with data stuck on it.
        for stuck in [false, true] {
            let mut s = open_flow(&flows, to).await;
            let _remote = target.accept().await.unwrap();
            let chunk = [0u8; 16 * 1024];
            while stuck
                && tokio::time::timeout(Duration::from_millis(300), s.write_all(&chunk))
                    .await
                    .is_ok()
            {}
            s.shutdown().await.unwrap();
            drop(s);
            until_idle(&p, Duration::from_secs(1)).await;
        }
    }

    /// Browsers and VPN clients reset connections all the time, often while the target says nothing.
    /// The phone must not keep them, or it runs into its stream limit and ends the whole tunnel.
    #[tokio::test]
    async fn resets_do_not_use_up_the_phones_streams() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = target.local_addr().unwrap();
        let (tunnel, _relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        let mut remotes = Vec::new();
        for i in 0..400 {
            let (mut s, ours) = flow();
            flows.send(ours).await.unwrap();
            let open = tokio::time::timeout(Duration::from_secs(5), async {
                s.write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1]).await?;
                s.write_all(&to.port().to_be_bytes()).await?;
                s.read_exact(&mut [0; 12]).await
            });
            assert!(
                matches!(open.await, Ok(Ok(_))),
                "the tunnel ended after {i} resets"
            );
            remotes.push(target.accept().await.unwrap().0);
            drop(s);
        }
        // The phone let go of every target, though none of them said anything.
        for mut r in remotes {
            let end = tokio::time::timeout(Duration::from_secs(5), r.read(&mut [0; 1])).await;
            assert!(
                matches!(end, Ok(Ok(0) | Err(_))),
                "a reset connection is still open"
            );
        }
        assert!(!p.task.is_finished());
    }

    #[tokio::test]
    async fn a_program_that_stops_reading_holds_back_only_its_own_flow() {
        let echo = echo_server().await;
        let (tunnel, _relay) = relay();
        let (_p, flows) = flow_proxy(tunnel);
        // It writes but never reads, until nothing more is taken from it.
        let mut stuck = open_flow(&flows, echo).await;
        let chunk = [0u8; 16 * 1024];
        while tokio::time::timeout(Duration::from_millis(300), stuck.write_all(&chunk))
            .await
            .is_ok()
        {}
        let mut other = open_flow(&flows, echo).await;
        let other = tokio::time::timeout(Duration::from_secs(5), echoes(&mut other, &[1; 100_000]));
        assert!(other.await.is_ok(), "a stuck flow blocked another one");
    }

    /// A browser and a VPN client together open more than the 224 that older phones allow.
    #[tokio::test]
    async fn a_phone_that_takes_more_gets_more() {
        let echo = echo_server().await;
        let (client, server) = duplex(64 * 1024);
        let cfg = kite_relay::Config {
            allow_loopback: true,
            max_streams: 300 + HEADROOM,
            ..kite_relay::Config::default()
        };
        tokio::spawn(kite_relay::serve(server, cfg));
        let (_p, flows) = flow_proxy(client);
        let mut open = Vec::new();
        for i in 0..300 {
            let s = tokio::time::timeout(Duration::from_secs(5), open_flow(&flows, echo)).await;
            open.push(s.unwrap_or_else(|_| panic!("connection {i} was not taken")));
        }
    }

    #[tokio::test]
    async fn flows_past_the_cap_wait_outside() {
        let echo = echo_server().await;
        let (tunnel, _relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        let mut open = Vec::new();
        for _ in 0..CAP {
            open.push(open_flow(&flows, echo).await);
        }
        assert_eq!(p.active.load(Ordering::Relaxed), CAP);
        let extra = tokio::spawn(async move { open_flow(&flows, echo).await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!extra.is_finished(), "served past the cap");
        open.pop();
        let mut extra = extra.await.unwrap();
        echoes(&mut extra, b"after the cap").await;
    }

    #[tokio::test(start_paused = true)]
    async fn drops_a_silent_flow() {
        let (tunnel, _relay) = relay();
        let (_p, flows) = flow_proxy(tunnel);
        let (mut s, ours) = flow();
        flows.send(ours).await.unwrap();
        let start = tokio::time::Instant::now();
        assert!(matches!(s.read(&mut [0u8; 1]).await, Ok(0) | Err(_)));
        assert!(start.elapsed() >= FIRST_BYTE_TIMEOUT);
    }

    /// With the link gone nothing carries a flow, and nothing else may.
    #[tokio::test]
    async fn flows_fail_closed_without_a_link() {
        let echo = echo_server().await;
        let (tunnel, relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        let mut s = open_flow(&flows, echo).await;
        relay.abort();
        assert!(p.task.await.unwrap().is_err());
        let end = tokio::time::timeout(Duration::from_secs(1), s.read(&mut [0u8; 1])).await;
        assert!(
            matches!(end, Ok(Ok(0) | Err(_))),
            "an open flow outlived the link"
        );
        assert!(s.write_all(b"x").await.is_err());
        // Between two tunnels.
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(async move { Source::Flows(rx).refuse().await });
        let (mut s, ours) = flow();
        tx.send(ours).await.unwrap();
        assert!(matches!(s.read(&mut [0u8; 1]).await, Ok(0) | Err(_)));
    }

    /// Throughput of the whole pipeline on loopback, with no phone: client (over
    /// a local port, then in memory) -> proxy -> yamux ->
    /// Noise -> TCP (as adb forward) -> Noise -> relay -> SOCKS5 -> a local source or sink. The
    /// relay and the targets each get their own thread, as the phone and the internet would.
    /// `cargo test --release -p kite-cli bench_pipeline -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn bench_pipeline() {
        use kite_relay::noise::{self, StaticKey};
        use std::time::Instant;

        const TOTAL: usize = 512 << 20;
        fn rt() -> tokio::runtime::Runtime {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        }
        fn thread<F: Future<Output = ()> + Send + 'static>(f: F) {
            std::thread::spawn(move || rt().block_on(f));
        }

        // Targets: one sends TOTAL bytes per connection, the other reads to the end.
        let (tx, rx) = std::sync::mpsc::channel();
        thread(async move {
            let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send((source.local_addr().unwrap(), sink.local_addr().unwrap()))
                .unwrap();
            loop {
                tokio::select! {
                    Ok((mut s, _)) = source.accept() => { tokio::spawn(async move {
                        let chunk = vec![7u8; 64 * 1024];
                        let mut n = 0;
                        while n < TOTAL {
                            if s.write_all(&chunk).await.is_err() { return; }
                            n += chunk.len();
                        }
                    }); }
                    Ok((mut s, _)) = sink.accept() => { tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut s, &mut tokio::io::sink()).await;
                    }); }
                }
            }
        });
        let (source, sink) = rx.recv().unwrap();

        // The phone: Noise responder and relay on one thread.
        let (tx, rx) = std::sync::mpsc::channel();
        thread(async move {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(l.local_addr().unwrap()).unwrap();
            let key = StaticKey::generate().unwrap();
            while let Ok((s, _)) = l.accept().await {
                s.set_nodelay(true).unwrap();
                let (session, _) = noise::accept(s, &key).await.unwrap();
                let cfg = kite_relay::Config {
                    allow_loopback: true,
                    ..kite_relay::Config::default()
                };
                let _ = kite_relay::serve(session, cfg).await;
            }
        });
        let phone = rx.recv().unwrap();

        for memory in [false, true] {
            rt().block_on(async move {
                let s = TcpStream::connect(phone).await.unwrap();
                s.set_nodelay(true).unwrap();
                let key = StaticKey::generate().unwrap();
                let (session, _) = noise::connect(s, &key, |_| true).await.unwrap();
                let (p, flows) = if memory {
                    let (p, flows) = flow_proxy(session);
                    (p, Some(flows))
                } else {
                    (proxy(session).await, None)
                };
                let way = if memory { "memory" } else { "port" };
                for (name, conns) in [("1 connection", 1), ("4 connections", 4)] {
                    for down in [true, false] {
                        let each = TOTAL / conns;
                        let start = Instant::now();
                        let mut set = JoinSet::new();
                        for _ in 0..conns {
                            let (addr, flows) = (p.addr, flows.clone());
                            let to = if down { source } else { sink };
                            set.spawn(async move {
                                match flows {
                                    Some(flows) => {
                                        let s = open_flow(&flows, to).await;
                                        transfer(s, down, each).await;
                                    }
                                    None => {
                                        let mut s = TcpStream::connect(addr).await.unwrap();
                                        assert_eq!(socks_connect(&mut s, to).await, 0);
                                        transfer(s, down, each).await;
                                    }
                                }
                            });
                        }
                        while set.join_next().await.is_some() {}
                        let secs = start.elapsed().as_secs_f64();
                        let mbps = (each * conns) as f64 * 8.0 / secs / 1e6;
                        let dir = if down { "down" } else { "up" };
                        println!("{way:>6} {name:>14} {dir:>4}: {mbps:8.0} Mbit/s");
                    }
                }
            });
        }
    }

    async fn transfer<S>(mut s: S, down: bool, each: usize)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut buf = vec![0u8; 64 * 1024];
        let mut n = 0;
        while n < each {
            let k = buf.len().min(each - n);
            if down {
                n += s.read(&mut buf[..k]).await.unwrap();
            } else {
                s.write_all(&buf[..k]).await.unwrap();
                n += k;
            }
        }
    }

    /// The same end for a flow of Full mode and for a program that uses the proxy.
    #[tokio::test]
    async fn a_download_that_breaks_off_is_an_error_for_the_program() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = target.local_addr().unwrap();
        for tunnel_lost in [false, true] {
            let (tunnel, relay_task) = relay();
            let (_p, flows) = flow_proxy(tunnel);
            let mut flow = open_flow(&flows, to).await;
            let (mut remote, _) = target.accept().await.unwrap();
            let (tunnel, relay_task_2) = relay();
            let p = proxy(tunnel).await;
            let mut port = TcpStream::connect(p.addr).await.unwrap();
            assert_eq!(socks_connect(&mut port, to).await, 0);
            let (mut remote_2, _) = target.accept().await.unwrap();
            for (s, remote) in [
                (&mut flow as &mut dyn Stream, &mut remote),
                (&mut port, &mut remote_2),
            ] {
                remote.write_all(b"part").await.unwrap();
                s.read_exact(&mut [0; 4]).await.unwrap();
            }
            if tunnel_lost {
                relay_task.abort();
                relay_task_2.abort();
            } else {
                for remote in [remote, remote_2] {
                    remote.set_zero_linger().unwrap();
                }
            }
            for s in [&mut flow as &mut dyn Stream, &mut port] {
                let r = tokio::time::timeout(Duration::from_secs(10), s.read(&mut [0; 1])).await;
                assert!(matches!(r, Ok(Err(_))), "lost {tunnel_lost}: {r:?}");
            }
        }
        // An end in order is none, and a target that cannot be reached is still told as one.
        let (tunnel, _relay) = relay();
        let p = proxy(tunnel).await;
        let mut s = TcpStream::connect(p.addr).await.unwrap();
        assert_eq!(socks_connect(&mut s, to).await, 0);
        let (mut remote, _) = target.accept().await.unwrap();
        remote.write_all(b"all").await.unwrap();
        drop(remote);
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"all");
        drop(target);
        let mut s = TcpStream::connect(p.addr).await.unwrap();
        let SocketAddr::V4(v4) = to else {
            panic!("IPv4 only")
        };
        let mut request = vec![5, 1, 0, 5, 1, 0, 1];
        request.extend_from_slice(&v4.ip().octets());
        request.extend_from_slice(&v4.port().to_be_bytes());
        s.write_all(&request).await.unwrap();
        let mut why = [0; 12];
        s.read_exact(&mut why).await.unwrap();
        assert!(why[..3] == [5, 0, 5] && why[3] != 0, "{why:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_upload_that_gives_up_leaves_the_whole_download() {
        let (tunnel, phone) = duplex(64 * 1024);
        tokio::spawn(async move {
            let cfg = yamux::Config::default();
            let mut conn = yamux::Connection::new(phone.compat(), cfg, yamux::Mode::Server);
            while let Some(Ok(stream)) = poll_fn(|cx| conn.poll_next_inbound(cx)).await {
                tokio::spawn(async move {
                    let mut s = stream.compat();
                    s.read_exact(&mut [0; 13]).await.unwrap();
                    let _ = s.write_all(b"\x05\0\x05\0\0\x01\0\0\0\0\0\0all").await;
                    let _ = s.shutdown().await;
                    // Takes nothing more, and does not say so.
                    std::future::pending::<()>().await;
                });
            }
        });
        let (_p, flows) = flow_proxy(tunnel);
        let mut s = open_flow(&flows, "192.0.2.9:80".parse().unwrap()).await;
        let sent = tokio::time::timeout(2 * STUCK, s.write_all(&vec![7; 1 << 20])).await;
        assert!(matches!(sent, Ok(Err(_))), "{sent:?}");
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"all");
    }

    trait Stream: AsyncRead + AsyncWrite + Unpin {}
    impl<T: AsyncRead + AsyncWrite + Unpin> Stream for T {}

    #[tokio::test(start_paused = true)]
    async fn an_upload_to_a_target_that_went_away_ends() {
        // A stream that ended on the target's side, and that takes nothing more.
        let (near, _far) = tokio::io::duplex(1024);
        let mut s = Counted::new(near, Arc::default(), false);
        s.write_all(&[7; 1024]).await.unwrap();
        let wait = tokio::time::timeout(2 * STUCK, s.write(&[7])).await;
        assert!(wait.is_err(), "a slow target is waited for");
        s.ended.store(true, Ordering::Relaxed);
        let wait = tokio::time::timeout(2 * STUCK, s.write(&[7])).await;
        assert_eq!(wait.unwrap().unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
