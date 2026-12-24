//! Encrypted DNS: names asked through the tunnel go to a public resolver in DNS over TLS (RFC 7858).
//! One connection is kept and shared by all questions. It is made with the caller's `dial`, so this
//! module opens no socket of its own.

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::collections::HashMap;
use std::future::{poll_fn, Future};
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::{sleep_until, Instant};
use tokio_rustls::{client::TlsStream, TlsConnector};

/// The resolvers, in the order they are tried, and the names their certificates must have. The
/// addresses are fixed, so no lookup comes first. The names stay here: they are not sent (no SNI).
pub const SERVERS: [(Ipv4Addr, &str); 3] = [
    (Ipv4Addr::new(1, 1, 1, 1), "cloudflare-dns.com"),
    (Ipv4Addr::new(9, 9, 9, 9), "dns.quad9.net"),
    (Ipv4Addr::new(8, 8, 8, 8), "dns.google"),
];
const PORT: u16 = 853;

/// Longest question taken from a program; real ones are far below.
pub const MAX_QUESTION: usize = 4096;
/// Questions without an answer yet. More get a failure at once.
const MAX_PENDING: usize = 256;
/// How long a server may take to connect before the next one is tried beside it.
const STAGGER: Duration = Duration::from_secs(2);
/// How long all servers together may take.
const CONNECT: Duration = Duration::from_secs(9);
/// A question gets an answer or a failure within this time; programs give up soon after. Not a multiple
/// of [`SILENCE`], so that a question does not end in the moment the server is given up.
const PATIENCE: Duration = Duration::from_secs(11);
/// A server that owes an answer and says nothing for this long is left for the next one.
const SILENCE: Duration = Duration::from_secs(5);
/// After all servers failed, lookups fail at once for this long, so that each of them does not bring
/// three more connections.
const REST: Duration = Duration::from_secs(2);

const HEADER: usize = 12;

/// A question of a program, as one DNS message.
pub struct Question {
    message: Vec<u8>,
    end: usize,
    answer: mpsc::Sender<Vec<u8>>,
}

impl Question {
    /// None if `message` is not a DNS query with one question. The answer, or a failure made here,
    /// goes to `answer`, and is dropped if that is full.
    pub fn new(message: Vec<u8>, answer: mpsc::Sender<Vec<u8>>) -> Option<Self> {
        let end = question_end(&message)?;
        Some(Self {
            message,
            end,
            answer,
        })
    }

    /// Tells the program that the lookup failed (SERVFAIL).
    fn fail(&self) {
        let _ = self.answer.try_send(failed(&self.message[..self.end], 2));
    }
}

/// The answer to `question`, without its records, that says why there is none.
fn failed(question: &[u8], code: u8) -> Vec<u8> {
    let mut m = question.to_vec();
    // An answer; the opcode and "recursion desired" stay as they were asked.
    m[2] = m[2] & 0x79 | 0x80;
    m[3] = 0x80 | code;
    m[6..HEADER].fill(0);
    m
}

/// The name a DNS query asks for, in lower case and without the last dot. None if `message` is not a query
/// with one question.
pub fn name(message: &[u8]) -> Option<String> {
    let end = question_end(message)?;
    let mut name = String::new();
    let mut rest = &message[HEADER..end - 5];
    while let Some((len, more)) = rest.split_first() {
        let (label, more) = more.split_at_checked(usize::from(*len))?;
        name += &String::from_utf8_lossy(label).to_ascii_lowercase();
        name.push('.');
        rest = more;
    }
    name.pop();
    Some(name)
}

/// The answer to such a query that its name does not exist (NXDOMAIN).
pub fn no_such_name(message: &[u8]) -> Option<Vec<u8>> {
    Some(failed(&message[..question_end(message)?], 3))
}

/// Where the question of a DNS query ends.
fn question_end(m: &[u8]) -> Option<usize> {
    if m.len() > MAX_QUESTION || m.len() < HEADER || m[2] & 0x80 != 0 || m[4..6] != [0, 1] {
        return None;
    }
    let mut at = HEADER;
    loop {
        match *m.get(at)? {
            0 => break,
            // A pointer has nothing to point to here.
            label @ 1..=63 => at += 1 + usize::from(label),
            _ => return None,
        }
    }
    // The root label, the type and the class.
    let end = at + 5;
    (end <= m.len()).then_some(end)
}

/// What was asked and not answered, by the id it has on the connection: programs choose theirs
/// without knowing of each other.
#[derive(Default)]
struct Pending {
    next: u16,
    list: HashMap<u16, (Question, Instant)>,
}

impl Pending {
    /// Takes the question and adds its frame to `out`.
    fn add(&mut self, q: Question, out: &mut Vec<u8>) {
        if self.list.len() >= MAX_PENDING {
            return q.fail();
        }
        while self.list.contains_key(&self.next) {
            self.next = self.next.wrapping_add(1);
        }
        let id = self.next;
        self.next = id.wrapping_add(1);
        frame(id, &q.message, out);
        self.list.insert(id, (q, Instant::now() + PATIENCE));
    }

    /// The frames of everything pending, for a new connection.
    fn frames(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (id, (q, _)) in &self.list {
            frame(*id, &q.message, &mut out);
        }
        out
    }

    /// Passes a server's message on; false if it answers nothing that was asked.
    fn answer(&mut self, message: &[u8]) -> bool {
        if message.len() < HEADER || message[2] & 0x80 == 0 {
            return false;
        }
        let id = u16::from_be_bytes([message[0], message[1]]);
        let Some((q, _)) = self.list.remove(&id) else {
            return false;
        };
        let mut message = message.to_vec();
        message[..2].copy_from_slice(&q.message[..2]);
        let _ = q.answer.try_send(message);
        true
    }

    fn expires(&self) -> Option<Instant> {
        self.list.values().map(|(_, until)| *until).min()
    }

    /// Fails what waited too long.
    fn expire(&mut self) {
        let now = Instant::now();
        self.list.retain(|_, (q, until)| {
            let keep = *until > now;
            if !keep {
                q.fail();
            }
            keep
        });
    }

    fn fail(&mut self) {
        for (_, (q, _)) in self.list.drain() {
            q.fail();
        }
    }
}

/// A DNS message as TCP and TLS carry it: its length first.
fn frame(id: u16, message: &[u8], out: &mut Vec<u8>) {
    // At most MAX_QUESTION.
    out.extend_from_slice(&(message.len() as u16).to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&message[2..]);
}

/// Cuts the next whole message off `buf`.
pub fn unframe(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let (len, rest) = buf.split_first_chunk::<2>()?;
    let len = usize::from(u16::from_be_bytes(*len));
    let message = rest.get(..len)?.to_vec();
    buf.drain(..2 + len);
    Some(message)
}

/// Questions, each led by a 2-byte length, then whatever a server may send. The first byte is how many.
#[cfg(fuzzing)]
pub fn fuzz(data: &[u8]) {
    let Some((asked, data)) = data.split_first() else {
        return;
    };
    let (tx, mut rx) = mpsc::channel(MAX_PENDING);
    let (mut pending, mut out, mut buf) = (Pending::default(), Vec::new(), data.to_vec());
    for _ in 0..*asked {
        let Some(q) = unframe(&mut buf).and_then(|m| Question::new(m, tx.clone())) else {
            break;
        };
        assert!(name(&q.message).is_some());
        assert!(question_end(&no_such_name(&q.message).unwrap()).is_none());
        q.fail();
        assert!(question_end(&rx.try_recv().unwrap()).is_none());
        pending.add(q, &mut out);
    }
    assert_eq!(out.len(), pending.frames().len());
    while let Some(message) = unframe(&mut buf) {
        if pending.answer(&message) {
            assert_eq!(rx.try_recv().unwrap().len(), message.len());
        }
    }
}

/// TLS that trusts the public authorities compiled in, not what is installed on this computer.
pub fn public_tls() -> io::Result<Arc<ClientConfig>> {
    tls(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    })
}

fn tls(roots: RootCertStore) -> io::Result<Arc<ClientConfig>> {
    // Deprecated for having no post-quantum key exchange. The provider that has one brings a C library of
    // megabytes, for names the rest of the way to the resolver shows anyway.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // The resolvers answer without it, and their names in the clear are what filters look for.
    config.enable_sni = false;
    config.resumption = rustls::client::Resumption::in_memory_sessions(SERVERS.len());
    Ok(Arc::new(config))
}

/// Answers `questions` until their senders are gone. `tls` is made with the first one. `dial` opens a
/// connection to an address. `state` hears why no server answers, and `None` once one does. Nothing is connected before the
/// first question, and nothing is ever asked unencrypted.
pub async fn run<D, F, S>(
    mut questions: mpsc::Receiver<Question>,
    tls: impl FnOnce() -> io::Result<Arc<ClientConfig>>,
    dial: D,
    state: impl Fn(Option<io::Error>),
) where
    D: Fn(SocketAddr) -> F + Sync,
    F: Future<Output = io::Result<S>> + Send,
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut pending = Pending::default();
    let Some(q) = questions.recv().await else {
        return;
    };
    pending.add(q, &mut Vec::new());
    let tls = match tls() {
        Ok(tls) => tls,
        Err(e) => {
            state(Some(e));
            // Every lookup fails from here on.
            return pending.fail();
        }
    };
    // The server to try first: the one that answered last.
    let mut first = 0;
    // Connections in a row that brought no answer.
    let mut barren = 0;
    let mut rest: Option<Instant> = None;
    loop {
        if pending.list.is_empty() {
            let Some(q) = questions.recv().await else {
                return;
            };
            if rest.is_some_and(|until| Instant::now() < until) {
                q.fail();
                continue;
            }
            pending.add(q, &mut Vec::new());
        }
        let ended = match connect(&tls, &dial, first, &mut pending, &mut questions).await {
            Ok((server, stream)) => {
                first = server;
                let mut heard = false;
                let r = exchange(stream, &mut pending, &mut questions, || {
                    if !heard {
                        state(None);
                    }
                    heard = true;
                })
                .await;
                if heard {
                    barren = 0;
                    continue;
                }
                barren += 1;
                first = (first + 1) % SERVERS.len();
                r
            }
            Err(e) => {
                barren = SERVERS.len();
                Err(e)
            }
        };
        // Closed before it answered is no better than an error.
        let why = ended
            .err()
            .unwrap_or_else(|| ErrorKind::UnexpectedEof.into());
        if barren >= SERVERS.len() {
            barren = 0;
            state(Some(why));
            pending.fail();
            rest = Some(Instant::now() + REST);
        }
    }
}

/// The first server that completes TLS. `first` is tried first, the others beside it if it is slow or
/// fails. Takes questions meanwhile.
async fn connect<D, F, S>(
    tls: &Arc<ClientConfig>,
    dial: &D,
    first: usize,
    pending: &mut Pending,
    questions: &mut mpsc::Receiver<Question>,
) -> io::Result<(usize, TlsStream<S>)>
where
    D: Fn(SocketAddr) -> F + Sync,
    F: Future<Output = io::Result<S>> + Send,
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let attempt = |n: usize| async move {
        let server = (first + n) % SERVERS.len();
        let (ip, name) = SERVERS[server];
        let name = ServerName::try_from(name).map_err(io::Error::other)?;
        let stream = dial(SocketAddr::from((ip, PORT))).await?;
        let stream = TlsConnector::from(tls.clone())
            .connect(name, stream)
            .await?;
        io::Result::Ok((server, stream))
    };
    type Attempt<'a, S> =
        Pin<Box<dyn Future<Output = io::Result<(usize, TlsStream<S>)>> + Send + 'a>>;
    let deadline = Instant::now() + CONNECT;
    let mut attempts: Vec<Attempt<'_, S>> = Vec::new();
    let mut started = 0;
    let mut next = Instant::now();
    let mut why: Option<io::Error> = None;
    let mut open = true;
    loop {
        let left = started < SERVERS.len();
        if !left && attempts.is_empty() {
            return Err(why.unwrap_or_else(|| ErrorKind::TimedOut.into()));
        }
        let any = poll_fn(|cx| {
            for at in 0..attempts.len() {
                if let Poll::Ready(r) = attempts[at].as_mut().poll(cx) {
                    drop(attempts.swap_remove(at));
                    return Poll::Ready(r);
                }
            }
            Poll::Pending
        });
        tokio::select! {
            r = any => match r {
                Ok(connected) => return Ok(connected),
                Err(e) => {
                    // A refused certificate says more than a timeout.
                    if why.as_ref().is_none_or(|w| w.kind() != ErrorKind::InvalidData) {
                        why = Some(e);
                    }
                    next = Instant::now();
                }
            },
            () = sleep_until(next), if left => {
                attempts.push(Box::pin(attempt(started)));
                started += 1;
                next = Instant::now() + STAGGER;
            }
            () = sleep_until(pending.expires().unwrap_or(deadline)), if !pending.list.is_empty() => {
                pending.expire();
            }
            () = sleep_until(deadline) => {
                return Err(why.unwrap_or_else(|| ErrorKind::TimedOut.into()));
            }
            q = questions.recv(), if open => match q {
                // Sent with the rest once a server is there.
                Some(q) => pending.add(q, &mut Vec::new()),
                None => open = false,
            },
        }
    }
}

/// Writes some of `out`, or flushes if it is empty. Nothing is lost when it is dropped halfway.
async fn send<W: AsyncWrite + Unpin>(w: &mut W, out: &[u8]) -> io::Result<usize> {
    if out.is_empty() {
        return w.flush().await.map(|()| 0);
    }
    match w.write(out).await? {
        0 => Err(ErrorKind::WriteZero.into()),
        n => Ok(n),
    }
}

/// Asks and answers on one connection until it ends (`Ok`) or fails; `heard` is told of every answer.
async fn exchange<S>(
    stream: S,
    pending: &mut Pending,
    questions: &mut mpsc::Receiver<Question>,
    mut heard: impl FnMut(),
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut r, mut w) = tokio::io::split(stream);
    let mut out = pending.frames();
    let mut flushed = true;
    // At most one message of 64 KiB and a read.
    let mut buf = Vec::with_capacity(2048);
    let mut silent = Instant::now() + SILENCE;
    let mut open = true;
    loop {
        if !open && pending.list.is_empty() {
            let _ = w.shutdown().await;
            return Ok(());
        }
        let owed = pending.expires();
        tokio::select! {
            n = r.read_buf(&mut buf) => {
                if n? == 0 {
                    return Ok(());
                }
                while let Some(message) = unframe(&mut buf) {
                    if pending.answer(&message) {
                        silent = Instant::now() + SILENCE;
                        heard();
                    }
                }
            }
            n = send(&mut w, &out), if !(out.is_empty() && flushed) => {
                flushed = out.is_empty();
                out.drain(..n?);
            }
            q = questions.recv(), if open => match q {
                Some(q) => {
                    if owed.is_none() {
                        silent = Instant::now() + SILENCE;
                    }
                    pending.add(q, &mut out);
                }
                None => open = false,
            },
            () = sleep_until(silent), if owed.is_some() => {
                return Err(ErrorKind::TimedOut.into());
            }
            () = sleep_until(owed.unwrap_or(silent)), if owed.is_some() => pending.expire(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::ServerConfig;
    use std::sync::Mutex;
    use tokio::io::DuplexStream;
    use tokio::time::timeout;
    use tokio_rustls::TlsAcceptor;

    /// A query for `name` (one label) with `id`, asking for recursion.
    fn query(id: u16, name: &str) -> Vec<u8> {
        let mut m = id.to_be_bytes().to_vec();
        m.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0, name.len() as u8]);
        m.extend(name.as_bytes());
        m.extend([0, 0, 1, 0, 1]);
        m
    }

    /// What the test servers answer: the query as an answer, with a byte of "data" at the end.
    fn answered(query: &[u8]) -> Vec<u8> {
        let mut m = query.to_vec();
        m[2] |= 0x80;
        m.push(42);
        m
    }

    struct Authority {
        issuer: Issuer<'static, KeyPair>,
        roots: RootCertStore,
    }

    fn authority() -> Authority {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut roots = RootCertStore::empty();
        roots
            .add(params.self_signed(&key).unwrap().der().clone())
            .unwrap();
        Authority {
            issuer: Issuer::new(params, key),
            roots,
        }
    }

    impl Authority {
        fn server(&self, name: &str) -> TlsAcceptor {
            let key = KeyPair::generate().unwrap();
            let cert = CertificateParams::new(vec![name.to_string()])
                .unwrap()
                .signed_by(&key, &self.issuer)
                .unwrap();
            let chain: Vec<CertificateDer> = vec![cert.der().clone()];
            let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .unwrap();
            TlsAcceptor::from(Arc::new(config))
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Server {
        /// Answers two at a time, the later one first.
        Swaps,
        Answers,
        /// Answers one question, then closes.
        AnswersOnce,
        /// Takes questions and closes on the first.
        Closes,
        /// Takes questions and says nothing.
        Silent,
        /// The connection is never made.
        Dead,
        Refuses,
        /// A valid certificate for another name.
        WrongName,
    }

    async fn next(s: &mut (impl AsyncRead + Unpin)) -> Option<Vec<u8>> {
        let mut m = vec![0; usize::from(s.read_u16().await.ok()?)];
        s.read_exact(&mut m).await.ok()?;
        Some(m)
    }

    async fn reply(s: &mut (impl AsyncWrite + Unpin), query: &[u8]) {
        let m = answered(query);
        s.write_u16(m.len() as u16).await.unwrap();
        s.write_all(&m).await.unwrap();
        s.flush().await.unwrap();
    }

    async fn serve(stream: DuplexStream, tls: TlsAcceptor, server: Server) {
        let Ok(mut s) = tls.accept(stream).await else {
            return;
        };
        assert_eq!(s.get_ref().1.server_name(), None, "the name was sent");
        while let Some(q) = next(&mut s).await {
            match server {
                Server::Swaps => {
                    let second = next(&mut s).await.unwrap();
                    reply(&mut s, &second).await;
                    reply(&mut s, &q).await;
                }
                Server::AnswersOnce => {
                    reply(&mut s, &q).await;
                    let _ = s.shutdown().await;
                    return;
                }
                Server::Closes => return,
                Server::Silent => {}
                _ => reply(&mut s, &q).await,
            }
        }
    }

    struct Rig {
        ask: mpsc::Sender<Question>,
        /// The servers dialled, in order.
        dialled: Arc<Mutex<Vec<SocketAddr>>>,
        /// What `state` heard.
        said: Arc<Mutex<Vec<Option<ErrorKind>>>>,
        servers: Arc<Mutex<[Server; 3]>>,
    }

    fn rig(servers: [Server; 3]) -> Rig {
        rig_with(servers, &authority(), None)
    }

    fn rig_with(servers: [Server; 3], ca: &Authority, trusted: Option<RootCertStore>) -> Rig {
        let acceptors = SERVERS.map(|(_, name)| (ca.server(name), ca.server("other.example")));
        let config = tls(trusted.unwrap_or_else(|| ca.roots.clone())).unwrap();
        let servers = Arc::new(Mutex::new(servers));
        let dialled = Arc::<Mutex<Vec<SocketAddr>>>::default();
        let said = Arc::<Mutex<Vec<Option<ErrorKind>>>>::default();
        let (ask, questions) = mpsc::channel(32);
        let (d, s, now) = (dialled.clone(), said.clone(), servers.clone());
        tokio::spawn(async move {
            let dial = |to: SocketAddr| {
                d.lock().unwrap().push(to);
                let at = SERVERS.iter().position(|(ip, _)| *ip == to.ip()).unwrap();
                assert_eq!(to.port(), 853);
                let server = now.lock().unwrap()[at];
                let (right, wrong) = acceptors[at].clone();
                async move {
                    match server {
                        Server::Dead => std::future::pending().await,
                        Server::Refuses => Err(ErrorKind::ConnectionRefused.into()),
                        _ => {
                            let (ours, theirs) = tokio::io::duplex(16 * 1024);
                            let acceptor = if server == Server::WrongName {
                                wrong
                            } else {
                                right
                            };
                            tokio::spawn(serve(theirs, acceptor, server));
                            Ok(ours)
                        }
                    }
                }
            };
            run(
                questions,
                || Ok(config),
                dial,
                |e| {
                    s.lock().unwrap().push(e.map(|e| e.kind()));
                },
            )
            .await;
        });
        Rig {
            ask,
            dialled,
            said,
            servers,
        }
    }

    impl Rig {
        async fn send(&self, m: &[u8]) -> mpsc::Receiver<Vec<u8>> {
            let (tx, rx) = mpsc::channel(1);
            let q = Question::new(m.to_vec(), tx).unwrap();
            self.ask.send(q).await.ok().unwrap();
            rx
        }

        async fn ask(&self, m: &[u8]) -> Vec<u8> {
            let mut answer = self.send(m).await;
            let waited = timeout(PATIENCE + Duration::from_secs(1), answer.recv());
            waited.await.expect("no answer in time").unwrap()
        }

        fn dials(&self) -> Vec<u8> {
            let dialled = self.dialled.lock().unwrap();
            let last = |a: &SocketAddr| match a.ip() {
                std::net::IpAddr::V4(ip) => ip.octets()[3],
                std::net::IpAddr::V6(_) => 0,
            };
            dialled.iter().map(last).collect()
        }
    }

    fn failed(query: &[u8]) -> Vec<u8> {
        let mut m = query.to_vec();
        m[2..4].copy_from_slice(&[0x81, 0x82]);
        m
    }

    #[tokio::test(start_paused = true)]
    async fn one_connection_serves_every_program() {
        let rig = rig([Server::Swaps, Server::Dead, Server::Dead]);
        for _ in 0..20 {
            // The same id from two programs, answered in the other order.
            let (a, b) = (query(7, "first"), query(7, "second"));
            let (mut x, mut y) = (rig.send(&a).await, rig.send(&b).await);
            assert_eq!(x.recv().await.unwrap(), answered(&a));
            assert_eq!(y.recv().await.unwrap(), answered(&b));
        }
        assert_eq!(rig.dials(), [1]);
        assert_eq!(*rig.said.lock().unwrap(), [None]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_closed_connection_is_made_again_with_the_next_question() {
        let rig = rig([Server::AnswersOnce, Server::Dead, Server::Dead]);
        for id in 0..3 {
            let q = query(id, "name");
            assert_eq!(rig.ask(&q).await, answered(&q));
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
        assert_eq!(rig.dials(), [1, 1, 1]);
        // Two at once: the one left when the server closes is asked again.
        let (a, b) = (query(1, "a"), query(2, "b"));
        let (mut x, mut y) = (rig.send(&a).await, rig.send(&b).await);
        assert_eq!(x.recv().await.unwrap(), answered(&a));
        assert_eq!(y.recv().await.unwrap(), answered(&b));
        assert!(rig.said.lock().unwrap().iter().all(Option::is_none));
    }

    #[tokio::test(start_paused = true)]
    async fn the_next_server_helps_out() {
        for broken in [
            Server::Dead,
            Server::Refuses,
            Server::WrongName,
            Server::Closes,
            Server::Silent,
        ] {
            let rig = rig([broken, Server::Answers, Server::Dead]);
            let q = query(1, "name");
            assert_eq!(rig.ask(&q).await, answered(&q));
            // It stays with the one that answered.
            assert_eq!(rig.ask(&q).await, answered(&q));
            assert_eq!(rig.dials(), [1, 9]);
            assert!(rig.said.lock().unwrap().iter().all(Option::is_none));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn no_server_is_a_failure_that_is_said_and_ends() {
        for (broken, kind) in [
            (Server::Dead, ErrorKind::TimedOut),
            (Server::Refuses, ErrorKind::ConnectionRefused),
            (Server::WrongName, ErrorKind::InvalidData),
            (Server::Closes, ErrorKind::UnexpectedEof),
            (Server::Silent, ErrorKind::TimedOut),
        ] {
            let rig = rig([broken; 3]);
            let q = query(1, "name");
            assert_eq!(rig.ask(&q).await, failed(&q));
            if broken == Server::Silent {
                // The program hears of it before all three were waited for.
                rig.ask(&q).await;
            }
            assert_eq!(rig.said.lock().unwrap().last(), Some(&Some(kind)));
            *rig.servers.lock().unwrap() = [Server::Answers; 3];
            tokio::time::sleep(CONNECT).await;
            assert_eq!(rig.ask(&q).await, answered(&q));
            assert_eq!(rig.said.lock().unwrap().last(), Some(&None));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_certificate_of_another_authority_is_refused() {
        let rig = rig_with([Server::Answers; 3], &authority(), Some(authority().roots));
        let q = query(1, "name");
        assert_eq!(rig.ask(&q).await, failed(&q));
        assert_eq!(rig.dials(), [1, 9, 8]);
        assert_eq!(*rig.said.lock().unwrap(), [Some(ErrorKind::InvalidData)]);
    }

    #[tokio::test(start_paused = true)]
    async fn questions_past_the_limit_fail_at_once() {
        let rig = rig([Server::Dead; 3]);
        let q = query(1, "name");
        let mut waiting = Vec::new();
        for _ in 0..MAX_PENDING {
            waiting.push(rig.send(&q).await);
        }
        let start = Instant::now();
        assert_eq!(rig.ask(&q).await, failed(&q));
        assert!(start.elapsed() < Duration::from_millis(100));
    }

    #[test]
    fn only_whole_queries_are_taken() {
        let (tx, _rx) = mpsc::channel(1);
        let taken = |m: &[u8]| Question::new(m.to_vec(), tx.clone()).is_some();
        let q = query(1, "name");
        assert!(taken(&q));
        for cut in 0..q.len() {
            assert!(!taken(&q[..cut]));
        }
        assert!(!taken(&answered(&q)));
        // More after the question is fine: EDNS is there.
        assert!(taken(&[&q[..], &[0; 11]].concat()));
        assert!(!taken(&[&q[..], &[0; MAX_QUESTION]].concat()));
        for (at, byte) in [(5, 0), (5, 2), (4, 1), (12, 0xc0), (12, 64)] {
            let mut q = q.clone();
            q[at] = byte;
            assert!(!taken(&q), "{at}");
        }
        // What OpenVPN over TCP begins with.
        assert!(!taken(&[0x38, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0]));
    }

    #[test]
    fn messages_are_cut_from_any_pieces() {
        let mut out = Vec::new();
        frame(3, &query(1, "a"), &mut out);
        frame(4, &query(1, "b"), &mut out);
        let (mut buf, mut seen) = (Vec::new(), Vec::new());
        for byte in out {
            buf.push(byte);
            seen.extend(unframe(&mut buf));
        }
        assert_eq!(seen, [query(3, "a"), query(4, "b")]);
        assert!(buf.is_empty());
    }
}
