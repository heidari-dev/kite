//! Encrypted DNS: names asked through the tunnel go to a public resolver in DNS over TLS (RFC 7858), or
//! where a network does not let its port through, in DNS over HTTPS (RFC 8484). One connection is kept and
//! shared by all questions. It is made with the caller's `dial`, so this module opens no socket of its own.
//! It asks plain resolvers the same way, for the caller that has encrypted DNS off.

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::collections::{HashMap, VecDeque};
use std::future::{poll_fn, Future};
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::{sleep_until, Instant};
use tokio_rustls::TlsConnector;

/// A resolver at a fixed address, so no lookup comes first.
#[derive(Clone, Copy)]
pub struct Server {
    pub at: SocketAddr,
    how: How,
}

/// With the name that the certificate must have. It stays here: it is not sent in the clear (no SNI).
#[derive(Clone, Copy)]
enum How {
    Tls(&'static str),
    Https(&'static str),
    Plain,
}

impl Server {
    /// Asked without encryption, in DNS over TCP.
    pub const fn plain(at: SocketAddr) -> Self {
        Self {
            at,
            how: How::Plain,
        }
    }
}

const fn server(ip: [u8; 4], how: How) -> Server {
    let ip = IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]));
    let port = if matches!(how, How::Https(_)) {
        443
    } else {
        853
    };
    Server {
        at: SocketAddr::new(ip, port),
        how,
    }
}

/// For encrypted DNS, in the order they are tried. Port 443 comes early: many networks let nothing through on 853, and drop it
/// without a word. Quad9 has no HTTP/1.1.
pub const SERVERS: [Server; 5] = [
    server([1, 1, 1, 1], How::Tls("cloudflare-dns.com")),
    server([1, 1, 1, 1], How::Https("cloudflare-dns.com")),
    server([9, 9, 9, 9], How::Tls("dns.quad9.net")),
    server([8, 8, 8, 8], How::Https("dns.google")),
    server([8, 8, 8, 8], How::Tls("dns.google")),
];

/// Longest question taken from a program; real ones are far below.
pub const MAX_QUESTION: usize = 4096;
/// Questions without an answer yet. More get a failure at once.
const MAX_PENDING: usize = 256;
/// How long a server may take to connect before the next one is tried beside it.
const STAGGER: Duration = Duration::from_millis(1500);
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

/// The resolvers close a connection on port 853 that was quiet for 10 s, and the next lookup then takes three
/// round trips instead of one. A question before that keeps it.
const NUDGE: Duration = Duration::from_secs(8);
/// For how long after the last question of a program, so that an idle computer sends nothing.
const IN_USE: Duration = Duration::from_secs(120);
/// The id of such a question, which no other has, so its answer goes to nobody.
const NUDGE_ID: u16 = 0;
/// It asks for the root's SOA record, the same for everybody.
const ROOT: [u8; HEADER + 5] = [0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 1];

const HEADER: usize = 12;
/// Longest head of an HTTP answer; real ones are below 1 KiB.
const MAX_HEAD: usize = 8 * 1024;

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
    /// Takes the question; the id it has now, or none if there are too many.
    fn add(&mut self, q: Question) -> Option<u16> {
        if self.list.len() >= MAX_PENDING {
            q.fail();
            return None;
        }
        while self.next == NUDGE_ID || self.list.contains_key(&self.next) {
            self.next = self.next.wrapping_add(1);
        }
        let id = self.next;
        self.next = id.wrapping_add(1);
        self.list.insert(id, (q, Instant::now() + PATIENCE));
        Some(id)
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

    /// The server does not take this question.
    fn refuse(&mut self, id: u16) {
        if let Some((q, _)) = self.list.remove(&id) {
            q.fail();
        }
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

/// Questions and answers on one connection, as DNS over TCP or TLS or as HTTP/1.1, where the answers come in the
/// order of the questions.
struct Wire {
    /// The host, for HTTP.
    https: Option<&'static str>,
    /// With HTTP: what is asked and not answered yet.
    asked: VecDeque<u16>,
    /// The server soon closes a quiet connection. On port 443 they wait for minutes.
    tires: bool,
}

enum Reply {
    Message(Vec<u8>),
    /// An HTTP answer that says the question was bad.
    Refused(Option<u16>),
}

impl Wire {
    fn new(server: Server) -> Self {
        Self {
            https: match server.how {
                How::Https(host) => Some(host),
                How::Tls(_) | How::Plain => None,
            },
            asked: VecDeque::new(),
            tires: matches!(server.how, How::Tls(_)),
        }
    }

    fn ask(&mut self, id: u16, message: &[u8], out: &mut Vec<u8>) {
        let Some(host) = self.https else {
            return frame(id, message, out);
        };
        let len = message.len();
        out.extend_from_slice(
            format!(
                "POST /dns-query HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-message\r\n\
                 Content-Type: application/dns-message\r\nContent-Length: {len}\r\n\r\n"
            )
            .as_bytes(),
        );
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&message[2..]);
        self.asked.push_back(id);
    }

    /// Cuts the next whole answer off `buf`.
    fn next(&mut self, buf: &mut Vec<u8>) -> io::Result<Option<Reply>> {
        if self.https.is_none() {
            return Ok(unframe(buf).map(Reply::Message));
        }
        let Some((status, body)) = http_answer(buf)? else {
            return Ok(None);
        };
        let id = self.asked.pop_front();
        match status {
            200 => Ok(Some(Reply::Message(body))),
            // Asking another server would not help. 408 and 429 are about the server.
            400..=499 if status != 408 && status != 429 => Ok(Some(Reply::Refused(id))),
            _ => Err(io::Error::other(format!("the resolver says HTTP {status}"))),
        }
    }
}

/// Cuts the next whole HTTP answer off `buf`: its status and its body. Only the plain kind with a length is
/// understood; the resolvers send no other to this request.
fn http_answer(buf: &mut Vec<u8>) -> io::Result<Option<(u16, Vec<u8>)>> {
    let bad = || io::Error::new(ErrorKind::InvalidData, "not an answer of a resolver");
    let searched = &buf[..buf.len().min(MAX_HEAD)];
    let Some(end) = searched.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buf.len() < MAX_HEAD {
            Ok(None)
        } else {
            Err(bad())
        };
    };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| bad())?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.strip_prefix("HTTP/1.1 "))
        .and_then(|l| l.get(..3))
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or_else(bad)?;
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or_else(bad)?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(bad());
        }
        if name.eq_ignore_ascii_case("content-length") {
            // As long as a DNS message can be.
            let value = value.trim().parse::<u16>().map_err(|_| bad())?;
            if length.replace(usize::from(value)).is_some() {
                return Err(bad());
            }
        }
    }
    let body = end + 4..end + 4 + length.ok_or_else(bad)?;
    let Some(message) = buf.get(body.clone()).map(<[u8]>::to_vec) else {
        return Ok(None);
    };
    buf.drain(..body.end);
    Ok(Some((status, message)))
}

/// Questions, each led by a 2-byte length, then whatever a server may send. The first byte is how many.
#[cfg(fuzzing)]
pub fn fuzz(data: &[u8]) {
    let Some((asked, data)) = data.split_first() else {
        return;
    };
    let (tx, mut rx) = mpsc::channel(MAX_PENDING);
    let (mut pending, mut out, mut buf) = (Pending::default(), Vec::new(), data.to_vec());
    let (mut tls, mut https) = (Wire::new(SERVERS[0]), Wire::new(SERVERS[1]));
    for _ in 0..*asked {
        let Some(q) = unframe(&mut buf).and_then(|m| Question::new(m, tx.clone())) else {
            break;
        };
        assert!(name(&q.message).is_some());
        assert!(question_end(&no_such_name(&q.message).unwrap()).is_none());
        q.fail();
        assert!(question_end(&rx.try_recv().unwrap()).is_none());
        for wire in [&mut tls, &mut https] {
            wire.ask(0, &q.message, &mut out);
        }
        pending.add(q);
    }
    let mut same = buf.clone();
    while let Ok(Some(_)) = https.next(&mut same) {}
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

/// Answers `questions` from `servers` until their senders are gone. `tls` is made with the first one; with
/// `None` only plain servers are asked. `dial` opens a connection to an address. `state` hears why no server answers, and `None` once one does. Nothing is connected before the
/// first question, and an encrypted server is never asked without encryption.
pub async fn run<D, F, S>(
    questions: &mut mpsc::Receiver<Question>,
    servers: &[Server],
    tls: impl FnOnce() -> io::Result<Option<Arc<ClientConfig>>>,
    dial: D,
    state: impl Fn(Option<io::Error>),
) where
    D: Fn(SocketAddr) -> F + Sync,
    F: Future<Output = io::Result<S>> + Send,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut pending = Pending::default();
    let Some(q) = questions.recv().await else {
        return;
    };
    pending.add(q);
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
            pending.add(q);
        }
        let ended = match connect(servers, &tls, &dial, first, &mut pending, questions).await {
            Ok((server, stream)) => {
                first = server;
                let mut heard = false;
                let wire = Wire::new(servers[server]);
                let r = exchange(stream, wire, &mut pending, questions, || {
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
                first = (first + 1) % servers.len();
                r
            }
            Err(e) => {
                barren = servers.len();
                Err(e)
            }
        };
        // Closed before it answered is no better than an error.
        let why = ended
            .err()
            .unwrap_or_else(|| ErrorKind::UnexpectedEof.into());
        if barren >= servers.len() {
            barren = 0;
            state(Some(why));
            pending.fail();
            rest = Some(Instant::now() + REST);
        }
    }
}

/// A connection to a server, encrypted or not.
trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// The first server that connects, and completes TLS if it has that. `first` is tried first, the others beside it if it is slow or
/// fails. Takes questions meanwhile.
async fn connect<D, F, S>(
    servers: &[Server],
    tls: &Option<Arc<ClientConfig>>,
    dial: &D,
    first: usize,
    pending: &mut Pending,
    questions: &mut mpsc::Receiver<Question>,
) -> io::Result<(usize, Box<dyn Stream>)>
where
    D: Fn(SocketAddr) -> F + Sync,
    F: Future<Output = io::Result<S>> + Send,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let attempt = |n: usize| async move {
        let server = (first + n) % servers.len();
        let Server { at, how } = servers[server];
        let (How::Tls(name) | How::Https(name)) = how else {
            let stream: Box<dyn Stream> = Box::new(dial(at).await?);
            return Ok((server, stream));
        };
        let tls = tls.clone().ok_or(ErrorKind::Unsupported)?;
        let name = ServerName::try_from(name).map_err(io::Error::other)?;
        let stream = TlsConnector::from(tls).connect(name, dial(at).await?);
        let stream: Box<dyn Stream> = Box::new(stream.await?);
        io::Result::Ok((server, stream))
    };
    type Attempt<'a> =
        Pin<Box<dyn Future<Output = io::Result<(usize, Box<dyn Stream>)>> + Send + 'a>>;
    let deadline = Instant::now() + CONNECT;
    let mut attempts: Vec<Attempt<'_>> = Vec::new();
    let mut started = 0;
    let mut next = Instant::now();
    let mut why: Option<io::Error> = None;
    let mut open = true;
    loop {
        let left = started < servers.len();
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
                Some(q) => {
                    pending.add(q);
                }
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
    mut wire: Wire,
    pending: &mut Pending,
    questions: &mut mpsc::Receiver<Question>,
    mut heard: impl FnMut(),
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut r, mut w) = tokio::io::split(stream);
    let mut out = Vec::new();
    for (id, (q, _)) in &pending.list {
        wire.ask(*id, &q.message, &mut out);
    }
    let mut flushed = true;
    // At most one answer of 64 KiB and a read.
    let mut buf = Vec::with_capacity(2048);
    let mut silent = Instant::now() + SILENCE;
    let mut last_used = Instant::now();
    let mut nudge = last_used + NUDGE;
    let mut unanswered = false;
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
                unanswered = false;
                while let Some(reply) = wire.next(&mut buf)? {
                    let answered = match reply {
                        Reply::Message(message) => pending.answer(&message),
                        Reply::Refused(Some(id)) => {
                            pending.refuse(id);
                            true
                        }
                        Reply::Refused(None) => false,
                    };
                    if answered {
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
                    last_used = Instant::now();
                    nudge = last_used + NUDGE;
                    // Answers this far behind would come too late, and the list must not grow for ever.
                    if wire.asked.len() >= 4 * MAX_PENDING {
                        pending.add(q);
                        return Err(ErrorKind::TimedOut.into());
                    }
                    if let Some(id) = pending.add(q) {
                        wire.ask(id, &pending.list[&id].0.message, &mut out);
                    }
                }
                None => open = false,
            },
            () = sleep_until(silent), if owed.is_some() => {
                return Err(ErrorKind::TimedOut.into());
            }
            () = sleep_until(owed.unwrap_or(silent)), if owed.is_some() => pending.expire(),
            () = sleep_until(nudge), if wire.tires && owed.is_none() && nudge < last_used + IN_USE => {
                // The way there is gone without a word. The next question finds a new one at once.
                if unanswered {
                    return Ok(());
                }
                unanswered = true;
                frame(NUDGE_ID, &ROOT, &mut out);
                nudge = Instant::now() + NUDGE;
            }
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
    enum Kind {
        /// Answers two at a time, the later one first.
        Swaps,
        Answers,
        /// Answers one question, then closes.
        AnswersOnce,
        /// Answers, and closes after 10 s without a question.
        Tires,
        /// Answers one question, and nothing after it.
        Fades,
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

    async fn next(s: &mut (impl AsyncRead + Unpin), https: bool) -> Option<Vec<u8>> {
        if https {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(s.read_u8().await.ok()?);
            }
            let head = String::from_utf8(head).unwrap();
            assert!(head.starts_with("POST /dns-query HTTP/1.1\r\nHost: "));
            let (_, len) = head.split_once("Content-Length: ").unwrap();
            let mut m = vec![0; len.trim().parse().unwrap()];
            s.read_exact(&mut m).await.ok()?;
            return Some(m);
        }
        let mut m = vec![0; usize::from(s.read_u16().await.ok()?)];
        s.read_exact(&mut m).await.ok()?;
        Some(m)
    }

    async fn reply(s: &mut (impl AsyncWrite + Unpin), query: &[u8], https: bool) {
        let m = answered(query);
        if https {
            // One label "bad" is what this server does not take.
            let status = if query[HEADER..].starts_with(b"\x03bad") {
                "400 Bad Request"
            } else {
                "200 OK"
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nServer: x\r\ncontent-length: {}\r\n\r\n",
                m.len()
            );
            s.write_all(head.as_bytes()).await.unwrap();
        } else {
            s.write_u16(m.len() as u16).await.unwrap();
        }
        s.write_all(&m).await.unwrap();
        s.flush().await.unwrap();
    }

    async fn serve(stream: DuplexStream, tls: TlsAcceptor, server: Kind, https: bool) {
        let Ok(mut s) = tls.accept(stream).await else {
            return;
        };
        assert_eq!(s.get_ref().1.server_name(), None, "the name was sent");
        let patience = Duration::from_secs(if server == Kind::Tires { 10 } else { 100_000 });
        while let Ok(Some(q)) = timeout(patience, next(&mut s, https)).await {
            match server {
                Kind::Swaps => {
                    let second = next(&mut s, https).await.unwrap();
                    reply(&mut s, &second, https).await;
                    reply(&mut s, &q, https).await;
                }
                Kind::AnswersOnce => {
                    reply(&mut s, &q, https).await;
                    let _ = s.shutdown().await;
                    return;
                }
                Kind::Closes => return,
                Kind::Silent => {}
                Kind::Fades => {
                    reply(&mut s, &q, https).await;
                    while next(&mut s, https).await.is_some() {}
                    return;
                }
                _ => reply(&mut s, &q, https).await,
            }
        }
    }

    struct Rig {
        ask: mpsc::Sender<Question>,
        /// The servers dialled, in order.
        dialled: Arc<Mutex<Vec<SocketAddr>>>,
        /// What `state` heard.
        said: Arc<Mutex<Vec<Option<ErrorKind>>>>,
        servers: Arc<Mutex<[Kind; 5]>>,
    }

    /// Port 853 of the three; 443 is never connected.
    fn rig([a, b, c]: [Kind; 3]) -> Rig {
        rig_with([a, Kind::Dead, b, Kind::Dead, c], &authority(), None)
    }

    fn rig_with(servers: [Kind; 5], ca: &Authority, trusted: Option<RootCertStore>) -> Rig {
        let acceptors = SERVERS.map(|s| match s.how {
            How::Tls(name) | How::Https(name) => (ca.server(name), ca.server("other.example")),
            How::Plain => panic!("encrypted DNS has a plain server"),
        });
        let config = tls(trusted.unwrap_or_else(|| ca.roots.clone())).unwrap();
        let servers = Arc::new(Mutex::new(servers));
        let dialled = Arc::<Mutex<Vec<SocketAddr>>>::default();
        let said = Arc::<Mutex<Vec<Option<ErrorKind>>>>::default();
        let (ask, mut questions) = mpsc::channel(32);
        let (d, s, now) = (dialled.clone(), said.clone(), servers.clone());
        tokio::spawn(async move {
            let dial = |to: SocketAddr| {
                d.lock().unwrap().push(to);
                let at = SERVERS.iter().position(|s| s.at == to).unwrap();
                let server = now.lock().unwrap()[at];
                let (right, wrong) = acceptors[at].clone();
                async move {
                    match server {
                        Kind::Dead => std::future::pending().await,
                        Kind::Refuses => Err(ErrorKind::ConnectionRefused.into()),
                        _ => {
                            let (ours, theirs) = tokio::io::duplex(16 * 1024);
                            let acceptor = if server == Kind::WrongName {
                                wrong
                            } else {
                                right
                            };
                            tokio::spawn(serve(
                                theirs,
                                acceptor,
                                server,
                                matches!(SERVERS[at].how, How::Https(_)),
                            ));
                            Ok(ours)
                        }
                    }
                }
            };
            run(
                &mut questions,
                &SERVERS,
                || Ok(Some(config)),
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
            self.dials_to(853)
        }

        fn dials_to(&self, port: u16) -> Vec<u8> {
            let dialled = self.dialled.lock().unwrap();
            let last = |a: &SocketAddr| match a.ip() {
                std::net::IpAddr::V4(ip) => ip.octets()[3],
                std::net::IpAddr::V6(_) => 0,
            };
            dialled
                .iter()
                .filter(|a| a.port() == port)
                .map(last)
                .collect()
        }
    }

    fn failed(query: &[u8]) -> Vec<u8> {
        let mut m = query.to_vec();
        m[2..4].copy_from_slice(&[0x81, 0x82]);
        m
    }

    #[tokio::test(start_paused = true)]
    async fn one_connection_serves_every_program() {
        let rig = rig([Kind::Swaps, Kind::Dead, Kind::Dead]);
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
        let rig = rig([Kind::AnswersOnce, Kind::Dead, Kind::Dead]);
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
    async fn a_connection_in_use_outlives_a_pause_and_an_idle_one_ends() {
        let rig = rig([Kind::Tires, Kind::Dead, Kind::Dead]);
        for id in 0..4 {
            let q = query(id, "name");
            assert_eq!(rig.ask(&q).await, answered(&q));
            tokio::time::sleep(Duration::from_secs(110)).await;
        }
        assert_eq!(rig.dials(), [1]);
        // Nothing connects by itself after that, and the next question does.
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert_eq!(rig.dials(), [1]);
        let q = query(9, "name");
        assert_eq!(rig.ask(&q).await, answered(&q));
        assert_eq!(rig.dials(), [1, 1]);
        assert_eq!(*rig.said.lock().unwrap(), [None, None]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_died_in_a_pause_costs_the_next_question_nothing() {
        let rig = rig([Kind::Fades, Kind::Dead, Kind::Dead]);
        for id in 0..2 {
            let (q, start) = (query(id, "name"), Instant::now());
            assert_eq!(rig.ask(&q).await, answered(&q));
            assert!(start.elapsed() < Duration::from_secs(1));
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        assert_eq!(rig.dials(), [1, 1]);
    }

    #[tokio::test(start_paused = true)]
    async fn the_next_server_helps_out() {
        for broken in [
            Kind::Dead,
            Kind::Refuses,
            Kind::WrongName,
            Kind::Closes,
            Kind::Silent,
        ] {
            let rig = rig([broken, Kind::Answers, Kind::Dead]);
            let q = query(1, "name");
            assert_eq!(rig.ask(&q).await, answered(&q));
            // It stays with the one that answered.
            assert_eq!(rig.ask(&q).await, answered(&q));
            assert_eq!(rig.dials(), [1, 9]);
            assert!(rig.said.lock().unwrap().iter().all(Option::is_none));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn port_443_is_used_where_853_is_closed() {
        for closed in [Kind::Dead, Kind::Refuses, Kind::Closes] {
            let kinds = [closed, Kind::Answers, closed, Kind::Answers, closed];
            let rig = rig_with(kinds, &authority(), None);
            let start = Instant::now();
            let q = query(1, "name");
            assert_eq!(rig.ask(&q).await, answered(&q));
            assert!(start.elapsed() < Duration::from_secs(2));
            // Many programs at once, on the one connection, and a question the server does not take.
            let mut waiting = Vec::new();
            for id in 0..20 {
                let q = query(id, if id == 7 { "bad" } else { "name" });
                let want = if id == 7 { failed(&q) } else { answered(&q) };
                waiting.push((want, rig.send(&q).await));
            }
            for (want, mut answer) in waiting {
                assert_eq!(answer.recv().await.unwrap(), want);
            }
            assert_eq!((rig.dials(), rig.dials_to(443)), (vec![1], vec![1]));
            assert_eq!(*rig.said.lock().unwrap(), [None]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn no_server_is_a_failure_that_is_said_and_ends() {
        for (broken, kind) in [
            (Kind::Dead, ErrorKind::TimedOut),
            (Kind::Refuses, ErrorKind::ConnectionRefused),
            (Kind::WrongName, ErrorKind::InvalidData),
            (Kind::Closes, ErrorKind::UnexpectedEof),
            (Kind::Silent, ErrorKind::TimedOut),
        ] {
            let rig = rig_with([broken; 5], &authority(), None);
            let q = query(1, "name");
            assert_eq!(rig.ask(&q).await, failed(&q));
            if broken == Kind::Silent {
                // The program hears of it before all of them were waited for.
                rig.ask(&q).await;
                rig.ask(&q).await;
            }
            assert_eq!(rig.said.lock().unwrap().last(), Some(&Some(kind)));
            *rig.servers.lock().unwrap() = [Kind::Answers; 5];
            tokio::time::sleep(CONNECT).await;
            assert_eq!(rig.ask(&q).await, answered(&q));
            assert_eq!(rig.said.lock().unwrap().last(), Some(&None));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_certificate_of_another_authority_is_refused() {
        let rig = rig_with([Kind::Answers; 5], &authority(), Some(authority().roots));
        let q = query(1, "name");
        assert_eq!(rig.ask(&q).await, failed(&q));
        assert_eq!(
            (rig.dials(), rig.dials_to(443)),
            (vec![1, 9, 8], vec![1, 8])
        );
        assert_eq!(*rig.said.lock().unwrap(), [Some(ErrorKind::InvalidData)]);
    }

    #[tokio::test(start_paused = true)]
    async fn questions_past_the_limit_fail_at_once() {
        let rig = rig([Kind::Dead; 3]);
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

    #[tokio::test(start_paused = true)]
    async fn a_plain_server_that_is_closed_is_passed_over() {
        let at = |n| Server::plain(SocketAddr::from(([192, 0, 2, n], 53)));
        // The last one is never asked: without a certificate check there is no TLS.
        let servers = [at(1), at(2), SERVERS[0]];
        let dialled = Mutex::new(Vec::new());
        let (ask, mut questions) = mpsc::channel(32);
        let dial = |to: SocketAddr| {
            dialled.lock().unwrap().push(to);
            async move {
                if to.ip() != IpAddr::from([192, 0, 2, 2]) {
                    return std::future::pending().await;
                }
                let (ours, mut theirs) = tokio::io::duplex(1024);
                tokio::spawn(async move {
                    while let Some(q) = next(&mut theirs, false).await {
                        reply(&mut theirs, &q, false).await;
                    }
                });
                io::Result::Ok(ours)
            }
        };
        let asking = async {
            for id in 0..3 {
                let (tx, mut rx) = mpsc::channel(1);
                let q = query(id, "name");
                ask.send(Question::new(q.clone(), tx).unwrap())
                    .await
                    .ok()
                    .unwrap();
                assert_eq!(rx.recv().await.unwrap(), answered(&q));
            }
        };
        tokio::select! {
            () = run(&mut questions, &servers, || Ok(None), dial, |_| {}) => panic!("ended"),
            () = asking => {}
        }
        assert_eq!(*dialled.lock().unwrap(), [servers[0].at, servers[1].at]);
    }

    #[test]
    fn http_answers_are_cut_from_any_pieces() {
        let two = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nX: y\r\n\r\nabcHTTP/1.1 503 No\r\ncontent-length:0\r\n\r\n";
        let (mut buf, mut seen) = (Vec::new(), Vec::new());
        for byte in two {
            buf.push(*byte);
            seen.extend(http_answer(&mut buf).unwrap());
        }
        assert_eq!(seen, [(200, b"abc".to_vec()), (503, Vec::new())]);
        assert!(buf.is_empty());
        for bad in [
            "HTTP/1.1 200 OK\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\na",
            "HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
            "HTTP/1.1 +20 OK\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 2\r\n\r\n",
            "HTTP/2 200\r\nContent-Length: 0\r\n\r\n",
            "\r\n\r\n",
            "\u{e9}\r\n\r\n",
        ] {
            assert!(http_answer(&mut bad.into()).is_err(), "{bad:?}");
        }
        // A head without an end is not collected for ever.
        assert!(http_answer(&mut vec![b'a'; MAX_HEAD - 1])
            .unwrap()
            .is_none());
        assert!(http_answer(&mut vec![b'a'; MAX_HEAD]).is_err());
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
