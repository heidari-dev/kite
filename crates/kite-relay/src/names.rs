//! The phone looks names up for the computer, as for its own apps: DNS over TCP on a reserved address of
//! the tunnel, answered by the phone's own resolver. For networks that let no public resolver through.
//! Only addresses: the system gives nothing else.

use crate::Config;
use std::io;
use std::net::IpAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;

/// Longest question taken; real ones are below 300 bytes.
const MAX_QUESTION: usize = 512;
/// Questions of one stream looked up at once; the next waits.
const MAX_AT_ONCE: usize = 8;
/// Lookups the system works on for all streams together. It does not stop one that nobody waits for any more,
/// so each counts until the system is done with it.
static LOOKUPS: Semaphore = Semaphore::const_new(32);
/// Most addresses in an answer.
const MAX_ADDRESSES: usize = 16;
const HEADER: usize = 12;
/// How long the computer may keep an answer. The system does not say how long its own is good.
const TTL: u32 = 30;
pub(crate) const A: u16 = 1;
pub(crate) const AAAA: u16 = 28;
/// Longest answer taken from a VPN's name server.
pub(crate) const MAX_ANSWER: usize = 4096;

const SERVFAIL: u8 = 2;
const REFUSED: u8 = 5;

/// Answers questions, each led by its 2-byte length, until the computer closes the stream.
pub(crate) async fn serve<S>(stream: S, cfg: &Config) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut r, mut w) = tokio::io::split(stream);
    let (tx, mut answers) = mpsc::channel::<Vec<u8>>(MAX_AT_ONCE);
    let asked = async move {
        let mut running = JoinSet::new();
        loop {
            while running.len() >= MAX_AT_ONCE {
                running.join_next().await;
            }
            let len = match r.read_u16().await {
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                len => usize::from(len?),
            };
            if len > MAX_QUESTION {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut message = vec![0; len];
            r.read_exact(&mut message).await?;
            let question = Question::parse(&message).ok_or(io::ErrorKind::InvalidData)?;
            let (tx, cfg) = (tx.clone(), cfg.clone());
            running.spawn(async move {
                let _ = tx.send(question.look_up(&cfg).await).await;
            });
        }
        while running.join_next().await.is_some() {}
        Ok(())
    };
    let told = async {
        while let Some(message) = answers.recv().await {
            w.write_u16(message.len() as u16).await?;
            w.write_all(&message).await?;
            w.flush().await?;
        }
        w.shutdown().await
    };
    tokio::try_join!(asked, told).map(drop)
}

/// A query with one question.
pub(crate) struct Question {
    /// The header and the question, without what came after it.
    message: Vec<u8>,
    /// None for a name that no host has.
    name: Option<String>,
    kind: u16,
    class: u16,
}

impl Question {
    /// None if `m` is not a DNS query with one question.
    pub(crate) fn parse(m: &[u8]) -> Option<Self> {
        let header = m.get(..HEADER)?;
        // A standard query, with one question.
        if header[2] & 0xf8 != 0 || header[4..6] != [0, 1] {
            return None;
        }
        let mut at = HEADER;
        let mut name = String::new();
        let mut valid = true;
        loop {
            let len = usize::from(*m.get(at)?);
            at += 1;
            match len {
                0 => break,
                // A pointer has nothing to point to here.
                64.. => return None,
                _ => {}
            }
            for byte in m.get(at..at + len)? {
                valid &= byte.is_ascii_alphanumeric() || b"-_".contains(byte);
                name.push(char::from(*byte));
            }
            name.push('.');
            at += len;
        }
        let end = m.get(at..at + 4)?;
        Some(Self {
            message: m[..at + 4].to_vec(),
            // With the last dot, so that the phone's own domains are not tried as well.
            name: (valid && (2..=254).contains(&name.len())).then_some(name),
            kind: u16::from_be_bytes([end[0], end[1]]),
            class: u16::from_be_bytes([end[2], end[3]]),
        })
    }

    async fn look_up(&self, cfg: &Config) -> Vec<u8> {
        let Some(name) = self.name.as_deref().filter(|_| self.class == 1) else {
            return self.answer(REFUSED, &[]);
        };
        if cfg.refuse_external {
            return self.answer(SERVFAIL, &[]);
        }
        if !matches!(self.kind, A | AAAA) {
            // "There is none of that kind" makes programs go on with the addresses.
            return self.answer(0, &[]);
        }
        let Ok(slot) = LOOKUPS.try_acquire() else {
            return self.answer(SERVFAIL, &[]);
        };
        let (name, kind) = (name.to_owned(), self.kind);
        let (steady, net) = (cfg.steady.clone(), cfg.net.clone());
        let found = async {
            let way = steady.way(&net).await;
            // On its own, so that the slot is kept until the system is done.
            let found = tokio::spawn(async move {
                let _slot = slot;
                way.look_up(&name, Some(kind)).await
            });
            found.await?
        };
        let Ok(Ok(found)) = tokio::time::timeout(cfg.connect_timeout, found).await else {
            // The system does not say whether the name is unknown or nobody answered.
            return self.answer(SERVFAIL, &[]);
        };
        let addresses: Vec<IpAddr> = found
            .into_iter()
            .filter(|ip| ip.is_ipv4() == (self.kind == A) && cfg.allows(*ip))
            .take(MAX_ADDRESSES)
            .collect();
        self.answer(0, &addresses)
    }

    pub(crate) fn answer(&self, code: u8, addresses: &[IpAddr]) -> Vec<u8> {
        let mut m = self.message.clone();
        // An answer, "recursion desired" as it was asked, and recursion is available.
        m[2] = m[2] & 1 | 0x80;
        m[3] = 0x80 | code;
        m[6..HEADER].fill(0);
        m[7] = addresses.len() as u8;
        for ip in addresses {
            // The name of the question, by its place.
            m.extend_from_slice(&[0xc0, HEADER as u8]);
            m.extend_from_slice(&self.kind.to_be_bytes());
            m.extend_from_slice(&self.class.to_be_bytes());
            m.extend_from_slice(&TTL.to_be_bytes());
            match ip {
                IpAddr::V4(ip) => {
                    m.extend_from_slice(&[0, 4]);
                    m.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    m.extend_from_slice(&[0, 16]);
                    m.extend_from_slice(&ip.octets());
                }
            }
        }
        m
    }
}

/// A query for `name`; `None` if that is not a name.
pub(crate) fn query(id: u16, name: &str, kind: u16) -> Option<Vec<u8>> {
    let mut m = id.to_be_bytes().to_vec();
    // Recursion desired, and one question.
    m.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        let len = u8::try_from(label.len()).ok()?;
        if !(1..64).contains(&len) {
            return None;
        }
        m.push(len);
        m.extend_from_slice(label.as_bytes());
    }
    m.push(0);
    m.extend_from_slice(&kind.to_be_bytes());
    m.extend_from_slice(&[0, 1]);
    (m.len() <= MAX_QUESTION).then_some(m)
}

/// The addresses in a server's answer to `question`, of the kind that was asked. `None` if it is no such answer,
/// or says that there is no such name.
pub(crate) fn addresses(question: &[u8], answer: &[u8]) -> Option<Vec<IpAddr>> {
    let header = answer.get(..HEADER)?;
    // An answer, and no error.
    if header[2] & 0x80 == 0 || header[3] & 15 != 0 || header[4..6] != [0, 1] {
        return None;
    }
    let asked = question.get(HEADER..)?;
    let same = answer.get(HEADER..question.len())?;
    if !same.eq_ignore_ascii_case(asked) {
        return None;
    }
    let kind = asked.get(asked.len().checked_sub(4)?..)?;
    let mut at = question.len();
    let mut found = Vec::new();
    for _ in 0..u16::from_be_bytes([header[6], header[7]]) {
        // Cut off: what came before is good.
        let Some((next, record, data)) = record(answer, at) else {
            break;
        };
        at = next;
        if record != kind {
            continue;
        }
        if let Ok(ip) = <[u8; 4]>::try_from(data) {
            found.push(ip.into());
        } else if let Ok(ip) = <[u8; 16]>::try_from(data) {
            found.push(ip.into());
        }
        if found.len() == MAX_ADDRESSES {
            break;
        }
    }
    Some(found)
}

/// The record of `m` at `at`: where the next one is, its type and class, and its data.
fn record(m: &[u8], mut at: usize) -> Option<(usize, &[u8], &[u8])> {
    loop {
        match usize::from(*m.get(at)?) {
            0 => {
                at += 1;
                break;
            }
            // A pointer ends the name. Where to does not matter: the servers follow aliases.
            0xc0.. => {
                at += 2;
                break;
            }
            64.. => return None,
            len => at += 1 + len,
        }
    }
    let head = m.get(at..at + 10)?;
    let start = at + 10;
    let end = start + usize::from(u16::from_be_bytes([head[8], head[9]]));
    Some((end, &head[..4], m.get(start..end)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_servers_answer_is_read_up_to_where_it_makes_sense() {
        let q = super::query(7, "www.Example.com.", A).unwrap();
        assert!(super::query(7, "a..b", A).is_none() && super::query(7, "", A).is_none());
        let parsed = Question::parse(&q).unwrap();
        let two = ["25.1.1.1", "25.1.1.2"].map(|ip| ip.parse().unwrap());
        let mut full = parsed.answer(0, &two);
        assert_eq!(addresses(&q, &full).unwrap(), two);
        for cut in 0..full.len() {
            let found = addresses(&q, &full[..cut]);
            assert!(found.is_none_or(|found| two.starts_with(&found)), "{cut}");
        }
        // An alias in front, with a name that is spelled out.
        let alias = [&b"\x01a\0\0\x05\0\x01\0\0\0\x09\0\x02\xc0\x0c"[..]].concat();
        full.splice(q.len()..q.len(), alias);
        full[7] = 3;
        assert_eq!(addresses(&q, &full).unwrap(), two);
        // No such name, another question, not an answer.
        assert!(addresses(&q, &parsed.answer(3, &[])).is_none());
        assert!(addresses(&super::query(7, "other.example", A).unwrap(), &full).is_none());
        assert!(addresses(&q, &q).is_none());
    }

    fn query(name: &str, kind: u16) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&kind.to_be_bytes());
        m.extend_from_slice(&[0, 1]);
        m
    }

    async fn ask(cfg: &Config, queries: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let (mut computer, phone) = tokio::io::duplex(4096);
        let mut answers = Vec::new();
        let talk = async {
            for q in queries {
                computer.write_u16(q.len() as u16).await.unwrap();
                computer.write_all(q).await.unwrap();
            }
            computer.shutdown().await.unwrap();
            while let Ok(len) = computer.read_u16().await {
                let mut m = vec![0; usize::from(len)];
                computer.read_exact(&mut m).await.unwrap();
                answers.push(m);
            }
        };
        let (served, ()) = tokio::join!(serve(phone, cfg), talk);
        served.unwrap();
        answers
    }

    /// The tests share the lookups too, so one at a time.
    static ALONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn the_phones_own_addresses_are_not_told_and_lookups_are_capped() {
        let _alone = ALONE.lock().await;
        let ask = || async {
            let answers = ask(&Config::default(), &[query("localhost", A)]).await;
            assert_eq!(answers.len(), 1);
            answers[0][..8].to_vec()
        };
        // No error, and no address.
        assert_eq!(ask().await, [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0]);
        let _taken = LOOKUPS.acquire_many(32).await.unwrap();
        assert_eq!(ask().await, [0x12, 0x34, 0x81, 0x82, 0, 1, 0, 0]);
    }

    #[tokio::test]
    async fn names_are_looked_up_as_the_phone_does() {
        let _alone = ALONE.lock().await;
        let cfg = Config {
            allow_loopback: true,
            ..Config::default()
        };
        let q = query("localhost", A);
        let kinds = [q.clone(), query("localhost", 65), query("a b", A)];
        let answers = ask(&cfg, &kinds).await;
        let of = |q: &[u8]| {
            let same = |m: &&Vec<u8>| m[HEADER..].starts_with(&q[HEADER..]);
            answers.iter().find(same).unwrap().clone()
        };
        let mut want = q.clone();
        want[2..4].copy_from_slice(&[0x81, 0x80]);
        want[7] = 1;
        want.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1]);
        assert_eq!(of(&q), want);
        // Another kind: none of it. No host's name: refused.
        assert_eq!(of(&kinds[1])[2..8], [0x81, 0x80, 0, 1, 0, 0]);
        assert_eq!(of(&kinds[2])[2..8], [0x81, 0x85, 0, 1, 0, 0]);
    }

    #[tokio::test]
    async fn what_is_not_a_query_ends_the_stream() {
        let good = query("example.com", A);
        assert!(Question::parse(&good).is_some());
        for cut in 0..good.len() {
            assert!(Question::parse(&good[..cut]).is_none(), "{cut}");
        }
        for (at, byte) in [(2, 0x80), (2, 0x08), (5, 0), (5, 2), (12, 0xc0), (12, 64)] {
            let mut m = good.clone();
            m[at] = byte;
            assert!(Question::parse(&m).is_none(), "{at}");
        }
        let long = [&[63][..], &[b'a'; 63]].concat().repeat(5);
        let long = [&good[..12], &long, &[0, 0, 1, 0, 1]].concat();
        assert!(Question::parse(&long).unwrap().name.is_none());
        let (mut computer, phone) = tokio::io::duplex(4096);
        computer.write_u16(MAX_QUESTION as u16 + 1).await.unwrap();
        assert!(serve(phone, &Config::default()).await.is_err());
    }
}
