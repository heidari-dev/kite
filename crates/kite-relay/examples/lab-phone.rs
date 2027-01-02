//! A phone for tests, on the computer under test. Its connections are bound to the card's address, so that
//! they do not enter the tunnel. Plain lookups are answered from a table, since port 53 is guarded.
//! lab-phone CARD_IP LISTEN NAMES_FILE RULES_FILE LOG_FILE [usb] [old] [name=NAME]
//! Rules, one a line: `closed IP PORT|*`, `delay MS`, `away` (no goodbye), `off` (the user turned it off).
//! Standard input is the phone's user: `open`, `connect`, `cancel`, `name NAME`, `front`, `back`, or a code.
//! 203.0.113.0/24 echoes. `old` shows the code on the phone, as a phone without the newer pairing does.
use kite_relay::{noise, pair};
use std::collections::HashMap;
use std::future::poll_fn;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::sleep;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

#[derive(Default, Clone)]
struct Rules {
    closed: Vec<(IpAddr, Option<u16>)>,
    delay: u64,
    away: bool,
    off: bool,
}

fn read(file: &str) -> Rules {
    let mut r = Rules::default();
    for line in std::fs::read_to_string(file).unwrap_or_default().lines() {
        let w: Vec<_> = line.split_whitespace().collect();
        match w[..] {
            ["closed", ip, port] => r.closed.push((ip.parse().unwrap(), port.parse().ok())),
            ["delay", ms] => r.delay = ms.parse().unwrap(),
            ["away"] => r.away = true,
            ["off"] => r.off = true,
            _ => {}
        }
    }
    r
}

#[derive(Clone)]
struct Log(Arc<Mutex<(std::fs::File, std::time::Instant)>>);

impl Log {
    fn say(&self, what: impl std::fmt::Display) {
        let mut l = self.0.lock().unwrap();
        let at = l.1.elapsed().as_millis();
        let _ = writeln!(l.0, "{at} {what}");
        let _ = l.0.flush();
    }
}

/// The name that is asked for, and the answer.
fn answer(q: &[u8], names: &HashMap<String, Ipv4Addr>) -> Option<(String, Vec<u8>)> {
    let (mut at, mut name) = (12, String::new());
    while *q.get(at)? != 0 {
        let n = q[at] as usize;
        name += &String::from_utf8_lossy(q.get(at + 1..=at + n)?).to_lowercase();
        name.push('.');
        at += n + 1;
    }
    let kind = *q.get(at + 2)?;
    let mut m = q.get(..at + 5)?.to_vec();
    m[2] |= 0x80;
    m[3] = 0x80;
    m[6..12].fill(0);
    let name = name.trim_end_matches('.').to_string();
    match names.get(&name) {
        Some(ip) if kind == 1 => {
            m[7] = 1;
            m.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 150, 0, 4]);
            m.extend(ip.octets());
        }
        Some(_) => {}
        None => m[3] |= 3,
    }
    Some((name, m))
}

struct Phone {
    card: Ipv4Addr,
    names: HashMap<String, Ipv4Addr>,
    rules: String,
    log: Log,
    usb: bool,
    old: bool,
    key: noise::StaticKey,
    pairing: Arc<pair::Pairing>,
}

fn names(file: &str) -> HashMap<String, Ipv4Addr> {
    let all = std::fs::read_to_string(file).unwrap_or_default();
    let line = |l: &str| {
        let (n, i) = l.trim().split_once(' ')?;
        Some((n.into(), i.trim().parse().ok()?))
    };
    all.lines().filter_map(line).collect()
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let a: Vec<_> = std::env::args().collect();
    let names = names(&a[3]);
    let log = Log(Arc::new(Mutex::new((
        std::fs::File::create(&a[5])?,
        std::time::Instant::now(),
    ))));
    let has = |flag: &str| a[6..].iter().any(|x| x == flag);
    let pairing = Arc::new(pair::Pairing::new(Vec::new()));
    if let Some(name) = a[6..].iter().find_map(|x| x.strip_prefix("name=")) {
        pairing.set_name(&name.replace('_', " "));
    }
    let phone = Arc::new(Phone {
        card: a[1].parse().unwrap(),
        names,
        rules: a[4].clone(),
        log: log.clone(),
        usb: has("usb"),
        old: has("old"),
        key: noise::StaticKey::generate()?,
        pairing: pairing.clone(),
    });
    pairing.set_usb_foreground(true);

    let (user, said) = (pairing.clone(), log.clone());
    std::thread::spawn(move || {
        for line in io::stdin().lines().map_while(Result::ok) {
            let line = line.trim();
            match line {
                "open" => user.open(),
                "connect" => said.say(format!("asked to connect: {}", user.request_connect())),
                "cancel" => user.cancel_request(),
                "front" => user.set_usb_foreground(true),
                "back" => user.set_usb_foreground(false),
                l if l.starts_with("name ") => user.set_name(&l[5..]),
                code => {
                    let r = user
                        .usb_request()
                        .map(|(id, ..)| user.answer_usb(id, Some(code)));
                    said.say(format!("typed: {r:?}"));
                }
            }
        }
    });
    let (watched, said) = (phone.clone(), log.clone());
    tokio::spawn(async move {
        let (mut last, mut asked) = (None, None);
        loop {
            let p = &watched.pairing;
            if watched.old {
                if p.peers().is_empty() {
                    p.open();
                }
                if let Some(k) = p.request() {
                    p.answer(&k, true);
                }
            }
            let code = p.pairing_code();
            if code.is_some() && code != last {
                said.say(format!("pairing code {}", code.as_deref().unwrap()));
            }
            last = code;
            let now = p.usb_request().map(|(id, _, done)| (id, done));
            if now != asked {
                said.say(format!("code entry: {now:?}, paired {}", p.peers().len()));
            }
            asked = now;
            sleep(Duration::from_millis(100)).await;
        }
    });

    loop {
        while matches!(read(&phone.rules), Rules { away, off, .. } if away || off) {
            sleep(Duration::from_millis(50)).await;
        }
        let listener = tokio::net::TcpListener::bind(&a[2]).await?;
        log.say("sharing");
        let (leave, left) = watch::channel(false);
        let mut tunnels = tokio::task::JoinSet::new();
        let off = loop {
            tokio::select! {
                Ok((tunnel, _)) = listener.accept() => {
                    let _ = tunnel.set_nodelay(true);
                    tunnels.spawn(tunnel_of(phone.clone(), tunnel, left.clone()));
                }
                Some(_) = tunnels.join_next() => {}
                () = sleep(Duration::from_millis(50)) => {
                    let r = read(&phone.rules);
                    if r.away || r.off { break r.off; }
                }
            }
        };
        drop(listener);
        if off {
            leave.send_replace(true);
            let _ = tokio::time::timeout(Duration::from_millis(1500), async {
                while tunnels.join_next().await.is_some() {}
            })
            .await;
        }
        log.say(if off { "turned off" } else { "away" });
    }
}

async fn tunnel_of(
    phone: Arc<Phone>,
    tunnel: tokio::net::TcpStream,
    mut left: watch::Receiver<bool>,
) {
    let (key, pairing) = (&phone.key, &*phone.pairing);
    let session = if phone.old {
        pair::accept(tunnel, key, pairing).await
    } else if phone.usb {
        pair::accept_android_usb(tunnel, key, pairing).await
    } else {
        pair::accept_android(tunnel, key, pairing).await
    };
    let s = match session {
        Ok(Some(s)) => s,
        Ok(None) => return,
        Err(e) => return phone.log.say(format!("refused: {e}")),
    };
    phone.log.say("tunnel up");
    let mut conn =
        yamux::Connection::new(s.compat(), yamux::Config::default(), yamux::Mode::Server);
    let mut streams = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            next = poll_fn(|cx| conn.poll_next_inbound(cx)) => match next {
                Some(Ok(stream)) => {
                    let phone = phone.clone();
                    streams.spawn(async move { let _ = one(stream.compat(), &phone).await; });
                }
                _ => return phone.log.say("tunnel ended"),
            },
            Some(_) = streams.join_next() => {}
            _ = left.wait_for(|l| *l) => break,
        }
    }
    drop(streams);
    let goodbye = async {
        let stream = poll_fn(|cx| conn.poll_new_outbound(cx)).await;
        let mut stream = stream.map_err(io::Error::other)?.compat();
        stream.write_all(&[0]).await?;
        while let Some(Ok(_)) = poll_fn(|cx| conn.poll_next_inbound(cx)).await {}
        io::Result::Ok(())
    };
    let _ = tokio::time::timeout(Duration::from_secs(1), goodbye).await;
    phone.log.say("tunnel left");
}

/// UDP: every CONN_ID gets a socket. A target named in UDP_MAP (`FROM=TO`) is reached under another address.
async fn udp(s: impl AsyncRead + AsyncWrite + Unpin, phone: &Phone) -> io::Result<()> {
    let map = std::env::var("UDP_MAP").unwrap_or_default();
    let map: Option<(Ipv4Addr, Ipv4Addr)> = map
        .split_once('=')
        .and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)));
    let (mut r, mut w) = tokio::io::split(s);
    let (back, mut answers) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
    let mut sockets = HashMap::<u16, (SocketAddr, Arc<tokio::net::UdpSocket>)>::new();
    let mut tasks = tokio::task::JoinSet::new();
    let write = async {
        while let Some(f) = answers.recv().await {
            w.write_all(&f).await?;
            w.flush().await?;
        }
        io::Result::Ok(())
    };
    let read = async {
        loop {
            let mut f = vec![0; r.read_u16().await?.into()];
            r.read_exact(&mut f).await?;
            let id = u16::from_be_bytes([f[1], f[2]]);
            match (f[0], f.get(3)) {
                (1, _) => {
                    let _ = back.send(vec![0, 3, 1, f[1], f[2]]).await;
                }
                (2, Some(1)) => {
                    let ip = Ipv4Addr::new(f[4], f[5], f[6], f[7]);
                    let to = SocketAddr::new(ip.into(), u16::from_be_bytes([f[8], f[9]]));
                    let known = sockets
                        .get(&id)
                        .filter(|(t, _)| *t == to)
                        .map(|s| s.1.clone());
                    let socket = match known {
                        Some(s) => s,
                        None => {
                            phone.log.say(format!("udp {to}"));
                            let real = map.filter(|m| m.0 == ip).map_or(ip, |m| m.1);
                            let s = Arc::new(tokio::net::UdpSocket::bind("0.0.0.0:0").await?);
                            s.connect((real, to.port())).await?;
                            sockets.insert(id, (to, s.clone()));
                            let (back, head, s2) = (back.clone(), f[..10].to_vec(), s.clone());
                            tasks.spawn(async move {
                                let mut buf = vec![0; 65535];
                                while let Ok(n) = s2.recv(&mut buf).await {
                                    let mut a = ((head.len() + n) as u16).to_be_bytes().to_vec();
                                    a.extend(&head);
                                    a.extend(&buf[..n]);
                                    if back.send(a).await.is_err() {
                                        break;
                                    }
                                }
                            });
                            s
                        }
                    };
                    let _ = socket.send(&f[10..]).await;
                }
                (4, _) => {
                    sockets.remove(&id);
                }
                _ => {}
            }
        }
    };
    let r: io::Result<()> = tokio::select! { r = read => r, r = write => r };
    r
}

async fn one(mut s: impl AsyncRead + AsyncWrite + Unpin, phone: &Phone) -> io::Result<()> {
    if s.read_u8().await? == kite_relay::OWN {
        // Tells of its VPN, which is on while the rules say `vpn`.
        let what = s.read_u8().await?;
        if what != kite_relay::TELL_NET {
            return Ok(());
        }
        s.write_all(&[kite_relay::OWN, what]).await?;
        let mut told = None;
        loop {
            let on = std::fs::read_to_string(&phone.rules)?
                .lines()
                .any(|l| l.trim() == "vpn");
            if told.replace(on) != Some(on) {
                s.write_u8(on.into()).await?;
                s.flush().await?;
            }
            sleep(Duration::from_millis(100)).await;
        }
    }
    let mut methods = vec![0; s.read_u8().await?.into()];
    s.read_exact(&mut methods).await?;
    s.write_all(&[5, 0]).await?;
    s.flush().await?;
    let mut head = [0; 4];
    s.read_exact(&mut head).await?;
    let rules = read(&phone.rules);
    // A program that uses the proxy may leave the name to the phone.
    let (ip, port) = match head[3] {
        1 => (
            Some(IpAddr::from(s.read_u32().await?.to_be_bytes())),
            s.read_u16().await?,
        ),
        3 => {
            let mut name = vec![0; s.read_u8().await?.into()];
            s.read_exact(&mut name).await?;
            let name = String::from_utf8_lossy(&name).to_string();
            let port = s.read_u16().await?;
            phone.log.say(format!("name {name}:{port}"));
            let ip = name
                .parse()
                .ok()
                .or(phone.names.get(&name).map(|i| (*i).into()));
            (ip, port)
        }
        _ => return Ok(()),
    };
    let Some(ip) = ip else {
        s.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return s.flush().await;
    };
    let to = SocketAddr::new(ip, port);
    if to == kite_relay::LIMIT_ADDR {
        return Ok(());
    }
    phone.log.say(format!("stream {to}"));
    if to == kite_relay::udpgw::ADDR {
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        s.flush().await?;
        if std::env::var_os("REAL").is_some() {
            return kite_relay::udpgw::serve(s, &kite_relay::Config::default()).await;
        }
        return udp(s, phone).await;
    }
    let closed = |(i, p): &(IpAddr, Option<u16>)| *i == ip && p.is_none_or(|p| p == port);
    if rules.closed.iter().any(closed) {
        sleep(Duration::from_secs(10)).await;
        s.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return s.flush().await;
    }
    sleep(Duration::from_millis(2 * rules.delay)).await;
    if port == 53 {
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        s.flush().await?;
        loop {
            let mut q = vec![0; s.read_u16().await?.into()];
            s.read_exact(&mut q).await?;
            let now = names(&std::env::args().nth(3).unwrap());
            let Some((name, m)) = answer(&q, &now) else {
                return Ok(());
            };
            phone.log.say(format!("lookup {name}"));
            sleep(Duration::from_millis(2 * rules.delay)).await;
            s.write_u16(m.len() as u16).await?;
            s.write_all(&m).await?;
            s.flush().await?;
        }
    }
    let map = std::env::var("UDP_MAP").unwrap_or_default();
    let real = map
        .split_once('=')
        .filter(|(from, _)| from.parse() == Ok(ip))
        .and_then(|(_, to)| to.parse().ok());
    if matches!((real, ip), (None, IpAddr::V4(v4)) if v4.octets()[..3] == [203, 0, 113]) {
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        s.flush().await?;
        let (mut r, mut w) = tokio::io::split(s);
        tokio::io::copy(&mut r, &mut w).await?;
        return w.shutdown().await;
    }
    let socket = tokio::net::TcpSocket::new_v4()?;
    if real.is_none() {
        socket.bind((phone.card, 0).into())?;
    }
    let to = SocketAddr::new(real.unwrap_or(ip), port);
    let out = tokio::time::timeout(Duration::from_secs(10), socket.connect(to)).await;
    let Ok(Ok(mut out)) = out else {
        s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return s.flush().await;
    };
    let _ = out.set_nodelay(true);
    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    s.flush().await?;
    tokio::io::copy_bidirectional(&mut s, &mut out).await?;
    Ok(())
}
