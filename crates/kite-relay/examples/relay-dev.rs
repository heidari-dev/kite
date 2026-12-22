//! Serves the relay on a TCP port, so the desktop side can be tested without a phone.
//!
//! Usage: `cargo run --release -p kite-relay --example relay-dev -- [ADDR] [--allow-loopback] [--refuse-external] [--echo] [--android]`
//! ADDR defaults to 127.0.0.1:7000. `--allow-loopback` lets tests reach servers on this machine;
//! `--refuse-external` refuses every other target, for a test whose computer is also the relay's.
//! `--echo` is for such a test too, when it needs an answer: no target is ever connected to, data for
//! 203.0.113.0/24 and UDP come straight back, every DNS query is answered "refused", and other
//! targets are refused. Of the echoing addresses .201 refuses, .202 never answers, as after the phone's
//! 10 s, and .203 takes 300 ms.
//! `--android` pairs as the Android app does over WiFi: the computer shows the code. Standard input is
//! the phone's user: `open` picks WiFi, six digits are the code typed on the phone.
//! On Unix SIGUSR1 turns it off the way a phone's user does: every tunnel, also a later one, ends with
//! a goodbye.
//! The relay key and the paired computers live only as long as the process: pairing stays open
//! until the first computer runs `kite pair`, and the code is printed where a phone would show it.

use kite_relay::{noise, pair, udpgw, Config};
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

fn main() -> std::io::Result<()> {
    let mut addr = "127.0.0.1:7000".to_string();
    let mut cfg = Config::default();
    let mut echo = false;
    let mut android = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--allow-loopback" => cfg.allow_loopback = true,
            "--refuse-external" => cfg.refuse_external = true,
            "--echo" => echo = true,
            "--android" => android = true,
            _ => addr = arg,
        }
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        // Name lookups run on blocking threads; the default allows 512 of them.
        .max_blocking_threads(8)
        .build()?;
    let key = Arc::new(noise::StaticKey::generate()?);
    let pairing = Arc::new(pair::Pairing::new(Vec::new()));
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind(&addr).await?;
        println!("relay-dev listening on {}", listener.local_addr()?);
        let shown = pairing.clone();
        if android {
            pairing.set_usb_foreground(true);
            std::thread::spawn(move || {
                for line in io::stdin().lines().map_while(Result::ok) {
                    if line.trim() == "open" {
                        shown.open();
                    } else if let Some((id, ..)) = shown.usb_request() {
                        println!(
                            "code matches: {:?}",
                            shown.answer_usb(id, Some(line.trim()))
                        );
                    }
                }
            });
        } else {
            tokio::spawn(async move {
                let mut last = None;
                loop {
                    // A phone opens pairing when the user asks; relay-dev keeps it open until the
                    // first computer pairs.
                    if shown.peers().is_empty() {
                        shown.open();
                    }
                    // No user to ask here: allow whoever pairs.
                    if let Some(key) = shown.request() {
                        shown.answer(&key, true);
                    }
                    let code = shown.pairing_code();
                    if code.is_some() && code != last {
                        println!("pairing code {}", code.as_deref().unwrap_or_default());
                    }
                    last = code;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            });
        }
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let (mut off, pairing) = (signal(SignalKind::user_defined1())?, pairing.clone());
            tokio::spawn(async move {
                off.recv().await;
                pairing.leave();
            });
        }
        loop {
            let (tunnel, peer) = match listener.accept().await {
                Ok(accepted) => {
                    let _ = accepted.0.set_nodelay(true);
                    let _ = kite_relay::wifi::notice_a_lost_peer(&accepted.0);
                    accepted
                }
                Err(e) => {
                    eprintln!("accept: {e}");
                    continue;
                }
            };
            let cfg = cfg.clone();
            let key = key.clone();
            let pairing = pairing.clone();
            tokio::spawn(async move {
                let served = async {
                    let session = if android {
                        pair::accept_android(tunnel, &key, &pairing).await?
                    } else {
                        pair::accept(tunnel, &key, &pairing).await?
                    };
                    let Some(session) = session else {
                        return Ok(());
                    };
                    if echo {
                        return serve_echo(session).await;
                    }
                    pair::serve(session, cfg, &pairing).await
                };
                if let Err(e) = served.await {
                    eprintln!("{peer}: {e}");
                }
            });
        }
    })
}

/// The relay's side of the tunnel for `--echo`.
async fn serve_echo<T: AsyncRead + AsyncWrite + Unpin>(session: T) -> io::Result<()> {
    let cfg = yamux::Config::default();
    let mut conn = yamux::Connection::new(session.compat(), cfg, yamux::Mode::Server);
    while let Some(stream) = poll_fn(|cx| conn.poll_next_inbound(cx)).await {
        let stream = stream.map_err(io::Error::other)?;
        tokio::spawn(async move {
            let _ = answer(stream.compat()).await;
        });
    }
    Ok(())
}

/// Takes one SOCKS5 CONNECT and answers for its target.
async fn answer<S: AsyncRead + AsyncWrite + Unpin>(mut s: S) -> io::Result<()> {
    s.read_u8().await?;
    let mut methods = vec![0; s.read_u8().await?.into()];
    s.read_exact(&mut methods).await?;
    s.write_all(&[5, 0]).await?;
    let mut head = [0; 4];
    s.read_exact(&mut head).await?;
    let ip = match head[3] {
        1 => IpAddr::from(s.read_u32().await?.to_be_bytes()),
        4 => IpAddr::from(s.read_u128().await?.to_be_bytes()),
        _ => return Ok(()),
    };
    let target = SocketAddr::new(ip, s.read_u16().await?);
    let dns = target.port() == 53;
    let echoed = match ip {
        IpAddr::V4(v4) => v4.octets()[..3] == [203, 0, 113] || target == udpgw::ADDR,
        IpAddr::V6(_) => false,
    };
    let code = match ip {
        IpAddr::V4(v4) if echoed && v4.octets()[3] == 201 => 5,
        IpAddr::V4(v4) if echoed && v4.octets()[3] == 202 => {
            tokio::time::sleep(Duration::from_secs(10)).await;
            4
        }
        IpAddr::V4(v4) if echoed && v4.octets()[3] == 203 => {
            tokio::time::sleep(Duration::from_millis(300)).await;
            0
        }
        _ if dns || echoed => 0,
        _ => 2,
    };
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    if dns {
        loop {
            let len = s.read_u16().await?;
            let mut msg = vec![0; len.into()];
            s.read_exact(&mut msg).await?;
            let Some(flags) = msg.get_mut(2..4) else {
                return Ok(());
            };
            // A response to this query, refused.
            flags[0] |= 0x80;
            flags[1] = flags[1] & 0xf0 | 5;
            s.write_all(&len.to_be_bytes()).await?;
            s.write_all(&msg).await?;
        }
    }
    if echoed && code == 0 {
        let (mut r, mut w) = tokio::io::split(s);
        tokio::io::copy(&mut r, &mut w).await?;
        w.shutdown().await?;
    }
    Ok(())
}
