//! A stand-in for the daemon, to look at the window in every state without a phone.
//!
//!     cargo run -p kite-desktop --example fake-daemon -- /tmp/fake.sock /tmp/fake.json
//!     KITE_SOCKET=/tmp/fake.sock cargo run -p kite-desktop     (a debug build)
//!
//! On Windows the first argument is a pipe name, such as `\\.\pipe\kite-fake`. Pairing there
//! goes through the installed app and Windows consent, so the fake daemon cannot show it.
//!
//! The JSON file is read again for each request, so editing it changes what the window shows. Its
//! keys match the daemon's response fields. Set `probe_paired` to false or true to simulate an
//! available phone, and `pair_requested` to true for one that asks to pair. `nearby` lists paired
//! phones to pick from, and `new_phone` is the address of a new one beside them. For a desktop code,
//! set `fingerprint` and `display_pairing` (an attempt ID and a six-digit code); the phone then
//! "accepts" at once with `phone_fingerprint`, and Done answers with `peers`. Settings lists
//! `paired_phones`. A missing field gives an empty answer.

use kite_ipc::{read_line, Request, Response, MAX_REQUEST};
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixListener;

/// `totals` are the byte counters: the `stats` of the file give how much they grow with each
/// `stats` request, so a steady poll shows a steady speed.
fn answer(state: &serde_json::Value, req: &Request, totals: &mut [u64; 2]) -> Response {
    let mut r = serde_json::json!({ "ok": true });
    let key = match req {
        Request::Status {} => "status",
        Request::Stats {} => "stats",
        Request::Devices {} => "devices",
        Request::Peers {} => {
            r["paired_phones"] = state.get("paired_phones").cloned().unwrap_or_default();
            "peers"
        }
        Request::Pair { .. } | Request::PairDisplayAnswer { allow: true, .. } => "peers",
        Request::Probe { .. } => {
            // A phone that answers always says whether it asks to pair.
            if state.get("probe_paired").is_some() {
                r["pair_requested"] = state.get("pair_requested").cloned().unwrap_or(false.into());
            }
            for field in ["nearby", "new_phone"] {
                if let Some(value) = state.get(field) {
                    r[field] = value.clone();
                }
            }
            "probe_paired"
        }
        Request::PairStart { .. } => "fingerprint",
        Request::PairDisplayStart { .. } | Request::PairDisplayWifiStart { .. } => {
            r["display_pairing"] = state["display_pairing"].clone();
            "fingerprint"
        }
        Request::PairDisplayWait { .. } => {
            r["fingerprint"] = state["phone_fingerprint"].clone();
            ""
        }
        _ => "",
    };
    if let (Request::Stats {}, Some(stats)) = (req, state.get("stats")) {
        for (total, field) in totals.iter_mut().zip(["bytes_up", "bytes_down"]) {
            *total += stats
                .get(field)
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
        }
        let mut stats = stats.clone();
        stats["bytes_up"] = totals[0].into();
        stats["bytes_down"] = totals[1].into();
        r["stats"] = stats;
    } else if let Some(part) = state.get(key) {
        r[key] = part.clone();
    }
    serde_json::from_value(r).unwrap_or_else(|e| Response::err(e.to_string()))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(socket), Some(file)) = (args.next().map(PathBuf::from), args.next()) else {
        eprintln!("usage: fake-daemon SOCKET STATE.json");
        return Ok(());
    };
    listen(&socket, &file).await
}

#[cfg(unix)]
async fn listen(socket: &Path, file: &str) -> std::io::Result<()> {
    // Only a socket left by an earlier run is replaced, never another kind of file.
    if std::fs::symlink_metadata(socket).is_ok_and(|m| m.file_type().is_socket()) {
        std::fs::remove_file(socket)?;
    }
    let listener = UnixListener::bind(socket)?;
    let mut totals = [0u64; 2];
    loop {
        let (stream, _) = listener.accept().await?;
        serve(stream, file, &mut totals).await;
    }
}

#[cfg(windows)]
async fn listen(socket: &Path, file: &str) -> std::io::Result<()> {
    // The daemon's own access rules: this user and the group kite, local clients only.
    let pipe = kite_win::pipe::Pipe::new(socket.to_string_lossy())?;
    let mut next = pipe.instance(true)?;
    let mut totals = [0u64; 2];
    loop {
        next.connect().await?;
        let stream = std::mem::replace(&mut next, pipe.instance(false)?);
        serve(stream, file, &mut totals).await;
    }
}

/// Answers the requests on one connection, each from the file as it is now.
async fn serve(stream: impl AsyncRead + AsyncWrite, file: &str, totals: &mut [u64; 2]) {
    let (r, mut w) = tokio::io::split(stream);
    let mut r = BufReader::new(r);
    while let Ok(Some(line)) = read_line(&mut r, MAX_REQUEST).await {
        let state = std::fs::read_to_string(file)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        let reply = match Request::parse(&line) {
            Ok(req) => answer(&state, &req, totals),
            Err(e) => Response::err(e),
        };
        if w.write_all(&reply.line()).await.is_err() {
            break;
        }
    }
}
