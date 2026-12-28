//! Keep Windows consent and service pairing in a headless process.
//!
//! The elevated helper talks to the daemon and reports to this window over a private pipe:
//! this computer's fingerprint, the code, the phone's fingerprint once the phone accepted the
//! code, and the result, with the daemon's reason when it refused. The window sends one byte back, when the user clicks Done; only then
//! does the helper ask the daemon to store the phone.

use crate::daemon::{call, CallError};
use crate::ui::AppWindow;
use crate::worker::{Cmd, COMMAND_WAIT};
use kite_ipc::{Request, Transport, DEFAULT_SOCKET};
use kite_win::elevate::{
    launch_pairing, pairing_listener, pairing_writer, PairingProcess, PAIRED_EXIT_CODE,
};
use slint::{ComponentHandle, PlatformError};
use std::cell::RefCell;
use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc::UnboundedSender, oneshot};
use tokio::time::{sleep, timeout};

const FLAG: &str = "--pair-helper";
const HEARTBEAT: u8 = 0;
const FINGERPRINT: u8 = 1;
const CODE: u8 = 2;
const COMPLETE: u8 = 3;
const FAILED: u8 = 4;
const LEGACY_PHONE: u8 = 5;
/// The phone accepted the code; its fingerprint follows.
const ACCEPTED: u8 = 6;
/// From the window: the user clicked Done.
const DONE: u8 = 7;
const FINGERPRINT_LEN: usize = 19;
const CONNECT_WAIT: Duration = Duration::from_secs(10);
/// The code's lifetime, for the phone and the Done click together, with a margin.
const ANSWER_WAIT: Duration = Duration::from_secs(125);

enum Update {
    Fingerprint(String),
    Code(String),
    Accepted(String),
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Paired,
    /// With the daemon's words, when it said why.
    Failed(Option<String>),
    Legacy,
}

/// After [`FAILED`]: one length byte, then that many bytes of the daemon's text.
fn failed_frame(why: Option<&str>) -> Vec<u8> {
    let why = why.unwrap_or_default();
    let mut end = why.len().min(usize::from(u8::MAX));
    while !why.is_char_boundary(end) {
        end -= 1;
    }
    let mut frame = vec![FAILED, end as u8];
    frame.extend_from_slice(&why.as_bytes()[..end]);
    frame
}

/// The daemon's reason as the window shows it: one plain line, or nothing.
fn reason(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?.trim();
    if text.is_empty() || text.chars().any(char::is_control) {
        return None;
    }
    if let Some(plain) = crate::present::link_error(text) {
        return Some(plain.into());
    }
    let mut chars = text.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
}

fn valid_fingerprint(text: &str) -> bool {
    text.len() == FINGERPRINT_LEN
        && text.bytes().enumerate().all(|(index, byte)| {
            if index % 5 == 4 {
                byte == b' '
            } else {
                byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte)
            }
        })
}

fn valid_argument(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-[]%".contains(&byte))
}

fn read_transport(kind: &str, value: Option<&str>) -> Option<Transport> {
    if value.is_some_and(|value| !valid_argument(value)) {
        return None;
    }
    let transport = match kind {
        "usb" => Transport::Usb {
            serial: value.map(str::to_owned),
        },
        "wifi" => Transport::Wifi {
            addr: value.map(str::to_owned),
            phone: None,
        },
        _ => return None,
    };
    Request::PairStart {
        transport: transport.clone(),
    }
    .check()
    .ok()?;
    Some(transport)
}

fn arguments(transport: &Transport) -> Option<String> {
    let (kind, value) = match transport {
        Transport::Usb { serial } => ("usb", serial.as_deref()),
        Transport::Wifi { addr, .. } => ("wifi", addr.as_deref()),
        Transport::Tcp { .. } => return None,
    };
    read_transport(kind, value)?;
    Some(match value {
        Some(value) => format!("{kind} {value}"),
        None => kind.to_owned(),
    })
}

pub fn wire(ui: &AppWindow, cmds: &UnboundedSender<Cmd>) -> impl Fn() + 'static {
    let active = Rc::new(RefCell::new(None));
    let done = Rc::new(RefCell::new(None::<oneshot::Sender<()>>));
    let cancel = {
        let (active, done, handle) = (active.clone(), done.clone(), ui.as_weak());
        move || {
            // Stored already: there is nothing left to cancel, and closing the window must not keep
            // the connection from starting.
            if handle.upgrade().is_some_and(|ui| ui.get_pair_paired()) {
                return;
            }
            done.borrow_mut().take();
            let sender: Option<oneshot::Sender<()>> = active.borrow_mut().take();
            if let Some(sender) = sender {
                let _ = sender.send(());
                if let Some(ui) = handle.upgrade().filter(|ui| ui.get_pair_elevating()) {
                    ui.set_pair_canceling(true);
                    clear(&ui);
                    ui.set_pair_elevation_note("Canceling pairing.".into());
                }
            }
        }
    };
    ui.on_pair_cancel(cancel.clone());
    {
        let (done, handle) = (done.clone(), ui.as_weak());
        ui.on_pair_confirm(move || {
            let Some(ui) = handle
                .upgrade()
                .filter(|ui| ui.get_pair_phone_fingerprint() != "")
            else {
                return;
            };
            if let Some(sender) = done.borrow_mut().take() {
                if sender.send(()).is_ok() {
                    ui.set_pair_saving(true);
                }
            }
        });
    }

    let handle = ui.as_weak();
    let commands = cmds.clone();
    ui.on_pair_start(move || {
        let Some(ui) = handle.upgrade().filter(|ui| !ui.get_pair_elevating()) else {
            return;
        };
        let target = crate::with_state(|state| {
            if !state.view.can_pair() || state.action_pending.is_some() {
                return None;
            }
            if ui.get_pair_again() {
                let request = state.view.recovery_request()?;
                if let Request::Connect { transport, .. } = request {
                    return Some((transport.clone(), Some(request.clone())));
                }
                return None;
            }
            crate::pairing_target(state).map(|transport| {
                let connect = Request::Connect {
                    transport: transport.clone(),
                    mode: state.settings.mode,
                    kill_switch: state.settings.kill_switch
                        && state.settings.mode == kite_ipc::Mode::Tun,
                    listen: None,
                };
                (transport, Some(connect))
            })
        });
        let Some((transport, retry)) = target else {
            return;
        };
        let Some(args) = arguments(&transport) else {
            ui.set_pair_elevation_note("Check the selected phone address and try again.".into());
            return;
        };
        let (cancel, canceled) = oneshot::channel();
        active.replace(Some(cancel));
        let (clicked, confirmed) = oneshot::channel();
        done.replace(Some(clicked));
        ui.set_pair_by_cable(crate::present::by_cable(&transport));
        ui.set_pair_elevation_note("Approve the Windows administrator prompt.".into());
        clear(&ui);
        ui.set_pair_elevating(true);
        let (handle, cmds) = (ui.as_weak(), commands.clone());
        let started = std::thread::Builder::new()
            .name("kite-consent".into())
            .spawn(move || {
                let status_ui = handle.clone();
                let result = runtime().and_then(|rt| {
                    rt.block_on(receive(&args, canceled, confirmed, move |update| {
                        let _ = status_ui.upgrade_in_event_loop(move |ui| {
                            if ui.get_pair_canceling() || !ui.get_pair_elevating() {
                                return;
                            }
                            match update {
                                Update::Fingerprint(fingerprint) => {
                                    ui.set_pair_display_fingerprint(fingerprint.into());
                                    ui.set_pair_elevation_note("Waiting for your phone.".into());
                                }
                                Update::Code(code) => {
                                    ui.set_pair_elevation_note(
                                        "Enter this code in Kite on your phone.".into(),
                                    );
                                    ui.set_pair_display_code(code.into());
                                }
                                Update::Accepted(fingerprint) => {
                                    ui.set_pair_phone_fingerprint(fingerprint.into());
                                }
                            }
                        });
                    }))
                });
                let _ = handle.upgrade_in_event_loop(move |ui| {
                    finish(&ui, &cmds, retry, result);
                });
            });
        if started.is_err() {
            active.replace(None);
            ui.set_pair_elevating(false);
            ui.set_pair_elevation_note("Could not start pairing.".into());
        }
    });
    let handle = ui.as_weak();
    let commands = cmds.clone();
    ui.on_dismiss_recovery(move || {
        if let Some(ui) = handle.upgrade() {
            ui.set_pair_elevation_note("".into());
        }
        let _ = commands.send(Cmd::DismissRecovery);
    });
    cancel
}

fn finish(
    ui: &AppWindow,
    cmds: &UnboundedSender<Cmd>,
    retry: Option<Request>,
    result: io::Result<bool>,
) {
    let canceled = ui.get_pair_canceling();
    if matches!(result, Ok(true)) && !canceled && !ui.get_pair_paired() {
        ui.set_pair_paired(true);
        let (handle, cmds) = (ui.as_weak(), cmds.clone());
        slint::Timer::single_shot(crate::PAIRED_SHOWN, move || {
            if let Some(ui) = handle.upgrade() {
                finish(&ui, &cmds, retry, result);
            }
        });
        return;
    }
    clear(ui);
    ui.set_pair_elevating(false);
    ui.set_pair_canceling(false);

    let (note, cmd) = match result {
        Ok(true) if canceled => ("Phone paired.".into(), Cmd::DismissRecovery),
        _ if canceled => ("Pairing canceled.".into(), Cmd::DismissRecovery),
        Ok(false) => ("Pairing canceled.".into(), Cmd::DismissRecovery),
        Ok(true) => {
            if let Some(request @ Request::Connect { .. }) = retry {
                let command = crate::with_state(|s| {
                    if s.view.recovery_request() == Some(&request) {
                        return Cmd::RetryConnect(request);
                    }
                    let Request::Connect {
                        transport,
                        mode,
                        kill_switch,
                        ..
                    } = request
                    else {
                        unreachable!()
                    };
                    Cmd::Connect {
                        transport,
                        mode,
                        kill_switch,
                    }
                });
                ui.set_pair_elevation_note("".into());
                if cmds.send(command).is_ok() {
                    crate::with_state(|s| {
                        crate::found_is_paired(s);
                        s.action_pending = Some(crate::Action::Connect);
                    });
                    ui.set_action_pending("Connecting".into());
                }
                return;
            }
            ("Phone paired.".into(), Cmd::Refresh)
        }
        Err(error) if error.kind() == io::ErrorKind::Interrupted => {
            (error.to_string(), Cmd::DismissRecovery)
        }
        Err(error) => (error.to_string(), Cmd::Refresh),
    };
    ui.set_pair_elevation_note(note.into());
    let _ = cmds.send(cmd);
}

fn clear(ui: &AppWindow) {
    ui.set_pair_display_code("".into());
    ui.set_pair_display_fingerprint("".into());
    ui.set_pair_phone_fingerprint("".into());
    ui.set_pair_saving(false);
    ui.set_pair_paired(false);
}

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

async fn receive(
    args: &str,
    mut canceled: oneshot::Receiver<()>,
    done: oneshot::Receiver<()>,
    show: impl FnMut(Update),
) -> io::Result<bool> {
    let (nonce, mut listener) = pairing_listener()?;
    if !matches!(
        canceled.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ) {
        return Ok(false);
    }
    let process = launch_pairing(&format!("{FLAG} {} {nonce} {args}", std::process::id()))?;
    let result = tokio::select! {
        biased;
        _ = &mut canceled => None,
        result = async {
            let connected = timeout(CONNECT_WAIT, async {
                loop {
                    tokio::select! {
                        biased;
                        connected = listener.connect() => return connected,
                        () = sleep(Duration::from_millis(100)) => {
                            if process.exit_code()?.is_some() {
                                return Err(io::Error::other("Could not start the pairing helper."));
                            }
                        }
                    }
                }
            }).await.map_err(|_| io::Error::other("The pairing helper did not connect."))?;
            if let Err(error) = connected {
                return match process.exit_code()? {
                    Some(status) => pairing_result(status, None),
                    None => Err(error),
                };
            }
            process.verify_writer(&listener)?;
            let (reader, writer) = tokio::io::split(&mut listener);
            let outcome = timeout(
                COMMAND_WAIT * 2 + ANSWER_WAIT,
                read_channel(reader, writer, done, show),
            )
            .await.map_err(|_| io::Error::other("Pairing timed out."))??;
            if outcome.is_some() {
                // The helper keeps the writer open until the result has been read.
                listener.disconnect()?;
            }
            let status = wait_for_exit(&process, CONNECT_WAIT).await?;
            pairing_result(status, outcome)
        } => Some(result),
    };
    drop(listener);
    match result {
        Some(result) => result,
        None => {
            // Let the helper release its pending attempt before enabling another try.
            let _ = wait_for_exit(&process, COMMAND_WAIT + CONNECT_WAIT).await;
            Ok(false)
        }
    }
}

fn pairing_result(status: u32, outcome: Option<Outcome>) -> io::Result<bool> {
    match (status, outcome) {
        (PAIRED_EXIT_CODE, Some(Outcome::Paired)) => Ok(true),
        (0, None) => Ok(false),
        (1, Some(Outcome::Legacy)) => Err(io::Error::other(
            "This phone shows its own code. Wait up to 2 minutes for this request to expire, then run kite pair --usb or kite pair --wifi in an administrator terminal.",
        )),
        (1, Some(Outcome::Failed(Some(why)))) => Err(io::Error::other(why)),
        _ => Err(io::Error::other("Could not pair. Open Kite on your phone and try again.")),
    }
}

async fn wait_for_exit(process: &PairingProcess, wait: Duration) -> io::Result<u32> {
    timeout(wait, async {
        loop {
            if let Some(code) = process.exit_code()? {
                return Ok(code);
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(|_| io::Error::other("The pairing helper did not exit."))?
}

/// Reads the helper's reports in order and sends [`DONE`] once `done` fires after the phone
/// accepted the code.
async fn read_channel(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    mut done: oneshot::Receiver<()>,
    mut show: impl FnMut(Update),
) -> io::Result<Option<Outcome>> {
    let mut fingerprint_seen = false;
    let mut code_seen = false;
    let mut accepted = false;
    let mut waiting = true;
    let mut confirmed = false;
    let mut tag = [0];
    loop {
        let read = tokio::select! {
            biased;
            clicked = &mut done, if accepted && waiting => {
                waiting = false;
                if clicked.is_ok() {
                    timeout(Duration::from_secs(1), writer.write_all(&[DONE])).await??;
                    confirmed = true;
                }
                continue;
            }
            read = reader.read(&mut tag) => read,
        };
        match read {
            Ok(0) => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => return Ok(None),
            Err(error) => return Err(error),
            Ok(_) => {}
        }
        match tag[0] {
            HEARTBEAT => {}
            FINGERPRINT if !fingerprint_seen => {
                let mut fingerprint = [0; FINGERPRINT_LEN];
                reader.read_exact(&mut fingerprint).await?;
                let fingerprint =
                    std::str::from_utf8(&fingerprint).map_err(|_| invalid_message())?;
                if !valid_fingerprint(fingerprint) {
                    return Err(invalid_message());
                }
                fingerprint_seen = true;
                show(Update::Fingerprint(fingerprint.to_owned()));
            }
            CODE if fingerprint_seen && !code_seen => {
                let mut code = [0; 6];
                reader.read_exact(&mut code).await?;
                let code = std::str::from_utf8(&code).map_err(|_| invalid_message())?;
                if !crate::valid_pair_code(code) {
                    return Err(invalid_message());
                }
                code_seen = true;
                show(Update::Code(code.to_owned()));
            }
            ACCEPTED if code_seen && !accepted => {
                let mut fingerprint = [0; FINGERPRINT_LEN];
                reader.read_exact(&mut fingerprint).await?;
                let fingerprint =
                    std::str::from_utf8(&fingerprint).map_err(|_| invalid_message())?;
                if !valid_fingerprint(fingerprint) {
                    return Err(invalid_message());
                }
                accepted = true;
                show(Update::Accepted(fingerprint.to_owned()));
            }
            COMPLETE if confirmed => return Ok(Some(Outcome::Paired)),
            FAILED => {
                let mut len = [0];
                reader.read_exact(&mut len).await?;
                let mut why = vec![0; usize::from(len[0])];
                reader.read_exact(&mut why).await?;
                return Ok(Some(Outcome::Failed(reason(&why))));
            }
            LEGACY_PHONE if fingerprint_seen && !code_seen => return Ok(Some(Outcome::Legacy)),
            _ => return Err(invalid_message()),
        }
    }
}

fn invalid_message() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid pairing helper message.",
    )
}

pub fn run_if_requested() -> Option<Result<(), PlatformError>> {
    let mut args = std::env::args_os().skip(1);
    let flag = args.next()?;
    if flag == OsStr::new("--pair-dialog") {
        return Some(Err(PlatformError::Other(
            "Use the installed Kite app to pair.".into(),
        )));
    }
    if flag != OsStr::new(FLAG) {
        return None;
    }
    Some((|| {
        let invalid = || PlatformError::Other("Invalid pairing request".into());
        let parent = args
            .next()
            .and_then(|pid| pid.to_str()?.parse::<u32>().ok())
            .ok_or_else(invalid)?;
        let nonce = args.next().ok_or_else(invalid)?;
        let nonce = nonce.to_str().ok_or_else(invalid)?;
        let kind = args.next().ok_or_else(invalid)?;
        let kind = kind.to_str().ok_or_else(invalid)?;
        let value = args.next();
        let value = value
            .as_deref()
            .map(|value| value.to_str().ok_or_else(invalid))
            .transpose()?;
        if args.next().is_some() {
            return Err(invalid());
        }
        let request = match read_transport(kind, value).ok_or_else(invalid)? {
            Transport::Usb { serial } => Request::PairDisplayStart { serial },
            Transport::Wifi { addr, .. } => Request::PairDisplayWifiStart { addr },
            Transport::Tcp { .. } => return Err(invalid()),
        };
        let rt = runtime().map_err(|error| PlatformError::Other(error.to_string()))?;
        let result = rt.block_on(async {
            let mut pipe = pairing_writer(parent, nonce)?;
            let (frame, exit) = match exchange(&mut pipe, request).await {
                Ok(Some(Outcome::Paired)) => (vec![COMPLETE], PAIRED_EXIT_CODE),
                Ok(Some(Outcome::Legacy)) => (vec![LEGACY_PHONE], 1),
                Ok(None) => return Ok::<_, io::Error>(0),
                Ok(Some(Outcome::Failed(why))) => (failed_frame(why.as_deref()), 1),
                Err(_) => (failed_frame(None), 1),
            };
            send_frame(&mut pipe, &frame).await?;
            // An overlapped write can still be pending when write_all returns.
            let _ = timeout(CONNECT_WAIT, heartbeat(&mut pipe)).await;
            Ok(exit)
        });
        std::process::exit(result.unwrap_or(1) as i32);
    })())
}

async fn heartbeat(mut pipe: impl AsyncWrite + Unpin) {
    loop {
        if !matches!(
            timeout(Duration::from_millis(500), pipe.write_all(&[HEARTBEAT])).await,
            Ok(Ok(()))
        ) {
            return;
        }
        sleep(Duration::from_millis(200)).await;
    }
}

async fn send_frame(mut pipe: impl AsyncWrite + Unpin, frame: &[u8]) -> io::Result<()> {
    timeout(Duration::from_secs(1), pipe.write_all(frame)).await?
}

async fn exchange(
    mut pipe: impl AsyncRead + AsyncWrite + Unpin,
    request: Request,
) -> io::Result<Option<Outcome>> {
    send_frame(&mut pipe, &[HEARTBEAT]).await?;
    let socket = Path::new(DEFAULT_SOCKET);
    let start = call(socket, &request, COMMAND_WAIT);
    tokio::pin!(start);
    let response = tokio::select! {
        biased;
        () = heartbeat(&mut pipe) => {
            // PairDisplayStart may still return an attempt after the GUI closes.
            if let Ok(response) = start.await {
                if let Some(pairing) = response.display_pairing {
                    deny(socket, pairing.attempt).await;
                }
            }
            return Ok(None);
        }
        result = &mut start => match result {
            Ok(response) => response,
            Err(CallError::Refused(why)) => return Ok(Some(Outcome::Failed(Some(why)))),
            Err(CallError::Unreachable(_)) => return Err(io::Error::other("Could not start pairing.")),
        },
    };
    let fingerprint = response
        .fingerprint
        .as_deref()
        .filter(|text| valid_fingerprint(text));
    let Some(fingerprint) = fingerprint else {
        if let Some(pairing) = response.display_pairing {
            deny(socket, pairing.attempt).await;
        }
        return Err(invalid_message());
    };
    let mut fingerprint_frame = [FINGERPRINT; FINGERPRINT_LEN + 1];
    fingerprint_frame[1..].copy_from_slice(fingerprint.as_bytes());
    if send_frame(&mut pipe, &fingerprint_frame).await.is_err() {
        if let Some(pairing) = response.display_pairing {
            deny(socket, pairing.attempt).await;
        }
        return Ok(None);
    }
    let Some(pairing) = response.display_pairing else {
        return Ok(Some(Outcome::Legacy));
    };
    if !crate::valid_pair_code(&pairing.code) {
        deny(socket, pairing.attempt).await;
        return Err(invalid_message());
    }
    let mut frame = [CODE; 7];
    frame[1..].copy_from_slice(pairing.code.as_bytes());
    if send_frame(&mut pipe, &frame).await.is_err() {
        deny(socket, pairing.attempt).await;
        return Ok(None);
    }
    let deadline = tokio::time::Instant::now() + ANSWER_WAIT;
    let wait = Request::PairDisplayWait {
        attempt: pairing.attempt,
    };
    let accepted = tokio::select! {
        biased;
        () = heartbeat(&mut pipe) => {
            // Closing the wait's connection ends the attempt; deny it in case it already ended.
            deny(socket, pairing.attempt).await;
            return Ok(None);
        }
        result = call(socket, &wait, ANSWER_WAIT) => result,
    };
    let accepted = match accepted {
        Ok(reply) => reply.fingerprint.filter(|text| valid_fingerprint(text)),
        Err(CallError::Refused(why)) => {
            deny(socket, pairing.attempt).await;
            return Ok(Some(Outcome::Failed(Some(why))));
        }
        Err(CallError::Unreachable(_)) => None,
    };
    let Some(fingerprint) = accepted else {
        deny(socket, pairing.attempt).await;
        return Ok(Some(Outcome::Failed(None)));
    };
    let mut frame = [ACCEPTED; FINGERPRINT_LEN + 1];
    frame[1..].copy_from_slice(fingerprint.as_bytes());
    if send_frame(&mut pipe, &frame).await.is_err() {
        deny(socket, pairing.attempt).await;
        return Ok(None);
    }
    // Whatever answered the dial can claim the phone accepted, so only the person at this
    // computer, who sees the phone say Code accepted, may have the phone stored.
    let mut clicked = [0];
    let done = tokio::time::timeout_at(deadline, pipe.read_exact(&mut clicked)).await;
    if !matches!(done, Ok(Ok(_))) || clicked[0] != DONE {
        deny(socket, pairing.attempt).await;
        return Ok(None);
    }
    let answer = Request::PairDisplayAnswer {
        attempt: pairing.attempt,
        allow: true,
    };
    match call(socket, &answer, COMMAND_WAIT).await {
        Ok(reply) if reply.peers.as_ref().is_some_and(|peers| !peers.is_empty()) => {
            Ok(Some(Outcome::Paired))
        }
        Err(CallError::Refused(why)) => Ok(Some(Outcome::Failed(Some(why)))),
        _ => Ok(Some(Outcome::Failed(None))),
    }
}

async fn deny(socket: &Path, attempt: u64) {
    let request = Request::PairDisplayAnswer {
        attempt,
        allow: false,
    };
    let _ = call(socket, &request, CONNECT_WAIT).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs [`read_channel`] on `data`, with Done clicked when `click` is set. Returns the
    /// outcome and what the window wrote back.
    async fn channel(
        data: &[u8],
        click: bool,
        show: impl FnMut(Update),
    ) -> (io::Result<Option<Outcome>>, Vec<u8>) {
        let (clicked, done) = oneshot::channel();
        // Not clicked: the sender stays alive, as while the user looks at the phone.
        let _unclicked = if click {
            clicked.send(()).unwrap();
            None
        } else {
            Some(clicked)
        };
        let mut sent = Vec::new();
        let result = read_channel(data, &mut sent, done, show).await;
        (result, sent)
    }

    const PAIRED: &[u8] = b"\0\x013F2A 91C0 77D4 0B1E\x02012345\0\x060B1E 77D4 91C0 3F2A\0\x03";

    #[tokio::test]
    async fn channel_validates_order_payloads_and_completion() {
        let mut shown = Vec::new();
        let (result, sent) = channel(PAIRED, true, |update| match update {
            Update::Fingerprint(fingerprint) => shown.push(fingerprint),
            Update::Code(code) => shown.push(code),
            Update::Accepted(fingerprint) => shown.push(fingerprint),
        })
        .await;
        assert_eq!(
            shown,
            ["3F2A 91C0 77D4 0B1E", "012345", "0B1E 77D4 91C0 3F2A"]
        );
        assert_eq!(sent, [DONE]);
        let result = result.unwrap();
        assert_eq!(result, Some(Outcome::Paired));
        assert!(pairing_result(PAIRED_EXIT_CODE, result).unwrap());
        assert!(pairing_result(PAIRED_EXIT_CODE, None).is_err());
        let (legacy, _) = channel(b"\x013F2A 91C0 77D4 0B1E\x05", false, |_| {}).await;
        assert_eq!(legacy.unwrap(), Some(Outcome::Legacy));
        let (failed, _) = channel(b"\x04\0", false, |_| {}).await;
        assert_eq!(failed.unwrap(), Some(Outcome::Failed(None)));
        let (closed, _) = channel(b"\0", false, |_| {}).await;
        assert_eq!(closed.unwrap(), None);
        for malformed in [
            &b"\x02012345"[..],
            &b"\x013F2A_91C0 77D4 0B1E"[..],
            &b"\x013F2A 91C0 77D4 0B1E\x02ABCDEF"[..],
            &b"\x013F2A 91C0 77D4 0B1E\x02012345\x02123456"[..],
            &b"\x013F2A 91C0 77D4 0B1E\x02012"[..],
            &b"\x013F2A 91C0 77D4 0B1E\x03"[..],
            &b"\x013F2A 91C0 77D4 0B1E\x02012345\x03"[..],
            &b"\x013F2A 91C0 77D4 0B1E\x060B1E 77D4 91C0 3F2A"[..],
            &b"\x04"[..],
            &b"\x04\x05abc"[..],
        ] {
            assert!(channel(malformed, false, |_| {}).await.0.is_err());
        }
    }

    #[tokio::test]
    async fn the_daemons_reason_reaches_the_window_and_nothing_else_does() {
        let lockout = "Too many pairing attempts. Wait one minute, then try pairing again.";
        let (failed, _) = channel(&failed_frame(Some(lockout)), false, |_| {}).await;
        let failed = failed.unwrap();
        assert_eq!(failed, Some(Outcome::Failed(Some(lockout.into()))));
        let error = pairing_result(1, failed).unwrap_err();
        assert_eq!(error.to_string(), lockout);
        // The daemon's lower case starts a sentence in the window.
        assert_eq!(
            reason(b"the phone is busy").as_deref(),
            Some("The phone is busy")
        );
        assert!(reason(b"early eof").unwrap().contains("was cut"));
        for bad in [&b"line\nbreak"[..], b"\xff\xfe", b"  "] {
            assert_eq!(reason(bad), None);
        }
        assert!(pairing_result(1, Some(Outcome::Failed(None)))
            .unwrap_err()
            .to_string()
            .starts_with("Could not pair"));
        // Long text is cut on a character boundary, never past one length byte.
        let long = "\u{e9}".repeat(200);
        let frame = failed_frame(Some(&long));
        assert_eq!(usize::from(frame[1]), frame.len() - 2);
        assert!(frame.len() - 2 <= 255 && std::str::from_utf8(&frame[2..]).is_ok());
    }

    #[tokio::test]
    async fn without_done_the_window_sends_nothing_and_accepts_no_success() {
        // The helper must not claim success unless the window sent Done.
        let (result, sent) = channel(PAIRED, false, |_| {}).await;
        assert!(result.is_err());
        assert!(sent.is_empty());
    }

    #[test]
    fn only_validated_usb_or_wifi_targets_can_be_elevated() {
        for (kind, value, expected) in [
            ("usb", Some("DEVICE_01"), "usb DEVICE_01"),
            ("usb", None, "usb"),
            ("wifi", Some("phone.local:47810"), "wifi phone.local:47810"),
            ("wifi", Some("[fe80::1%12]"), "wifi [fe80::1%12]"),
            ("wifi", None, "wifi"),
        ] {
            let transport = read_transport(kind, value).unwrap();
            assert_eq!(arguments(&transport).as_deref(), Some(expected));
        }
        for bad in ["", "-x", "x y", "x&y", "x/y", "x\n"] {
            assert!(read_transport("wifi", Some(bad)).is_none());
        }
        assert!(read_transport("tcp", Some("host:1234")).is_none());
    }
}
