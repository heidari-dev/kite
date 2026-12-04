//! A pairing-only window. Consent starts it separately from the desktop app and its tray.

use crate::daemon::{call, CallError};
use crate::ui::{AppWindow, PairWindow, Theme};
use crate::worker::{Cmd, COMMAND_WAIT, NO_FINGERPRINT};
use kite_ipc::{Request, Transport, DEFAULT_SOCKET};
use kite_win::elevate::{run_installed_pairing, PAIRED_EXIT_CODE};
use slint::{ComponentHandle, PlatformError};
use std::ffi::OsStr;
use std::path::Path;
use std::time::Duration;
use tokio::sync::mpsc::{channel, Receiver, UnboundedSender};

const FLAG: &str = "--pair-dialog";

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
        Transport::Wifi { addr } => ("wifi", addr.as_deref()),
        Transport::Tcp { .. } => return None,
    };
    read_transport(kind, value)?;
    Some(match value {
        Some(value) => format!("{FLAG} {kind} {value}"),
        None => format!("{FLAG} {kind}"),
    })
}

pub fn wire(ui: &AppWindow, cmds: &UnboundedSender<Cmd>) {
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
            crate::transport(state, false).map(|transport| {
                let retry = (ui.get_main_pair() && matches!(transport, Transport::Usb { .. }))
                    .then(|| Request::Connect {
                        transport: transport.clone(),
                        mode: state.settings.mode,
                        kill_switch: state.settings.kill_switch
                            && state.settings.mode == kite_ipc::Mode::Tun,
                        listen: None,
                    });
                (transport, retry)
            })
        });
        if let Some((transport, retry)) = target {
            start(&ui, &commands, &transport, retry);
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
}

fn start(
    ui: &AppWindow,
    cmds: &UnboundedSender<Cmd>,
    transport: &Transport,
    retry: Option<Request>,
) {
    if ui.get_pair_elevating() {
        return;
    }
    let Some(args) = arguments(transport) else {
        ui.set_pair_elevation_note("Check the selected phone address and try again.".into());
        return;
    };
    ui.set_pair_elevation_note("".into());
    ui.set_pair_elevating(true);
    let (handle, cmds) = (ui.as_weak(), cmds.clone());
    let started = std::thread::Builder::new()
        .name("kite-consent".into())
        .spawn(move || {
            let result = run_installed_pairing(&args);
            let _ = handle.upgrade_in_event_loop(move |ui| {
                ui.set_pair_elevating(false);
                let cmd = match result {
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
                            if cmds.send(command).is_ok() {
                                crate::with_state(|s| {
                                    s.action_pending = Some(crate::Action::Connect)
                                });
                                ui.set_action_pending("Connecting".into());
                            }
                            return;
                        }
                        ui.set_pair_elevation_note("Phone paired.".into());
                        Cmd::Refresh
                    }
                    Ok(false) => {
                        ui.set_pair_elevation_note("Pairing closed.".into());
                        Cmd::DismissRecovery
                    }
                    Err(error) => {
                        ui.set_pair_elevation_note(error.to_string().into());
                        if error.kind() == std::io::ErrorKind::Interrupted {
                            Cmd::DismissRecovery
                        } else {
                            Cmd::Refresh
                        }
                    }
                };
                let _ = cmds.send(cmd);
            });
        });
    if started.is_err() {
        ui.set_pair_elevating(false);
        ui.set_pair_elevation_note("Could not open the pairing window.".into());
    }
}

pub fn run_if_requested() -> Option<Result<(), PlatformError>> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(OsStr::new(FLAG)) {
        return None;
    }
    Some((|| {
        let invalid = || PlatformError::Other("Invalid pairing request".into());
        let kind = args.next().ok_or_else(invalid)?;
        let value = args.next();
        let kind = kind.to_str().ok_or_else(invalid)?;
        let value = match value.as_deref() {
            Some(value) => Some(value.to_str().ok_or_else(invalid)?),
            None => None,
        };
        if args.next().is_some() {
            return Err(invalid());
        }
        let transport = read_transport(kind, value).ok_or_else(invalid)?;
        run(transport)
    })())
}

fn run(transport: Transport) -> Result<(), PlatformError> {
    let ui = PairWindow::new()?;
    ui.on_code_valid(|code| crate::valid_pair_code(code.as_str()));
    ui.on_dismiss(|| {
        let _ = slint::quit_event_loop();
    });
    let (code_tx, code_rx) = channel(1);
    let handle = ui.as_weak();
    ui.on_submit(move |code| {
        if let Some(ui) = handle.upgrade() {
            if !ui.get_pending()
                && crate::valid_pair_code(code.as_str())
                && code_tx.try_send(String::from(code)).is_ok()
            {
                ui.set_pending(true);
                ui.set_message("Checking the code.".into());
            }
        }
    });

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| PlatformError::Other(error.to_string()))?;
    let handle = ui.as_weak();
    std::thread::Builder::new()
        .name("kite-pair".into())
        .spawn(move || {
            // The helper always uses the service pipe, including in debug builds.
            let socket = Path::new(DEFAULT_SOCKET);
            let display = match &transport {
                Transport::Usb { serial } => Some(serial.clone()),
                _ => None,
            };
            let usb = display.is_some();
            let result = if let Some(serial) = display {
                rt.block_on(exchange_display(
                    socket,
                    serial,
                    code_rx,
                    |code, is_display| {
                        handle
                            .upgrade_in_event_loop(move |ui| {
                                if is_display {
                                    ui.set_message("Enter this code in Kite on your phone.".into());
                                    ui.set_display_code(code.into());
                                } else {
                                    ui.set_message("".into());
                                    ui.set_fingerprint(code.into());
                                }
                            })
                            .is_ok()
                    },
                ))
            } else {
                rt.block_on(exchange(socket, transport, code_rx, |fingerprint| {
                    handle
                        .upgrade_in_event_loop(move |ui| {
                            ui.set_message("".into());
                            ui.set_fingerprint(fingerprint.into());
                        })
                        .is_ok()
                }))
            };
            let _ = handle.upgrade_in_event_loop(move |ui| {
                ui.set_pending(false);
                ui.set_fingerprint("".into());
                ui.set_display_code("".into());
                match result {
                    Ok(true) => {
                        ui.set_finished(true);
                        ui.set_message("Phone paired.".into());
                        if usb {
                            let _ = slint::quit_event_loop();
                        }
                    }
                    Ok(false) => {}
                    Err(error) => ui.set_message(error.into()),
                }
            });
        })
        .map_err(|error| PlatformError::Other(error.to_string()))?;

    let handle = ui.as_weak();
    ui.on_caption_theme_changed(move || {
        if let Some(ui) = handle.upgrade() {
            crate::apply_caption(ui.window(), &ui.global::<Theme>());
        }
    });
    let theme = ui.global::<Theme>();
    theme.set_text_scale(crate::present::text_scale(
        kite_win::prefs::text_scale_percent(),
    ));
    theme.set_reduced_motion(kite_win::prefs::animations() == Some(false));
    ui.show()?;
    kite_win::prefs::fit_window_to_work_area(&ui.window().window_handle());
    crate::apply_caption(ui.window(), &theme);
    slint::run_event_loop()?;
    ui.hide()?;
    if ui.get_finished() {
        std::process::exit(PAIRED_EXIT_CODE as i32);
    }
    Ok(())
}

async fn exchange_display(
    socket: &Path,
    serial: Option<String>,
    mut codes: Receiver<String>,
    show_code: impl FnOnce(String, bool) -> bool,
) -> Result<bool, String> {
    let reply = call(socket, &Request::PairDisplayStart { serial }, COMMAND_WAIT)
        .await
        .map_err(message)?;
    let Some(pairing) = reply.display_pairing else {
        return exchange_legacy_code(socket, reply.fingerprint, codes, |fingerprint| {
            show_code(fingerprint, false)
        })
        .await;
    };
    let proceed = show_code(pairing.code, true)
        && matches!(
            tokio::time::timeout(Duration::from_secs(120), codes.recv()).await,
            Ok(Some(_))
        );
    let request = Request::PairDisplayAnswer {
        attempt: pairing.attempt,
        allow: proceed,
    };
    let reply = call(socket, &request, Duration::from_secs(125))
        .await
        .map_err(message)?;
    Ok(proceed && reply.peers.is_some_and(|peers| !peers.is_empty()))
}

async fn exchange(
    socket: &Path,
    transport: Transport,
    codes: Receiver<String>,
    show_fingerprint: impl FnOnce(String) -> bool,
) -> Result<bool, String> {
    let start = Request::PairStart { transport };
    let reply = call(socket, &start, COMMAND_WAIT).await.map_err(message)?;
    exchange_legacy_code(socket, reply.fingerprint, codes, show_fingerprint).await
}

async fn exchange_legacy_code(
    socket: &Path,
    fingerprint: Option<String>,
    mut codes: Receiver<String>,
    show_fingerprint: impl FnOnce(String) -> bool,
) -> Result<bool, String> {
    let fingerprint = fingerprint
        .filter(|text| !text.trim().is_empty())
        .ok_or_else(|| NO_FINGERPRINT.to_string())?;
    if !show_fingerprint(fingerprint) {
        return Ok(false);
    }
    // The service owns the attempt and enforces the deadline independently.
    let Some(code) = tokio::time::timeout(Duration::from_secs(120), codes.recv())
        .await
        .map_err(|_| "The pairing expired. Close this window and try again.")?
    else {
        return Ok(false);
    };

    let pair = Request::Pair { code };
    pair.check()?;
    let reply = call(socket, &pair, COMMAND_WAIT).await.map_err(message)?;
    if reply.peers.is_none_or(|peers| peers.is_empty()) {
        return Err("Pairing could not be confirmed. Close this window and try again.".into());
    }
    Ok(true)
}

fn message(error: CallError) -> String {
    match error {
        CallError::Unreachable(message) | CallError::Refused(message) => message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::daemon::tests::fake;
    use kite_ipc::Response;

    #[tokio::test]
    async fn uses_the_service_fingerprint_before_sending_the_code() {
        let start = Response {
            fingerprint: Some("3F2A 91C0 77D4 0B1E".into()),
            ..Response::ok()
        };
        let success = Response {
            peers: Some(vec!["phone".into()]),
            ..Response::ok()
        };
        let (path, mut seen) = fake("pair-dialog", vec![start.line(), success.line()]);
        let (tx, rx) = channel(1);
        let transport = Transport::Usb { serial: None };
        assert_eq!(
            exchange(&path, transport.clone(), rx, move |fingerprint| {
                assert_eq!(fingerprint, "3F2A 91C0 77D4 0B1E");
                tx.try_send("012345".into()).unwrap();
                true
            })
            .await,
            Ok(true)
        );
        let parse = |line: String| Request::parse(line.trim_end().as_bytes()).unwrap();
        assert_eq!(
            parse(seen.try_recv().unwrap()),
            Request::PairStart { transport }
        );
        assert_eq!(
            parse(seen.try_recv().unwrap()),
            Request::Pair {
                code: "012345".into()
            }
        );
        assert!(seen.try_recv().is_err());
    }

    #[tokio::test]
    async fn service_denial_never_opens_the_code_field() {
        let (path, mut seen) = fake(
            "pair-denied",
            vec![Response::err("Administrator required").line()],
        );
        let (_tx, rx) = channel(1);
        assert_eq!(
            exchange(&path, Transport::Usb { serial: None }, rx, |_| {
                panic!("cannot show the fingerprint after a refused start")
            })
            .await,
            Err("Administrator required".into())
        );
        assert!(seen.try_recv().is_ok());
        assert!(seen.try_recv().is_err());
    }

    #[tokio::test]
    async fn closing_the_code_window_does_not_confirm_pairing() {
        let start = Response {
            fingerprint: Some("3F2A 91C0 77D4 0B1E".into()),
            ..Response::ok()
        };
        let (path, mut seen) = fake("pair-closed", vec![start.line()]);
        let (tx, rx) = channel(1);
        assert_eq!(
            exchange(&path, Transport::Usb { serial: None }, rx, move |_| {
                drop(tx);
                true
            })
            .await,
            Ok(false)
        );
        assert!(seen.try_recv().is_ok());
        assert!(seen.try_recv().is_err());
    }

    #[test]
    fn only_a_validated_usb_or_wifi_target_can_be_elevated() {
        for (kind, value) in [
            ("usb", Some("DEVICE_01")),
            ("usb", None),
            ("wifi", Some("phone.local:47810")),
            ("wifi", Some("[fe80::1%12]")),
            ("wifi", None),
        ] {
            let transport = read_transport(kind, value).unwrap();
            let expected = [Some(FLAG), Some(kind), value]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" ");
            assert_eq!(arguments(&transport).as_deref(), Some(expected.as_str()));
        }

        for bad in ["", "-x", "x y", r#"x"y"#, r"x\z", "x\n", "x&y", "x/y"] {
            assert!(read_transport("wifi", Some(bad)).is_none());
        }
        assert!(read_transport("tcp", Some("host:1234")).is_none());
    }
}
