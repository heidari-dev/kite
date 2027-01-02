#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
//! Kite for the desktop: a small window and a tray icon. Both are only a view of the daemon, which
//! owns the tunnel, so closing the window does not drop the connection. Quit in the tray menu ends it.

// Not `forbid`: the code Slint generates for the UI has the unsafe parts of its item tree. None is
// written here, and `ui` is the only place it is allowed.
#![deny(unsafe_code)]

mod daemon;
mod kite;
mod launch;
mod notify;
mod present;
mod settings;
#[cfg(windows)]
mod windows_pair;
mod worker;

use kite::Kite;
use kite_ipc::{Mode, State as Tunnel, Transport};
use present::{Action, Link};
use settings::{Settings, ThemePick};
use slint::winit_030::{winit::event::WindowEvent, EventResult, WinitWindowAccessor};
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};
use worker::{format_rate, Cmd, Discovery, Icon, Pair, ProbeResult, View};

#[allow(unsafe_code)]
mod ui {
    slint::include_modules!();
}
use ui::{AppWindow, Kind, KiteFrame, PairedPhone, Theme, Tray};

/// What the UI thread knows between events.
struct State {
    settings: Settings,
    settings_path: Option<PathBuf>,
    /// The phone the user clicked; the first ready one is used until then.
    picked: Option<String>,
    /// What "Automatic" goes by: WiFi, or else the cable. It stays as it is from Connect to the end of the connection.
    auto_wifi: bool,
    /// Since when something is missing, and what the window offers then.
    stuck: Option<Instant>,
    steps: Option<(present::Step, Option<present::Step>)>,
    /// What is typed in the address field; only a clean one is saved or sent.
    wifi_text: String,
    view: View,
    discover: tokio::sync::watch::Sender<Option<Transport>>,
    found: Option<(Transport, ProbeResult)>,
    action_pending: Option<Action>,
    /// The window asks which phone is meant.
    choosing: Option<Choosing>,
    /// The address of the new phone that was picked there, while its pairing starts.
    new_phone: Option<String>,
    /// The rows in the window; kept, so a redraw does not replace the rows under a click.
    phones: Rc<VecModel<SharedString>>,
    paired_phones: Rc<VecModel<PairedPhone>>,
    choices: Rc<VecModel<SharedString>>,
    /// Switches shown as clicked until the daemon has answered every change sent.
    auto_connect: Option<bool>,
    allow_phone_connect: Option<bool>,
    encrypted_dns: Option<bool>,
    steady: Option<bool>,
    block_microsoft: Option<bool>,
    data: Option<kite_ipc::DataUse>,
    speed_limits: Rc<VecModel<SharedString>>,
    settings_sent: u64,
    /// Since when the link is lost.
    lost: Option<Instant>,
    kite: Kite,
    /// The last look for a lost phone that the kite hopped for.
    looks: u32,
    cloud_ms: f32,
    motion_reduced: bool,
    /// The window is open; the kite only gets frames then.
    open: bool,
    occluded: bool,
    #[cfg(windows)]
    fitted: bool,
    /// When the last frame was drawn.
    last: Instant,
    #[cfg(not(windows))]
    cmds: UnboundedSender<Cmd>,
    #[cfg(not(windows))]
    after_pairing: AfterPairing,
    /// The phone that is being paired, to connect to it afterwards.
    #[cfg(not(windows))]
    pairing_with: Option<Transport>,
    /// `--reduced-motion`: the reduced variant whatever the system says.
    reduced: bool,
}

const DOUBLE_CLICK: Duration = Duration::from_millis(500);

/// Where the window is between a stored phone and the connection to it.
#[cfg(not(windows))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum AfterPairing {
    No,
    /// The window says that the phone is paired.
    Shown,
    /// Connecting; the worker has not left the finished pairing yet.
    Over,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
    static TICK: Timer = Timer::default();
}

/// 30 frames a second is all the kite's loops need.
const FRAME: Duration = Duration::from_millis(33);
const CLOUD_CYCLE_MS: f32 = 64_000.0;
const CLOUD_STEP_MS: f32 = 128.0;
const FAR_CLOUD_CYCLE_MS: f32 = 96_000.0;
/// How long a link is lost before the user hears of it.
const LOST_LONG: Duration = Duration::from_secs(10);
/// Longest wait for the connection to end at Quit.
const QUIT_WAIT: Duration = Duration::from_secs(12);
/// How long the Done button says Paired before the next page.
const PAIRED_SHOWN: Duration = Duration::from_millis(1500);
const CLOUD_REST: f32 = 0.26;

/// The kite's frames go to the window only while it is open and something moves; at rest and
/// with the window closed no timer runs and nothing wakes up.
fn pace(ui: &AppWindow) {
    let run = ui.get_show_kite()
        && !ui.window().is_minimized()
        && with_state(|s| s.open && !s.occluded && s.kite.animating());
    if !run {
        TICK.with(Timer::stop);
        return;
    }
    TICK.with(|t| {
        if !t.running() {
            with_state(|s| s.last = Instant::now());
            let ui = ui.as_weak();
            t.start(TimerMode::Repeated, FRAME, move || {
                if let Some(ui) = ui.upgrade() {
                    if ui.window().is_minimized() {
                        pace(&ui);
                        return;
                    }
                    let more = with_state(|s| {
                        let now = Instant::now();
                        let ms = now.duration_since(s.last).as_secs_f32() * 1000.0;
                        s.last = now;
                        s.kite.tick(ms);
                        if !s.motion_reduced && s.view.icon() == Icon::Connected {
                            s.cloud_ms = (s.cloud_ms + ms.min(100.0)) % (3.0 * CLOUD_CYCLE_MS);
                        }
                        s.kite.animating()
                    });
                    draw_kite(&ui);
                    if !more {
                        TICK.with(Timer::stop);
                    }
                }
            });
        }
    });
}

/// Draws the whole window again, for when the system dropped what it showed.
fn repaint(ui: &AppWindow) {
    ui.set_repaint(!ui.get_repaint());
}

fn draw_kite(ui: &AppWindow) {
    let (f, cloud_ms) = with_state(|s| (s.kite.frame(), s.cloud_ms));
    // Slow enough to advance about one pixel per update in the default window.
    let elapsed = (cloud_ms / CLOUD_STEP_MS).floor() * CLOUD_STEP_MS;
    let phase = (elapsed % CLOUD_CYCLE_MS) / CLOUD_CYCLE_MS;
    let far_phase = (elapsed % FAR_CLOUD_CYCLE_MS) / FAR_CLOUD_CYCLE_MS;
    if ui.get_far_cloud_phase() != far_phase {
        ui.set_far_cloud_phase(far_phase);
    }
    if ui.get_cloud_phase() != phase {
        ui.set_cloud_phase(phase);
    }
    let p = f.points;
    ui.set_kite(KiteFrame {
        x0: p[0].0,
        y0: p[0].1,
        x1: p[1].0,
        y1: p[1].1,
        x2: p[2].0,
        y2: p[2].1,
        x3: p[3].0,
        y3: p[3].1,
        x4: p[4].0,
        y4: p[4].1,
        x5: p[5].0,
        y5: p[5].1,
        x6: p[6].0,
        y6: p[6].1,
        x7: p[7].0,
        y7: p[7].1,
        x8: p[8].0,
        y8: p[8].1,
        taut: f.taut,
        slack: f.slack,
        snapped: f.snapped,
        badge: f.badge,
        badge_scale: f.badge_scale,
        art: f.art,
        altitude: f.altitude,
    });
}

static READING: AtomicBool = AtomicBool::new(false);

/// Asks for the system's motion and text size choices each time the window opens, off the UI
/// thread: `gsettings` can hang when the session bus is gone, and the window must not wait for
/// it. One question at a time; the answer is applied when it comes.
fn read_system_prefs(ui: &AppWindow) {
    if READING.swap(true, Ordering::Relaxed) {
        return;
    }
    let ui = ui.as_weak();
    let spawned = std::thread::Builder::new()
        .name("kite-prefs".into())
        .spawn(move || {
            let (reduced, scale) = system_prefs();
            // Debug builds only: large text for screenshots without changing the system setting.
            #[cfg(debug_assertions)]
            let scale = std::env::var("KITE_TEXT_SCALE")
                .ok()
                .and_then(|v| v.parse::<f32>().ok())
                .filter(|s| s.is_finite())
                .map_or(scale, |s| s.clamp(1.0, 3.0));
            READING.store(false, Ordering::Relaxed);
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui.upgrade() {
                    let reduced = with_state(|s| {
                        let reduced = s.reduced || reduced;
                        s.kite.set_reduced(reduced);
                        s.motion_reduced = reduced;
                        reduced
                    });
                    let theme = ui.global::<Theme>();
                    theme.set_reduced_motion(reduced);
                    theme.set_text_scale(scale);
                    pace(&ui);
                    draw_kite(&ui);
                }
            });
        });
    if spawned.is_err() {
        READING.store(false, Ordering::Relaxed);
    }
}

#[cfg(not(windows))]
fn gsettings(key: &str) -> Option<String> {
    let out = std::process::Command::new("/usr/bin/gsettings")
        .args(["get", "org.gnome.desktop.interface", key])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8(out.stdout).ok())?
}

/// Whether to reduce motion, and by what factor to scale text (never below the designed size).
#[cfg(windows)]
fn system_prefs() -> (bool, f32) {
    let reduced = kite_win::prefs::animations() == Some(false);
    (
        reduced,
        present::text_scale(kite_win::prefs::text_scale_percent()),
    )
}

/// Whether to reduce motion, and by what factor to scale text (never below the designed size).
/// shortcut: GNOME's settings only; read KDE's and the desktop portal's when they are asked for.
/// macOS is not read.
#[cfg(not(windows))]
fn system_prefs() -> (bool, f32) {
    if !cfg!(target_os = "linux") {
        return (false, 1.0);
    }
    let reduced = gsettings("enable-animations").is_some_and(|v| v.trim() == "false");
    let scale = gsettings("text-scaling-factor")
        .and_then(|v| v.trim().parse::<f32>().ok())
        .filter(|s| s.is_finite())
        .map_or(1.0, |s| s.clamp(1.0, 3.0));
    (reduced, scale)
}

/// Puts `rows` in the model, touching only the rows that differ: a redraw must not replace the
/// rows under a click or restart what a row animates.
fn sync<T: Clone + PartialEq + 'static>(model: &VecModel<T>, rows: Vec<T>) {
    if rows.len() != model.row_count() {
        model.set_vec(rows);
        return;
    }
    for (i, row) in rows.into_iter().enumerate() {
        if model.row_data(i).as_ref() != Some(&row) {
            model.set_row_data(i, row);
        }
    }
}

fn with_state<T>(f: impl FnOnce(&mut State) -> T) -> T {
    STATE.with_borrow_mut(|s| f(s.as_mut().expect("state is set before the loop starts")))
}

fn main() -> Result<(), slint::PlatformError> {
    #[cfg(windows)]
    if let Some(result) = windows_pair::run_if_requested() {
        return result;
    }

    let mut lock = single_instance();
    let started = Instant::now();
    while matches!(lock, Lock::Taken) {
        // The copy that started at login may be hidden: ask it to show its window.
        if launch::dir().is_some_and(|d| launch::wake(&d)) {
            return Ok(());
        }
        // One that is quitting cannot be asked, and is gone when its connection has ended.
        if started.elapsed() > QUIT_WAIT {
            eprintln!("kite-desktop: already running");
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
        lock = single_instance();
    }
    let _lock = match lock {
        Lock::Held(file) => Some(file),
        // Without a lock the app still runs; at worst there are two tray icons.
        _ => None,
    };
    let hidden = std::env::args().any(|a| a == "--hidden");
    let reduced = std::env::args().any(|a| a == "--reduced-motion");
    let settings_path = Settings::path();
    let paired_phones = Rc::new(VecModel::default());
    let choices = Rc::new(VecModel::default());
    let speed_limits = Rc::new(VecModel::default());
    let phones = Rc::new(VecModel::default());
    let settings = settings_path
        .as_deref()
        .map(Settings::load)
        .unwrap_or_default();
    let mut kite = Kite::new();
    kite.set_reduced(reduced);
    let (discover, selected) = tokio::sync::watch::channel(None);
    let (cmds, rx) = unbounded_channel();
    STATE.set(Some(State {
        wifi_text: settings.wifi_addr.clone(),
        settings,
        settings_path,
        picked: None,
        auto_wifi: false,
        stuck: None,
        steps: None,
        view: View::default(),
        discover,
        found: None,
        action_pending: None,
        phones: phones.clone(),
        paired_phones: paired_phones.clone(),
        choices: choices.clone(),
        choosing: None,
        new_phone: None,
        auto_connect: None,
        allow_phone_connect: None,
        encrypted_dns: None,
        steady: None,
        block_microsoft: None,
        data: None,
        speed_limits: speed_limits.clone(),
        settings_sent: 0,
        lost: None,
        kite,
        looks: 0,
        cloud_ms: CLOUD_CYCLE_MS * CLOUD_REST,
        motion_reduced: reduced,
        open: false,
        occluded: false,
        #[cfg(windows)]
        fitted: false,
        last: Instant::now(),
        #[cfg(not(windows))]
        cmds: cmds.clone(),
        #[cfg(not(windows))]
        after_pairing: AfterPairing::No,
        #[cfg(not(windows))]
        pairing_with: None,
        reduced,
    }));

    let ui = AppWindow::new()?;
    ui.set_version(env!("CARGO_PKG_VERSION").into());
    ui.on_pair_digit(|code, index| {
        usize::try_from(index)
            .ok()
            .and_then(|index| code.chars().nth(index))
            .map_or_else(SharedString::default, |digit| digit.to_string().into())
    });
    ui.set_phones(ModelRc::from(phones));
    ui.set_paired_phones(ModelRc::from(paired_phones));
    ui.set_choices(ModelRc::from(choices));
    ui.set_speed_limits(ModelRc::from(speed_limits));
    if let Some(pick) = with_state(|s| s.settings.theme) {
        apply_theme(&ui, pick);
    }
    #[cfg(debug_assertions)]
    debug_preview(&ui);
    let tray = Tray::new()?;
    let visible = Arc::new(AtomicBool::new(false));

    // The worker thread talks to the daemon; the UI thread only draws what it publishes.
    let (ui_weak, tray_weak) = (ui.as_weak(), tray.as_weak());
    let (discovery_ui, discovery_tray) = (ui.as_weak(), tray.as_weak());
    let (seen, told) = (visible.clone(), cmds.clone());
    std::thread::Builder::new()
        .name("kite-worker".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("the tokio runtime starts");
            let publish = move |view: View| {
                let (ui, tray) = (ui_weak.clone(), tray_weak.clone());
                let told = told.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    let pair_answered = with_state(|s| {
                        let answered =
                            view.pair_answers != s.view.pair_answers || view.unreachable.is_some();
                        let previous = s.view.state();
                        let stopping = s.action_pending == Some(Action::Disconnect);
                        if view.action_answers != s.view.action_answers
                            || view.unreachable.is_some()
                        {
                            s.action_pending = None;
                        }
                        if view.setting_answers == s.settings_sent || view.unreachable.is_some() {
                            s.auto_connect = None;
                            s.allow_phone_connect = None;
                            s.encrypted_dns = None;
                            s.steady = None;
                            s.block_microsoft = None;
                            s.data = None;
                        }
                        if let Some(text) = present::data_notice(data_use(&s.view), data_use(&view))
                        {
                            notify::show(&text);
                        }
                        s.view = view;
                        follow_kill_switch(s, &told);
                        tell_of_kill_switch(s, previous);
                        show_kite(s, previous, stopping);
                        answered
                    });
                    if let (Some(ui), Some(tray)) = (ui.upgrade(), tray.upgrade()) {
                        if pair_answered {
                            ui.set_pair_pending(false);
                        }
                        render(&ui, &tray);
                    }
                });
            };
            // A debug build can talk to the fake daemon of the examples; a release build never
            // takes the socket from the environment.
            let socket = PathBuf::from(kite_ipc::DEFAULT_SOCKET);
            #[cfg(debug_assertions)]
            let socket = std::env::var_os("KITE_SOCKET").map_or(socket, PathBuf::from);
            rt.spawn(worker::discover(
                socket.clone(),
                selected,
                move |target, result| {
                    let (ui, tray) = (discovery_ui.clone(), discovery_tray.clone());
                    let _ = slint::invoke_from_event_loop(move || {
                        with_state(|s| {
                            if transport(s, false).as_ref() == Some(&target)
                                && s.view.state() == Some(Tunnel::Idle)
                            {
                                s.found = Some((target, result));
                                let stopping = s.action_pending == Some(Action::Disconnect);
                                show_kite(s, s.view.state(), stopping);
                            }
                        });
                        if let (Some(ui), Some(tray)) = (ui.upgrade(), tray.upgrade()) {
                            render(&ui, &tray);
                        }
                    });
                },
            ));
            rt.block_on(worker::run(socket, rx, seen, publish));
            // It ends once Quit is done.
            let _ = slint::quit_event_loop();
        })
        .map_err(|e| slint::PlatformError::Other(e.to_string()))?;

    wire(&ui, &tray, &cmds, &visible);
    listen_for_launches(&ui, &cmds, &visible);
    if !hidden {
        show(&ui, &cmds, &visible)?;
    }
    render(&ui, &tray);
    slint::run_event_loop_until_quit()
}

/// Debug builds only, for screenshots that must not change the system's settings: `KITE_THEME`
/// (`dark` or `light`) picks the colours. On Windows, where pairing needs the installed app and
/// Windows consent, `KITE_PAIR_PREVIEW` (`code` or `done`) shows that step with made-up values.
#[cfg(debug_assertions)]
fn debug_preview(ui: &AppWindow) {
    use slint::language::ColorScheme;
    let scheme = match std::env::var("KITE_THEME").as_deref() {
        Ok("dark") => ColorScheme::Dark,
        Ok("light") => ColorScheme::Light,
        _ => ColorScheme::Unknown,
    };
    if scheme != ColorScheme::Unknown {
        ui.global::<ui::Palette>().set_color_scheme(scheme);
    }
    #[cfg(windows)]
    if let Ok(step @ ("code" | "done")) = std::env::var("KITE_PAIR_PREVIEW").as_deref() {
        ui.set_pair_elevating(true);
        ui.set_pair_display_fingerprint("3F2A 91C0 77D4 0B1E".into());
        ui.set_pair_display_code("482193".into());
        if step == "done" {
            ui.set_pair_phone_fingerprint("8C1D 4E70 B2A9 5F36".into());
        }
    }
}

/// Shows the window each time another launch of Kite knocks, so the app menu works even where
/// there is no tray icon to open it from.
fn listen_for_launches(ui: &AppWindow, cmds: &UnboundedSender<Cmd>, visible: &Arc<AtomicBool>) {
    let Some(listener) = launch::dir().and_then(|d| launch::announce(&d)) else {
        return;
    };
    let (ui, cmds, visible) = (ui.as_weak(), cmds.clone(), visible.clone());
    // Knocks that arrive before the window has been shown count once.
    let pending = Arc::new(AtomicBool::new(false));
    let _ = std::thread::Builder::new()
        .name("kite-launch".into())
        .spawn(move || {
            for knock in listener.incoming() {
                if knock.is_err() {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                if pending.swap(true, Ordering::Relaxed) {
                    continue;
                }
                let (ui, cmds, visible, done) =
                    (ui.clone(), cmds.clone(), visible.clone(), pending.clone());
                let queued = slint::invoke_from_event_loop(move || {
                    done.store(false, Ordering::Relaxed);
                    if let Some(ui) = ui.upgrade() {
                        ui.window().set_minimized(false);
                        let _ = show(&ui, &cmds, &visible);
                    }
                });
                if queued.is_err() {
                    return; // the event loop has ended
                }
            }
        });
}

fn show(
    ui: &AppWindow,
    cmds: &UnboundedSender<Cmd>,
    visible: &AtomicBool,
) -> Result<(), slint::PlatformError> {
    visible.store(true, Ordering::Relaxed);
    let _ = cmds.send(Cmd::Opened);
    // Opening a window that is already open only brings it back to the front. One that was closed opens at
    // rest in the state it is in: what changed meanwhile is not replayed, and the loops start from there.
    let was_open = with_state(|s| std::mem::replace(&mut s.open, true));
    if !was_open {
        ui.global::<Theme>()
            .set_reduced_motion(with_state(|s| s.motion_reduced));
        with_state(|s| s.occluded = false);
        draw_kite(ui);
        read_system_prefs(ui);
    }
    let shown = ui.show();
    if was_open {
        // It may be minimised or behind another window.
        ui.window().set_minimized(false);
        ui.window().with_winit_window(|w| w.focus_window());
    }
    #[cfg(windows)]
    if shown.is_ok() {
        dress_window(ui);
    }
    if shown.is_ok() {
        pace(ui);
    } else {
        with_state(|s| {
            s.open = false;
            if s.view.paired == 0 {
                s.found = None;
                s.discover.send_replace(None);
            }
        });
        TICK.with(Timer::stop);
    }
    shown
}

/// The first `show` only asks for a window: the event loop makes it later, and until then there is
/// nothing to colour or move.
#[cfg(windows)]
fn dress_window(ui: &AppWindow) {
    let ui = ui.as_weak();
    let _ = slint::spawn_local(async move {
        let Some(ui) = ui.upgrade() else { return };
        if ui.window().winit_window().await.is_err() {
            return;
        }
        if !with_state(|s| std::mem::replace(&mut s.fitted, true)) {
            kite_win::prefs::fit_window_to_work_area(&ui.window().window_handle());
        }
        apply_caption(ui.window(), &ui.global::<Theme>());
    });
}

#[cfg(windows)]
fn apply_caption(window: &slint::Window, theme: &Theme<'_>) {
    fn rgb(color: slint::Color) -> [u8; 3] {
        [color.red(), color.green(), color.blue()]
    }

    kite_win::prefs::theme_caption(
        &window.window_handle(),
        theme.get_dark(),
        rgb(theme.get_bg()),
        rgb(theme.get_text()),
    );
}

fn wire(ui: &AppWindow, tray: &Tray, cmds: &UnboundedSender<Cmd>, visible: &Arc<AtomicBool>) {
    #[cfg(windows)]
    {
        let handle = ui.as_weak();
        ui.on_caption_theme_changed(move || {
            if let Some(ui) = handle.upgrade() {
                apply_caption(ui.window(), &ui.global::<Theme>());
            }
        });
    }

    #[cfg(windows)]
    let cancel_pairing = windows_pair::wire(ui, cmds);

    // Closing the window hides it; the tray keeps the program alive.
    let (handle, v) = (ui.as_weak(), visible.clone());
    #[cfg(not(windows))]
    let cancel_pairing = cmds.clone();
    ui.window().on_close_requested(move || {
        #[cfg(windows)]
        cancel_pairing();
        #[cfg(not(windows))]
        let _ = cancel_pairing.send(Cmd::PairCancel);
        v.store(false, Ordering::Relaxed);
        with_state(|s| s.open = false);
        if let Some(ui) = handle.upgrade() {
            ui.set_searching(false);
        }
        TICK.with(Timer::stop);
        slint::CloseRequestResponse::HideWindow
    });

    let handle = (ui.as_weak(), tray.as_weak());
    let redraw = move || {
        if let (Some(ui), Some(tray)) = (handle.0.upgrade(), handle.1.upgrade()) {
            render(&ui, &tray);
        }
    };

    let handle = ui.as_weak();
    ui.window().on_winit_window_event(move |_, event| {
        if let Some(ui) = handle.upgrade() {
            match event {
                WindowEvent::Occluded(occluded) => {
                    with_state(|s| s.occluded = *occluded);
                    if !occluded {
                        repaint(&ui);
                    }
                    pace(&ui);
                }
                #[cfg(windows)]
                WindowEvent::RedrawRequested
                    if kite_win::prefs::lost_content(&ui.window().window_handle()) =>
                {
                    repaint(&ui);
                }
                WindowEvent::Focused(_) | WindowEvent::Resized(_) => pace(&ui),
                WindowEvent::MouseWheel { .. } if ui.get_wheel_changes() => {
                    ui.set_wheel_changes(false);
                    ui.set_wheel_turned(ui.get_wheel_turned().wrapping_add(1));
                    return EventResult::PreventDefault;
                }
                _ => {}
            }
        }
        EventResult::Propagate
    });

    let handle = ui.as_weak();
    ui.on_kite_visibility_changed(move || {
        if let Some(ui) = handle.upgrade() {
            pace(&ui);
        }
    });

    let (handle, c, r) = (ui.as_weak(), cmds.clone(), redraw.clone());
    let action = move || {
        if let Some(ui) = handle.upgrade() {
            if ui.get_locked()
                || (!ui.get_pair_elevating() && !ui.get_pair_pending() && ui.get_pair_step() == 0)
            {
                act(&c);
                r();
            }
        }
    };
    ui.on_action(action.clone());
    let (handle, c, v) = (ui.as_weak(), cmds.clone(), visible.clone());
    tray.on_toggle(move || {
        action();
        // Which phone is asked in the window.
        let mut asks = false;
        with_state(|s| asks = s.choosing.is_some());
        if let Some(ui) = handle.upgrade().filter(|_| asks) {
            let _ = show(&ui, &c, &v);
        }
    });
    let (c, r, handle) = (cmds.clone(), redraw.clone(), ui.as_weak());
    ui.on_choose_phone(move |row| {
        if let Some(ui) = handle.upgrade() {
            use_chosen(&ui, &c, row);
        }
        r();
    });
    let r = redraw.clone();
    ui.on_choose_cancel(move || {
        with_state(|s| s.choosing = None);
        r();
    });
    let last = RefCell::new(None);
    ui.on_second_click(move |label| second_click(&last, label));

    let (r, ui_weak, c, v) = (redraw.clone(), ui.as_weak(), cmds.clone(), visible.clone());
    tray.on_open(move || {
        if let Some(ui) = ui_weak.upgrade() {
            let _ = show(&ui, &c, &v);
        }
        r();
    });
    let (c, ui_weak, asked) = (cmds.clone(), ui.as_weak(), Cell::new(false));
    tray.on_quit(move || {
        // The connection ends first, which can take seconds. A second click does not wait for that, and the
        // service goes on with it alone.
        if asked.replace(true) || c.send(Cmd::Quit).is_err() {
            let _ = slint::quit_event_loop();
            return;
        }
        if let Some(dir) = launch::dir() {
            launch::leave(&dir);
        }
        if let Some(ui) = ui_weak.upgrade() {
            ui.window()
                .dispatch_event(slint::platform::WindowEvent::CloseRequested);
        }
        Timer::single_shot(QUIT_WAIT, || {
            let _ = slint::quit_event_loop();
        });
    });

    let r = redraw.clone();
    ui.on_select_phone(move |i| {
        with_state(|s| {
            s.picked = usize::try_from(i)
                .ok()
                .and_then(|i| s.view.devices.get(i))
                .map(|d| d.serial.clone());
        });
        r();
    });
    for main in [true, false] {
        let (r, handle) = (redraw.clone(), ui.as_weak());
        let take = move || {
            if let Some(ui) = handle.upgrade() {
                take_step(&ui, main);
            }
            r();
        };
        if main {
            ui.on_next(take);
        } else {
            ui.on_other(take);
        }
    }
    let r = redraw.clone();
    ui.on_set_way(move |way| {
        with_state(|s| {
            s.settings.automatic = way == 0;
            // What an older Kite goes by.
            s.settings.wifi = way == 2;
            remember(s);
        });
        r();
    });
    let r = redraw.clone();
    ui.on_set_wifi_addr(move |text| {
        with_state(|s| {
            s.wifi_text = text.into();
            // A bad one is not saved; the window says what is wrong and Connect waits.
            if let Ok(addr) = settings::clean_addr(&s.wifi_text) {
                s.settings.wifi_addr = addr.unwrap_or_default();
                remember(s);
            }
        });
        r();
    });
    let r = redraw.clone();
    ui.on_set_mode(move |i| {
        with_state(|s| {
            s.settings.mode = if i == 0 { Mode::Tun } else { Mode::Proxy };
            remember(s);
        });
        r();
    });
    let (c, r) = (cmds.clone(), redraw.clone());
    ui.on_set_kill_switch(move |on| {
        with_state(|s| {
            // A running tunnel keeps the kill switch it started with.
            if s.view.state().is_none_or(|st| st == Tunnel::Idle) {
                set_kill_switch(s, &c, on);
                if !on {
                    unblock(s, &c);
                }
            }
        });
        r();
    });
    let (c, r) = (cmds.clone(), redraw.clone());
    ui.on_unblock(move || {
        with_state(|s| unblock(s, &c));
        r();
    });

    let (c, r) = (cmds.clone(), redraw.clone());
    ui.on_set_auto_connect(move |on| {
        with_state(|s| {
            if c.send(Cmd::SetAutoConnect { on }).is_ok() {
                s.auto_connect = Some(on);
                s.settings_sent = s.settings_sent.wrapping_add(1);
            }
        });
        r();
    });
    let (c, r) = (cmds.clone(), redraw.clone());
    ui.on_set_allow_phone_connect(move |on| {
        with_state(|s| {
            if c.send(Cmd::SetAllowPhoneConnect { on }).is_ok() {
                s.allow_phone_connect = Some(on);
                s.settings_sent = s.settings_sent.wrapping_add(1);
            }
        });
        r();
    });
    let (c, r) = (cmds.clone(), redraw.clone());
    ui.on_set_encrypted_dns(move |on| {
        with_state(|s| {
            if c.send(Cmd::SetEncryptedDns { on }).is_ok() {
                s.encrypted_dns = Some(on);
                s.settings_sent = s.settings_sent.wrapping_add(1);
            }
        });
        r();
    });
    let (c, r) = (cmds.clone(), redraw.clone());
    ui.on_set_steady(move |on| {
        with_state(|s| {
            if c.send(Cmd::SetSteady { on }).is_ok() {
                s.steady = Some(on);
                s.settings_sent = s.settings_sent.wrapping_add(1);
            }
        });
        r();
    });
    let c = cmds.clone();
    ui.on_go_on_without_vpn(move || {
        with_state(|s| {
            if c.send(Cmd::GoOnWithoutVpn).is_ok() {
                s.settings_sent = s.settings_sent.wrapping_add(1);
            }
        });
    });
    let (c, r) = (cmds.clone(), redraw.clone());
    ui.on_set_block_microsoft(move |on| {
        with_state(|s| {
            if c.send(Cmd::SetBlockMicrosoft { on }).is_ok() {
                s.block_microsoft = Some(on);
                s.settings_sent = s.settings_sent.wrapping_add(1);
            }
        });
        r();
    });
    let (c, r) = (cmds.clone(), redraw.clone());
    ui.on_reset_data(move || {
        change_data(&c, Cmd::ResetData, |d| d.used = 0);
        r();
    });
    let (c, r) = (cmds.clone(), redraw.clone());
    ui.on_toggle_data_limit(move |on| {
        let used = with_state(|s| s.data.as_ref().or(data_use(&s.view)).map_or(0, |d| d.used));
        let bytes = on.then(|| present::first_limit(used));
        change_data(&c, Cmd::SetDataLimit { bytes }, |d| d.limit = bytes);
        r();
    });
    let (c, r) = (cmds.clone(), redraw.clone());
    ui.on_set_data_limit(move |text| {
        let used = with_state(|s| s.data.as_ref().or(data_use(&s.view)).map_or(0, |d| d.used));
        match present::typed_limit(&text, used) {
            Ok(bytes) => {
                let bytes = Some(bytes);
                change_data(&c, Cmd::SetDataLimit { bytes }, |d| d.limit = bytes);
                r();
                SharedString::default()
            }
            Err(why) => why.into(),
        }
    });
    let (c, r) = (cmds.clone(), redraw.clone());
    ui.on_set_speed_limit(move |i| {
        let mbps = usize::try_from(i)
            .ok()
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| present::SPEEDS.get(i))
            .copied();
        // The row past the fixed ones is what is set already.
        if i > present::SPEEDS.len() as i32 {
            return;
        }
        change_data(&c, Cmd::SetSpeedLimit { mbps }, |d| d.mbps = mbps);
        r();
    });
    let handle = ui.as_weak();
    ui.on_set_dark(move |dark| {
        let pick = if dark {
            ThemePick::Dark
        } else {
            ThemePick::Light
        };
        with_state(|s| {
            s.settings.theme = Some(pick);
            remember(s);
        });
        if let Some(ui) = handle.upgrade() {
            apply_theme(&ui, pick);
        }
    });
    let c = cmds.clone();
    ui.on_remove_phone(move |key| {
        let _ = c.send(Cmd::RemovePeer { key: key.into() });
    });

    #[cfg(not(windows))]
    let (c, handle) = (cmds.clone(), ui.as_weak());
    #[cfg(not(windows))]
    ui.on_pair_start(move || {
        let Some(ui) = handle.upgrade().filter(|ui| !ui.get_pair_pending()) else {
            return;
        };
        if let Some(transport) = with_state(|s| {
            (s.view.can_pair() && s.action_pending.is_none() && link(s, false).ready())
                .then(|| pairing_target(s))
                .flatten()
        }) {
            ui.set_pair_by_cable(present::by_cable(&transport));
            with_state(|s| s.pairing_with = Some(transport.clone()));
            ui.set_pair_pending(c.send(Cmd::PairStart { transport }).is_ok());
        }
    });
    #[cfg(not(windows))]
    {
        ui.on_pair_code_valid(|code| valid_pair_code(code.as_str()));
        ui.on_pair_code_digits(|typed| pair_code_digits(typed.as_str()).into());
        let (c, handle) = (cmds.clone(), ui.as_weak());
        ui.on_pair_submit(move |code| {
            if let Some(ui) = handle.upgrade() {
                if !ui.get_pair_pending() && valid_pair_code(code.as_str()) {
                    ui.set_pair_pending(c.send(Cmd::Pair { code: code.into() }).is_ok());
                }
            }
        });
        let c = cmds.clone();
        ui.on_pair_cancel(move || {
            let _ = c.send(Cmd::PairCancel);
        });
        let (c, handle) = (cmds.clone(), ui.as_weak());
        ui.on_pair_confirm(move || {
            if let Some(ui) = handle.upgrade().filter(|ui| !ui.get_pair_pending()) {
                ui.set_pair_pending(c.send(Cmd::PairConfirm).is_ok());
            }
        });
    }
}

/// The Windows caption follows through `caption-theme-changed`.
fn apply_theme(ui: &AppWindow, pick: ThemePick) {
    use slint::language::ColorScheme;
    ui.global::<ui::Palette>().set_color_scheme(match pick {
        ThemePick::Light => ColorScheme::Light,
        ThemePick::Dark => ColorScheme::Dark,
    });
}

/// What the field for the code keeps of what was typed or pasted.
#[cfg(any(test, not(windows)))]
fn pair_code_digits(typed: &str) -> String {
    let mut typed = kite_ipc::plain_digits(typed);
    typed.retain(|c| c.is_ascii_digit());
    typed
}

fn valid_pair_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|digit| digit.is_ascii_digit())
}

#[cfg(test)]
#[test]
fn the_pair_code_must_match_the_field_exactly() {
    assert!(valid_pair_code("012345"));
    for code in ["12345", "1234567", "12 3456", "123456a", "12345\u{0666}"] {
        assert!(!valid_pair_code(code));
    }
    assert_eq!(pair_code_digits("\u{6f1}\u{662}3 a-4"), "1234");
}

#[cfg(test)]
#[test]
fn the_code_field_takes_the_digits_of_other_keyboards() {
    use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
    use slint::platform::{Key, WindowEvent};

    struct Screen(std::rc::Rc<MinimalSoftwareWindow>);
    impl slint::platform::Platform for Screen {
        fn create_window_adapter(
            &self,
        ) -> Result<std::rc::Rc<dyn slint::platform::WindowAdapter>, slint::PlatformError> {
            Ok(self.0.clone())
        }
    }
    let screen = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(Screen(screen.clone()))).unwrap();
    let ui = AppWindow::new().unwrap();
    ui.on_pair_code_valid(|code| valid_pair_code(code.as_str()));
    ui.on_pair_code_digits(|typed| pair_code_digits(typed.as_str()).into());
    let sent = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let to = sent.clone();
    ui.on_pair_submit(move |code| to.borrow_mut().push(code.to_string()));
    ui.set_pair_step(1);
    screen.set_size(slint::PhysicalSize::new(396, 524));
    ui.show().unwrap();
    let mut pixels = vec![slint::Rgb8Pixel::default(); 396 * 524];
    screen.draw_if_needed(|r| {
        r.render(&mut pixels, 396);
    });
    let window = ui.window();
    window.dispatch_event(WindowEvent::WindowActiveChanged(true));
    let typed = "\u{6f1}\u{662}3a4-\u{6f0}\u{669}".chars();
    for key in typed.chain([char::from(Key::Return)]) {
        let text = slint::SharedString::from(key);
        window.dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        window.dispatch_event(WindowEvent::KeyReleased { text });
    }
    assert_eq!(*sent.borrow(), ["123409"]);
}

/// What the system dropped comes back only if the whole window is drawn, not just what changed.
#[cfg(test)]
#[test]
fn a_repaint_covers_the_whole_window() {
    use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
    use slint::{PhysicalSize, Rgb8Pixel};

    struct Screen(std::rc::Rc<MinimalSoftwareWindow>);
    impl slint::platform::Platform for Screen {
        fn create_window_adapter(
            &self,
        ) -> Result<std::rc::Rc<dyn slint::platform::WindowAdapter>, slint::PlatformError> {
            Ok(self.0.clone())
        }
    }
    let screen = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
    slint::platform::set_platform(Box::new(Screen(screen.clone()))).unwrap();
    let ui = AppWindow::new().unwrap();
    let size = PhysicalSize::new(396, 524);
    screen.set_size(size);
    ui.show().unwrap();
    let mut pixels = vec![Rgb8Pixel::default(); (size.width * size.height) as usize];
    let mut drawn = || {
        let mut area = 0;
        screen.draw_if_needed(|r| {
            let region = r.render(&mut pixels, size.width as usize);
            area = region.iter().map(|(_, s)| s.width * s.height).sum();
        });
        area
    };
    let all = size.width * size.height;
    assert_eq!(drawn(), all);
    assert!(drawn() < all, "nothing changed");
    for _ in 0..2 {
        repaint(&ui);
        assert_eq!(drawn(), all);
    }
}

fn picked(s: &State) -> Option<&str> {
    present::pick(&s.view.devices, s.picked.as_deref())
}

/// The address to send, or what is wrong with it. `connect` adds what the kill switch needs.
fn wifi_addr(s: &State, connect: bool) -> Result<Option<String>, &'static str> {
    let addr = settings::clean_addr(&s.wifi_text)?;
    if connect && s.settings.kill_switch && s.settings.mode == Mode::Tun {
        settings::for_kill_switch(addr)
    } else {
        Ok(addr)
    }
}

/// The phone of the last connection first.
fn by_last_use(phones: &[kite_ipc::PairedPhone]) -> Vec<&kite_ipc::PairedPhone> {
    let mut phones: Vec<_> = phones.iter().collect();
    phones.sort_by_key(|p| !p.last_used);
    phones
}

fn by_wifi(s: &State) -> bool {
    if s.settings.automatic {
        s.auto_wifi
    } else {
        s.settings.wifi
    }
}

fn link(s: &State, connect: bool) -> Link {
    let found = discovery(s).is_some();
    if by_wifi(s) {
        match present::wifi_link(wifi_addr(s, connect).is_ok(), found) {
            // A phone is on the cable, and that is the nearest thing to say what it lacks.
            Link::WifiRelay if s.settings.automatic && !s.view.devices.is_empty() => {
                present::usb_link(&s.view.devices, s.picked.as_deref(), found)
            }
            Link::WifiRelay if !s.open => Link::WifiUnseen,
            link => link,
        }
    } else {
        present::usb_link(&s.view.devices, s.picked.as_deref(), found)
    }
}

fn discovery(s: &State) -> Option<&Discovery> {
    probe_result(s)?.as_ref().ok()
}

fn probe_result(s: &State) -> Option<&ProbeResult> {
    let target = transport(s, false)?;
    s.found
        .as_ref()
        .filter(|(found, _)| *found == target)
        .map(|(_, result)| result)
}

fn phone_view(s: &State) -> View {
    present::for_phone(&s.view, discovery(s), link(s, false))
}

/// For the connections of this window, and in the service for those that start without it.
fn set_kill_switch(s: &mut State, cmds: &UnboundedSender<Cmd>, on: bool) {
    s.settings.kill_switch = on;
    remember(s);
    if cmds.send(Cmd::SetKillSwitch { on }).is_ok() {
        s.settings_sent = s.settings_sent.wrapping_add(1);
    }
}

/// Lifts what the kill switch left blocked when the last connection ended.
fn unblock(s: &mut State, cmds: &UnboundedSender<Cmd>) {
    if s.view.blocked() && s.action_pending.is_none() && cmds.send(Cmd::Disconnect).is_ok() {
        s.action_pending = Some(Action::Disconnect);
    }
}

/// With the window closed, a kill switch that holds the Internet must not go unnoticed.
fn tell_of_kill_switch(s: &mut State, previous: Option<Tunnel>) {
    if let Some(text) = present::kill_switch_notice(previous, &s.view).filter(|_| !s.open) {
        notify::show(text);
    }
    if s.view.state() != Some(Tunnel::Reconnecting) {
        s.lost = None;
        return;
    }
    // Already told of when the app has just started.
    if s.lost
        .replace(s.lost.unwrap_or_else(Instant::now))
        .is_none()
        && previous.is_some()
    {
        // Most losses are over in a second or two.
        Timer::single_shot(LOST_LONG, || {
            with_state(|s| {
                let blocks = s.view.status.as_ref().is_some_and(|st| st.kill_switch);
                if blocks && !s.open && s.lost.is_some_and(|t| t.elapsed() + FRAME >= LOST_LONG) {
                    notify::show(present::BLOCKED_NOTICE);
                }
            });
        });
    }
}

/// The service keeps the kill switch, so another window or an earlier one may have changed it. One that was
/// never told gets what this window has had until now.
fn follow_kill_switch(s: &mut State, cmds: &UnboundedSender<Cmd>) {
    let Some(status) = s.view.status.as_ref() else {
        return;
    };
    if s.view.setting_answers != s.settings_sent {
        return;
    }
    match status.kill_switch_setting {
        None if s.view.setting_refused.is_none() => {
            set_kill_switch(s, cmds, s.settings.kill_switch)
        }
        Some(on) if on != s.settings.kill_switch => {
            s.settings.kill_switch = on;
            remember(s);
        }
        _ => {}
    }
}

fn show_kite(s: &mut State, previous: Option<Tunnel>, stopping: bool) {
    if s.kite
        .show(present::kite_state(&phone_view(s), previous, stopping))
        && !s.open
    {
        s.kite.settle();
    }
    let looks = s.view.looks();
    if looks != s.looks {
        s.looks = looks;
        // A look nobody could see is not shown later.
        if looks > 0 && s.open && !s.occluded {
            s.kite.hop();
        }
    }
}

/// Where a Connect or a pairing goes; `None` while the choice cannot be used.
fn transport(s: &State, connect: bool) -> Option<Transport> {
    if by_wifi(s) {
        let addr = wifi_addr(s, connect).ok()?;
        Some(Transport::Wifi { addr, phone: None })
    } else {
        picked(s).map(|serial| Transport::Usb {
            serial: Some(serial.into()),
        })
    }
}

fn remember(s: &State) {
    // A setting that cannot be saved is only forgotten at the next start.
    if let Some(path) = &s.settings_path {
        let _ = s.settings.save(path);
    }
}

/// The last look at the phone was before it was paired; until the next one the window would offer to pair
/// it again.
fn found_is_paired(s: &mut State) {
    if let Some((_, Ok(found))) = &mut s.found {
        found.paired = true;
        found.pair_requested = false;
    }
}

/// Leaves the page of a finished pairing and connects to that phone.
#[cfg(not(windows))]
fn connect_after_pairing(s: &mut State) {
    s.after_pairing = AfterPairing::Over;
    let _ = s.cmds.send(Cmd::PairCancel);
    let Some(transport) = s.pairing_with.take() else {
        return;
    };
    let connect = Cmd::Connect {
        transport,
        mode: s.settings.mode,
        kill_switch: s.settings.kill_switch,
    };
    found_is_paired(s);
    if s.action_pending.is_none() && s.cmds.send(connect).is_ok() {
        s.action_pending = Some(Action::Connect);
    }
}

fn data_use(view: &View) -> Option<&kite_ipc::DataUse> {
    view.status.as_ref()?.data.as_ref()
}

/// Sends a change to the counter or its limits, and shows it until the daemon has answered.
fn change_data(cmds: &UnboundedSender<Cmd>, cmd: Cmd, change: impl FnOnce(&mut kite_ipc::DataUse)) {
    with_state(|s| {
        let Some(mut data) = s.data.or(data_use(&s.view).copied()) else {
            return;
        };
        if cmds.send(cmd).is_ok() {
            change(&mut data);
            s.data = Some(data);
            s.settings_sent = s.settings_sent.wrapping_add(1);
        }
    });
}

/// Whether a click on the button that says `label` is the second half of a double click that began on another
/// one in its place: Cancel is where Connect was. The same button again is a new try.
fn second_click(last: &RefCell<Option<(Instant, SharedString)>>, label: SharedString) -> bool {
    let mut last = last.borrow_mut();
    let again = last
        .as_ref()
        .is_some_and(|(at, was)| *was != label && at.elapsed() < DOUBLE_CLICK);
    if !again {
        *last = Some((Instant::now(), label));
    }
    again
}

/// The window and tray share one in-flight request.
fn act(cmds: &UnboundedSender<Cmd>) {
    with_state(|s| {
        let card = present::card(&phone_view(s), s.settings.mode, link(s, true));
        if s.action_pending.is_some()
            || s.choosing.is_some()
            || !card.enabled
            || s.view.unreachable.is_some()
            || s.view.recovery_request().is_some()
        {
            return;
        }
        let cmd = match card.action {
            Action::Disconnect => Cmd::Disconnect,
            Action::Connect => {
                let asks = discovery(s).and_then(Choosing::between);
                if asks.is_some() {
                    s.choosing = asks;
                    return;
                }
                let Some(transport) = transport(s, true) else {
                    return;
                };
                Cmd::Connect {
                    transport,
                    mode: s.settings.mode,
                    kill_switch: s.settings.kill_switch,
                }
            }
        };
        if cmds.send(cmd).is_ok() {
            s.action_pending = Some(card.action);
        }
    });
}

/// How long something has to be missing before the window offers a way out in place of Connect. A look at the phone
/// takes a moment, and a button must not change under the mouse.
const STUCK: Duration = Duration::from_secs(2);

/// What the window lets the user copy for someone who helps.
fn about(s: &State, v: &View, way: &str, raw: &str) -> String {
    let mut known: Vec<&str> = vec![s.wifi_text.trim()];
    known.extend(v.devices.iter().map(|d| d.serial.as_str()));
    known.extend(v.paired_phones.iter().filter_map(|p| p.name.as_deref()));
    known.extend(v.status.as_ref().and_then(|st| st.phone.as_deref()));
    let system = match std::env::consts::OS {
        "windows" => "Windows",
        "macos" => "macOS",
        _ => "Linux",
    };
    let mode = match s.settings.mode {
        Mode::Tun => "Full",
        Mode::Proxy => "Proxy only",
    };
    format!(
        "Kite {} · {system}\nTransport: {way} · Mode: {mode}\nError: {}",
        env!("CARGO_PKG_VERSION"),
        present::without_private(raw, &known)
    )
}

/// Goes the way that the window offers where Connect cannot work.
fn take_step(ui: &AppWindow, main: bool) {
    let step = with_state(|s| {
        let (next, other) = s.steps.unzip();
        let step = if main { next } else { other.flatten() };
        if let Some(wifi @ (present::Step::Cable | present::Step::Wifi)) = step {
            s.settings.automatic = false;
            s.settings.wifi = wifi == present::Step::Wifi;
            remember(s);
        }
        step
    });
    if step == Some(present::Step::Address) {
        ui.set_settings_page(true);
        ui.set_sub("advanced".into());
    }
}

/// What the window asks. It stays as it was when it came up, whoever comes or goes meanwhile:
/// a row under a click does not become another one.
struct Choosing {
    phones: Vec<kite_ipc::PairedPhone>,
    /// The address of a new phone that is there too. It says nothing else about itself.
    new_phone: Option<String>,
}

#[derive(Debug, PartialEq)]
enum Chosen {
    /// The key of a paired phone.
    Connect(String),
    /// The address of the new phone.
    Pair(String),
}

impl Choosing {
    /// `None` when there is nothing to ask.
    fn between(found: &Discovery) -> Option<Self> {
        (found.nearby.len() + usize::from(found.new_phone.is_some()) > 1).then(|| Self {
            phones: found.nearby.clone(),
            new_phone: found.new_phone.clone(),
        })
    }

    /// The new phone's row comes after the others.
    fn at(self, row: i32) -> Option<Chosen> {
        let row = usize::try_from(row).ok()?;
        match self.phones.get(row) {
            Some(phone) => Some(Chosen::Connect(phone.key.clone())),
            None if row == self.phones.len() => self.new_phone.map(Chosen::Pair),
            None => None,
        }
    }
}

/// Connects to the phone at `row` of those the window asks about, or pairs the new one.
fn use_chosen(ui: &AppWindow, cmds: &UnboundedSender<Cmd>, row: i32) {
    let chosen = with_state(|s| s.choosing.take()).and_then(|c| c.at(row));
    match chosen {
        Some(Chosen::Connect(key)) => with_state(|s| {
            let connect = Cmd::Connect {
                transport: Transport::Wifi {
                    addr: None,
                    phone: Some(key),
                },
                mode: s.settings.mode,
                kill_switch: s.settings.kill_switch,
            };
            if s.action_pending.is_none() && cmds.send(connect).is_ok() {
                s.action_pending = Some(Action::Connect);
            }
        }),
        // The same as the button for it, which is another one on Windows.
        Some(Chosen::Pair(addr)) => {
            with_state(|s| s.new_phone = Some(addr));
            ui.invoke_pair_start();
            with_state(|s| s.new_phone = None);
        }
        None => {}
    }
}

/// Where a pairing goes: on WiFi to the new phone that was picked, or to the one that is there beside the paired
/// ones.
fn pairing_target(s: &State) -> Option<Transport> {
    let mut target = transport(s, false)?;
    if let Transport::Wifi { addr, .. } = &mut target {
        if addr.is_none() {
            let there = || discovery(s)?.new_phone.clone();
            *addr = s.new_phone.clone().or_else(there);
        }
    }
    Some(target)
}

fn render(ui: &AppWindow, tray: &Tray) {
    with_state(|s| {
        let pairs = ui.get_pair_elevating() || ui.get_pair_pending();
        if s.view.can_pair()
            && s.action_pending.is_none()
            && s.choosing.is_none()
            && matches!(s.view.pair, Pair::Idle | Pair::Failed(_))
            && !pairs
        {
            s.auto_wifi = picked(s).is_none();
        }
        let anywhere = Some(Transport::Wifi {
            addr: None,
            phone: None,
        });
        if !s.open || !s.view.can_pair() || transport(s, true) != anywhere {
            s.choosing = None;
        }
        let current = transport(s, false);
        if s.found
            .as_ref()
            .is_some_and(|(target, _)| Some(target) != current.as_ref())
        {
            s.found = None;
        }
        let mut target = None;
        // With the window closed only a USB phone is looked for: nothing goes out on the network.
        let usb = matches!(current, Some(Transport::Usb { .. }));
        if (s.open || (s.view.paired > 0 && usb))
            && s.view.can_pair()
            && s.action_pending.is_none()
            && matches!(s.view.pair, Pair::Idle | Pair::Failed(_))
            && !pairs
        {
            target = current;
        }
        s.discover.send_if_modified(|selected| {
            if *selected == target {
                return false;
            }
            *selected = target;
            true
        });
        let view = phone_view(s);
        let v = &view;
        let phone = picked(s).map(String::from);
        let phone = phone.as_deref();
        let current_link = link(s, true);
        let card = present::card(v, s.settings.mode, current_link);
        let wifi_error = wifi_addr(s, true).err().unwrap_or_default();
        let kind = match card.icon {
            Icon::Disconnected => Kind::Disconnected,
            Icon::Connecting => Kind::Connecting,
            Icon::Connected => Kind::Connected,
            Icon::Error => Kind::Error,
        };
        ui.set_blocker(v.unreachable.clone().unwrap_or_default().into());
        ui.set_kind(kind);
        let recovery = v.recovery_request().is_some();
        let unpaired = present::pair_ready(v, link(s, false));
        let ask_to_open = unpaired && present::ask_to_open_kite(by_wifi(s), discovery(s));
        ui.set_headline(card.headline.into());
        let detail = if ask_to_open {
            present::OPEN_KITE
        } else if unpaired && discovery(s).is_some_and(|phone| phone.pair_requested) {
            "Your phone is asking to pair"
        } else {
            card.detail.as_str()
        };
        ui.set_detail(detail.into());
        ui.set_phone_vpn(card.vpn);
        ui.set_waits_for_vpn(card.waits);
        let running = v
            .status
            .as_ref()
            .filter(|st| st.state != Tunnel::Idle || st.looking);
        let way = match running.and_then(|st| st.transport.as_deref()) {
            Some("usb") => "USB",
            Some(_) => "WiFi",
            None if by_wifi(s) => "WiFi",
            None => "USB",
        };
        let limit_reached = v.limit_reached().is_some();
        let link_status = match card.icon {
            Icon::Connected => "Connected",
            Icon::Connecting => "Connecting",
            _ if v.state() == Some(Tunnel::Reconnecting) => "Reconnecting",
            _ if v.looking() => "Searching",
            _ if limit_reached => "Data limit",
            _ if current_link.ready() => "Ready",
            _ => "Waiting",
        };
        ui.set_link_pill(format!("{way} · {link_status}").into());
        let details = if card.details.is_empty()
            && v.can_pair()
            && v.message.is_none()
            && v.failure().is_none()
            && wifi_error.is_empty()
            && s.action_pending.is_none()
        {
            probe_result(s)
                .and_then(|result| result.as_ref().err())
                .map_or("", String::as_str)
        } else {
            &card.details
        };
        let raw = if details.is_empty()
            && !matches!(v.state(), Some(Tunnel::Connected | Tunnel::Connecting))
        {
            v.failure()
                .or(v.message.as_deref())
                .unwrap_or(match &v.pair {
                    Pair::Failed(why) => why,
                    _ => "",
                })
        } else {
            details
        };
        ui.set_details(if raw.is_empty() {
            SharedString::default()
        } else {
            about(s, v, way, raw).into()
        });
        let (plain, _) = present::explain(raw);
        ui.set_details_says(plain.into());
        ui.set_details_title(ui.get_headline());
        s.steps = (card.action == Action::Connect
            && !card.enabled
            && !unpaired
            && !recovery
            && !limit_reached
            && s.action_pending.is_none())
        .then(|| present::steps(current_link, s.settings.automatic))
        .flatten();
        if s.steps.is_none() {
            s.stuck = None;
        } else if s.stuck.is_none() {
            s.stuck = Some(Instant::now());
            let handle = (ui.as_weak(), tray.as_weak());
            Timer::single_shot(STUCK, move || {
                if let (Some(ui), Some(tray)) = (handle.0.upgrade(), handle.1.upgrade()) {
                    render(&ui, &tray);
                }
            });
        }
        let lasts = s.stuck.is_some_and(|at| at.elapsed() + FRAME >= STUCK);
        let (next, other) = s.steps.filter(|_| lasts).unzip();
        let say = |step: Option<present::Step>| {
            let label = step.map_or("", present::Step::label);
            (
                label.into(),
                step.map(present::Step::url).unwrap_or_default().into(),
            )
        };
        let (label, url) = say(next);
        ui.set_next_label(label);
        ui.set_next_url(url);
        let (label, url) = say(other.flatten());
        ui.set_other_label(label);
        ui.set_other_url(url);
        ui.set_more_details(!card.details.is_empty());
        let rows = s.choosing.as_ref().map(|c| {
            ui.set_headline("Which phone?".into());
            ui.set_detail(present::choice_detail(c.phones.len()).into());
            ui.set_new_phone(c.new_phone.is_some());
            present::choices(&c.phones)
        });
        let rows = rows.unwrap_or_default().into_iter().map(Into::into);
        sync(&s.choices, rows.collect());
        ui.set_choosing(s.choosing.is_some());
        ui.set_stops(v.state() == Some(Tunnel::Reconnecting) || v.looking());
        ui.set_main_pair(unpaired || recovery);
        ui.set_searching(v.looking() && s.open);
        ui.set_pair_again(recovery);
        ui.set_action_label(
            if recovery {
                "Pair again"
            } else if unpaired {
                "Pair this phone"
            } else if s.view.paired == 0 && card.action == Action::Connect {
                // No phone stored and none found yet.
                "Pair a phone"
            } else {
                card.label
            }
            .into(),
        );
        ui.set_action_enabled(card.enabled || unpaired || recovery);
        ui.set_action_pending(
            match s.action_pending {
                Some(Action::Connect) => "Connecting",
                Some(Action::Disconnect) if v.state() == Some(Tunnel::Connecting) => "Cancelling",
                Some(Action::Disconnect) => "Disconnecting",
                None => "",
            }
            .into(),
        );
        let devices = v.devices.iter().take(present::MAX_PHONES);
        let phone_index = devices
            .clone()
            .position(|d| phone == Some(d.serial.as_str()))
            .and_then(|index| i32::try_from(index).ok())
            .unwrap_or(-1);
        sync(
            &s.phones,
            devices
                .map(|d| {
                    let note = present::phone_note(&d.state);
                    if note.is_empty() {
                        d.serial.as_str().into()
                    } else {
                        format!("{} · {note}", d.serial).into()
                    }
                })
                .collect(),
        );
        ui.set_phone_index(phone_index);
        sync(
            &s.paired_phones,
            by_last_use(&v.paired_phones)
                .into_iter()
                .take(kite_ipc::MAX_LISTED)
                .map(|p| PairedPhone {
                    key: p.key.as_str().into(),
                    name: present::phone_name(p.name.as_deref()).into(),
                    fingerprint: p.fingerprint.as_str().into(),
                })
                .collect(),
        );
        ui.set_phones_note(present::phones_note(v).into());
        let mode = running.and_then(|st| st.mode).unwrap_or(s.settings.mode);
        let kill_switch = running.map_or(s.settings.kill_switch, |st| st.kill_switch);
        ui.set_locked(running.is_some());
        ui.set_mode(i32::from(mode == Mode::Proxy));
        ui.set_kill_switch(kill_switch);
        ui.set_auto_connect(
            s.auto_connect
                .unwrap_or(v.status.as_ref().is_some_and(|st| st.auto_connect)),
        );
        ui.set_allow_phone_connect(
            s.allow_phone_connect
                .unwrap_or(v.status.as_ref().is_some_and(|st| st.allow_phone_connect)),
        );
        ui.set_encrypted_dns(
            s.encrypted_dns
                .unwrap_or(v.status.as_ref().is_some_and(|st| st.encrypted_dns)),
        );
        ui.set_steady(
            s.steady
                .unwrap_or(v.status.as_ref().is_some_and(|st| st.steady)),
        );
        ui.set_steady_cannot(v.status.as_ref().is_some_and(|st| st.steady_cannot));
        let block = v.status.as_ref().and_then(|st| st.block_microsoft);
        ui.set_can_block_microsoft(block.is_some());
        ui.set_block_microsoft(s.block_microsoft.or(block).unwrap_or(false));
        ui.set_block_microsoft_failed(
            v.status
                .as_ref()
                .is_some_and(|st| st.block_microsoft_error.is_some()),
        );
        let data = s.data.as_ref().or(data_use(v));
        ui.set_counts_data(data.is_some());
        ui.set_limit_reached(limit_reached);
        ui.set_blocked(v.blocked());
        if let Some(d) = data {
            ui.set_data_used(kite_ipc::format_bytes(d.used).into());
            ui.set_data_since(present::since(d.since, &jiff::tz::TimeZone::system()).into());
            ui.set_data_amount(present::amount(d).into());
            ui.set_data_part(
                d.limit
                    .map_or(-1.0, |limit| (d.used as f64 / limit as f64).min(1.0) as f32),
            );
            ui.set_data_note(present::near_note(d).into());
            ui.set_data_limit_on(d.limit.is_some());
            // The number alone: the field has the unit beside it.
            ui.set_data_limit(d.limit.map_or_else(SharedString::default, |l| {
                kite_ipc::format_limit(l).trim_end_matches(" GB").into()
            }));
            let (rows, at) = present::speed_rows(d.mbps);
            sync(&s.speed_limits, rows.into_iter().map(Into::into).collect());
            ui.set_speed_limit(i32::try_from(at).unwrap_or(0));
        }
        ui.set_settings_note(
            v.setting_refused
                .as_deref()
                .map_or_else(String::new, |why| {
                    format!("Not changed: {}", present::explain(why).0)
                })
                .into(),
        );
        ui.set_show_speed(card.icon == Icon::Connected);
        ui.set_summary_name(present::link_name(v, phone).into());
        ui.set_uptime(present::uptime(v.uptime).into());
        ui.set_speed_up(format_rate(v.up).into());
        ui.set_speed_down(format_rate(v.down).into());
        let (step, fingerprint, note) = match &v.pair {
            Pair::Idle => (0, String::new(), String::new()),
            Pair::Failed(why) => {
                let why = present::link_error(why).map_or_else(|| why.clone(), Into::into);
                (0, String::new(), why)
            }
            Pair::Waiting { fingerprint } => (1, fingerprint.clone(), String::new()),
            #[cfg(not(windows))]
            Pair::Display { .. } | Pair::Confirm { .. } => (3, String::new(), String::new()),
            #[cfg(not(windows))]
            Pair::Done(_) => (2, String::new(), String::new()),
        };
        #[cfg(not(windows))]
        if let Pair::Display {
            fingerprint,
            attempt,
        } = &v.pair
        {
            ui.set_pair_display_code(attempt.code.as_str().into());
            ui.set_pair_display_fingerprint(fingerprint.as_str().into());
        } else {
            ui.set_pair_display_code("".into());
            ui.set_pair_display_fingerprint("".into());
        }
        // Stored: Done says Paired for a moment, then the connection starts without another click.
        #[cfg(not(windows))]
        let step = {
            let stored = matches!(v.pair, Pair::Done(_));
            if !stored {
                s.after_pairing = AfterPairing::No;
            } else if s.after_pairing == AfterPairing::No {
                s.after_pairing = AfterPairing::Shown;
                ui.set_pair_paired(ui.get_pair_phone_fingerprint() != "");
                let handle = (ui.as_weak(), tray.as_weak());
                Timer::single_shot(PAIRED_SHOWN, move || {
                    if let (Some(ui), Some(tray)) = (handle.0.upgrade(), handle.1.upgrade()) {
                        with_state(connect_after_pairing);
                        ui.set_pair_paired(false);
                        render(&ui, &tray);
                    }
                });
            }
            if ui.get_pair_paired() {
                3
            } else {
                ui.set_pair_phone_fingerprint(match &v.pair {
                    Pair::Confirm { fingerprint, .. } => fingerprint.as_str().into(),
                    _ => "".into(),
                });
                if s.after_pairing == AfterPairing::Over {
                    0
                } else {
                    step
                }
            }
        };
        ui.set_fingerprint(fingerprint.into());
        ui.set_pair_step(step);
        ui.set_pair_note(note.into());
        #[cfg(target_os = "linux")]
        ui.set_pair_command(
            v.linux_pair_fallback
                .as_ref()
                .filter(|(target, _)| {
                    v.can_pair() && v.paired == 0 && transport(s, false).as_ref() == Some(target)
                })
                .map_or("", |(_, command)| command.as_str())
                .into(),
        );
        ui.set_pair_enabled(v.can_pair() && link(s, false).ready());
        ui.set_way(match (s.settings.automatic, s.settings.wifi) {
            (true, _) => 0,
            (_, false) => 1,
            (_, true) => 2,
        });
        ui.set_wifi_addr(s.wifi_text.clone().into());
        ui.set_wifi_error(wifi_error.into());

        tray.set_kind(kind);
        let tip = if v.unreachable.is_some() {
            "the service is not available"
        } else {
            card.headline
        };
        tray.set_tip(SharedString::from(format!("Kite: {tip}")));
        tray.set_toggle_label(
            match card.action {
                Action::Connect => "Connect",
                Action::Disconnect => "Disconnect",
            }
            .into(),
        );
        tray.set_toggle_enabled(
            card.enabled && s.action_pending.is_none() && v.unreachable.is_none() && !recovery,
        );
        // The speed is only polled while the window is open.
        let rate = (s.open && card.icon == Icon::Connected).then(|| v.up.saturating_add(v.down));
        tray.set_status(present::tray_line(v, link(s, true), rate).into());

        if card.icon == Icon::Connected {
            s.kite
                .throughput(v.up.saturating_add(v.down) as f32 * 8.0 / 1e6);
        }
    });
    pace(ui);
    // At rest no frames come, so the picture is set here.
    if !TICK.with(Timer::running) {
        draw_kite(ui);
    }
}

enum Lock {
    Held(std::fs::File),
    /// Another copy holds it.
    Taken,
    Unavailable,
}

/// A second copy would add a second tray icon. The lock goes away with the process, whatever
/// way it ends. It lives in the user's runtime directory, or else in their own config directory,
/// never in a directory that other users share.
fn single_instance() -> Lock {
    let Some(dir) = launch::dir() else {
        return Lock::Unavailable;
    };
    let open = || {
        let _ = settings::make_dir(&dir);
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("kite-desktop.lock"))
    };
    match open().map(|f| (f.try_lock(), f)) {
        Ok((Ok(()), file)) => Lock::Held(file),
        Ok((Err(std::fs::TryLockError::WouldBlock), _)) => Lock::Taken,
        _ => Lock::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
    use slint::platform::{Key, Platform, PointerEventButton, WindowAdapter, WindowEvent};
    use slint::{LogicalPosition, PhysicalSize};

    struct Screen(Rc<MinimalSoftwareWindow>);
    impl Platform for Screen {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn what_is_asked_stays_while_phones_come_and_go() {
        let phone = |key: &str| kite_ipc::PairedPhone {
            key: key.into(),
            fingerprint: String::new(),
            name: None,
            last_used: false,
        };
        let found = |paired: &[&str], new: Option<&str>| Discovery {
            nearby: paired.iter().map(|key| phone(key)).collect(),
            new_phone: new.map(Into::into),
            ..Discovery::default()
        };
        assert!(Choosing::between(&found(&[], None)).is_none());
        assert!(Choosing::between(&found(&["a"], None)).is_none());
        let pair = |addr: &str| Some(Chosen::Pair(addr.into()));
        let connect = |key: &str| Some(Chosen::Connect(key.into()));
        for (row, chosen) in [(0, connect("a")), (1, pair("new")), (2, None), (-1, None)] {
            let mut there = found(&["a"], Some("new"));
            let asked = Choosing::between(&there).unwrap();
            // While the list is open another phone comes first, and another new one is there.
            there = found(&["b", "a"], Some("other"));
            assert_eq!(asked.at(row), chosen);
            assert_eq!(Choosing::between(&there).unwrap().at(2), pair("other"));
        }
        // Without a new phone nothing comes after the paired ones.
        let two = Choosing::between(&found(&["a", "b"], None)).unwrap();
        assert_eq!(two.at(2), None);
    }

    #[test]
    fn the_second_half_of_a_double_click_does_not_undo_the_first() {
        let last = RefCell::new(None);
        assert!(!second_click(&last, "Connect".into()));
        assert!(second_click(&last, "Cancel".into()));
        assert!(!second_click(&last, "Connect".into()), "a new try");
        last.borrow_mut().as_mut().unwrap().0 = Instant::now().checked_sub(DOUBLE_CLICK).unwrap();
        assert!(!second_click(&last, "Cancel".into()));
    }

    #[test]
    fn unblocking_the_internet_is_asked_about_first() {
        let screen = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        slint::platform::set_platform(Box::new(Screen(screen.clone()))).unwrap();
        let ui = AppWindow::new().unwrap();
        screen.set_size(PhysicalSize::new(396, 524));
        let last = Rc::new(RefCell::new(None));
        let l = last.clone();
        ui.on_second_click(move |label| second_click(&l, label));
        let unblocked = Rc::new(RefCell::new(0));
        let u = unblocked.clone();
        ui.on_unblock(move || *u.borrow_mut() += 1);
        ui.set_headline("Not connected".into());
        ui.set_action_label("Try again".into());
        ui.set_blocked(true);
        ui.show().unwrap();
        screen.dispatch_event(WindowEvent::WindowActiveChanged(true));
        let settle = || {
            let mut pixels = vec![slint::Rgb8Pixel::default(); 396 * 524];
            for _ in 0..3 {
                slint::platform::update_timers_and_animations();
                screen.request_redraw();
                screen.draw_if_needed(|r| {
                    r.render(&mut pixels, 396);
                });
            }
        };
        settle();
        let press = |key: Key| {
            let text = SharedString::from(char::from(key));
            screen.dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
            screen.dispatch_event(WindowEvent::KeyReleased { text });
            settle();
        };
        // The button above "Try again".
        let position = LogicalPosition::new(198.0, 430.0);
        let click = || {
            let button = PointerEventButton::Left;
            screen.dispatch_event(WindowEvent::PointerPressed { position, button });
            screen.dispatch_event(WindowEvent::PointerReleased { position, button });
            settle();
        };
        click();
        assert!(ui.get_unblock_card());

        // The keyboard is on Cancel. What comes too soon after the click does nothing, Escape always does.
        press(Key::Return);
        assert!(ui.get_unblock_card());
        press(Key::Escape);
        assert!(!ui.get_unblock_card());
        // It is back on the button that asked.
        press(Key::Return);
        assert!(ui.get_unblock_card());
        last.take();
        press(Key::Return);
        assert!(!ui.get_unblock_card(), "Cancel");
        assert_eq!(*unblocked.borrow(), 0);

        // The question does not outlive the block, nor wait behind a connection that starts.
        for over in [
            |ui: &AppWindow, yes: bool| ui.set_blocked(!yes),
            |ui: &AppWindow, yes: bool| ui.set_action_pending(if yes { "…" } else { "" }.into()),
        ] {
            last.take();
            click();
            assert!(ui.get_unblock_card());
            over(&ui, true);
            settle();
            over(&ui, false);
            settle();
            assert!(!ui.get_unblock_card());
        }

        last.take();
        click();
        press(Key::Backtab);
        press(Key::Return);
        assert_eq!(*unblocked.borrow(), 0, "too soon after the click");
        last.take();
        press(Key::Return);
        assert_eq!(*unblocked.borrow(), 1);
        assert!(!ui.get_unblock_card());
    }

    #[test]
    fn the_end_of_the_first_page_is_in_reach_with_large_text() {
        let screen = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        slint::platform::set_platform(Box::new(Screen(screen.clone()))).unwrap();
        let ui = AppWindow::new().unwrap();
        screen.set_size(PhysicalSize::new(396, 524));
        ui.show().unwrap();
        let settle = || {
            let mut pixels = vec![slint::Rgb8Pixel::default(); 396 * 524];
            for _ in 0..8 {
                slint::platform::update_timers_and_animations();
                screen.request_redraw();
                screen.draw_if_needed(|r| {
                    r.render(&mut pixels, 396);
                });
            }
            pixels
        };
        ui.set_action_enabled(true);
        let short = |ui: &AppWindow| {
            ui.set_action_enabled(true);
            ui.set_next_label("".into());
            ui.set_other_label("".into());
            ui.set_limit_reached(false);
            ui.set_counts_data(false);
            ui.set_data_note("".into());
            ui.set_show_speed(false);
            ui.set_phone_vpn(false);
            ui.set_waits_for_vpn(false);
            ui.set_more_details(false);
            ui.set_action_label("Try again".into());
            ui.set_headline("Ready to connect".into());
            ui.set_detail("".into());
        };
        let limit = |ui: &AppWindow| {
            ui.set_limit_reached(true);
            ui.set_counts_data(true);
            ui.set_data_amount("3 MB of 0.003 GB".into());
            ui.set_data_part(1.0);
            ui.set_headline("Data limit reached".into());
            ui.set_detail(
                "Kite disconnected at 0.003 GB and uses no more of the phone's data".into(),
            );
        };
        let failed = |ui: &AppWindow| {
            ui.set_more_details(true);
            ui.set_headline("Phone not found on WiFi".into());
            ui.set_detail(
                "On the phone, pick WiFi in Kite's first steps or turn on Share over WiFi. If it has a VPN on, \
                 allow LAN access in it"
                    .into(),
            );
        };
        // All that the page of a running connection can have at once.
        let connected = |ui: &AppWindow| {
            ui.set_counts_data(true);
            ui.set_data_amount("4.9 GB of 5 GB".into());
            ui.set_data_part(0.98);
            ui.set_data_note("Almost at your limit. 99 MB left".into());
            ui.set_show_speed(true);
            ui.set_summary_name(
                "The phone with the very long name of somebody's whole family".into(),
            );
            ui.set_more_details(true);
            ui.set_phone_vpn(true);
            ui.set_headline("No Internet through the VPN".into());
            ui.set_detail(
                "Encrypted DNS gets no answer. Sites will not open until it does, or you turn it off in Settings"
                    .into(),
            );
            ui.set_action_label("Disconnect".into());
        };
        let waiting = |ui: &AppWindow| {
            ui.set_waits_for_vpn(true);
            ui.set_show_speed(true);
            ui.set_headline("Waiting for your phone's VPN".into());
            ui.set_action_label("Disconnect".into());
        };
        type Set = fn(&AppWindow);
        let stuck = |ui: &AppWindow| {
            ui.set_action_enabled(false);
            ui.set_headline("Phone not found on WiFi".into());
            ui.set_detail("Open Kite on your phone and turn on Share over WiFi. If it has a VPN on, allow LAN access in it".into());
            ui.set_next_label("Use the cable".into());
            ui.set_other_label("Show me how".into());
        };
        let states: [(&str, Set); 6] = [
            ("stuck", stuck),
            ("short", short),
            ("limit", limit),
            ("failed", failed),
            ("connected", connected),
            ("waiting", waiting),
        ];
        for scale in [1.0, 1.25, 1.5, 2.25] {
            ui.global::<Theme>().set_text_scale(scale);
            for (name, state) in states {
                short(&ui);
                state(&ui);
                let drawn = settle();
                assert!(ui.get_cut() <= 1.0, "{name} at {scale}: {}", ui.get_cut());
                // The big button is whole without a scroll: its colour goes on for its full height.
                if name != "limit" {
                    let at = |y: usize| drawn[y * 396 + 372];
                    let fill = at(480);
                    assert!((462..506).all(|y| at(y) == fill), "{name} at {scale}");
                    assert_ne!(at(512), fill, "{name} at {scale}");
                    // The page begins at the top: here is the sky.
                    assert_ne!(at(100), at(5), "{name} at {scale}");
                }
                if scale == 1.0 && name != "connected" {
                    assert_eq!(ui.get_extra(), 0.0, "{name}");
                }
                if name != "limit" {
                    continue;
                }
                // "Reset counter", at the end of the page on the right: its label takes two lines with large
                // text, and none of it is drawn at the button's upper or lower edge.
                let position = LogicalPosition::new(198.0, 100.0);
                screen.dispatch_event(WindowEvent::PointerScrolled {
                    position,
                    delta_x: 0.0,
                    delta_y: -5000.0,
                });
                let drawn = settle();
                let at = |x: usize, y: usize| drawn[y * 396 + x];
                let (right, bottom) = (370, 505);
                let fill = at(right, bottom);
                assert_ne!(fill, at(right, 520), "no button at the end, {scale}");
                let top = (0..bottom).rev().find(|&y| at(right, y) != fill).unwrap() + 1;
                for y in [top + 2, top + 3, bottom - 1, bottom] {
                    let clear = (230..right).all(|x| at(x, y) == fill);
                    assert!(clear, "a label is cut at {scale}, {} px high", bottom - top);
                }
            }
            // A page that was long leaves no empty room behind.
            short(&ui);
            settle();
            assert!(ui.get_cut() <= 1.0);
            if scale <= 1.5 {
                assert!(ui.get_extra() <= 1.0, "{scale}: {}", ui.get_extra());
            }
        }
    }

    #[test]
    fn pictures() {
        let screen = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        slint::platform::set_platform(Box::new(Screen(screen.clone()))).unwrap();
        let ui = AppWindow::new().unwrap();
        screen.set_size(PhysicalSize::new(396, 524));
        ui.show().unwrap();
        std::fs::create_dir_all("pictures").unwrap();
        let mut kite = Kite::new();
        let shot = |name: &str| {
            let mut pixels = vec![slint::Rgb8Pixel::default(); 396 * 524];
            for _ in 0..12 {
                slint::platform::update_timers_and_animations();
                screen.request_redraw();
                screen.draw_if_needed(|r| {
                    r.render(&mut pixels, 396);
                });
                std::thread::sleep(Duration::from_millis(30));
            }
            if name.is_empty() {
                return;
            }
            let mut out = b"P6 396 524 255\n".to_vec();
            out.extend(pixels.iter().flat_map(|p| [p.r, p.g, p.b]));
            std::fs::write(format!("pictures/{name}.ppm"), out).unwrap();
        };
        let _ = &mut kite;
        let phones = |n: usize| {
            let all = [
                "Anna's Galaxy A54",
                "Leo's Pixel 8",
                "The phone with the very long name of somebody's whole family",
            ];
            ModelRc::new(VecModel::from(
                all.iter()
                    .take(n)
                    .map(|name| PairedPhone {
                        key: (*name).into(),
                        name: (*name).into(),
                        fingerprint: "51C2 0B7E 94AD 66F0".into(),
                    })
                    .collect::<Vec<_>>(),
            ))
        };
        ui.set_version("0.1.0".into());
        ui.set_counts_data(true);
        ui.set_data_since("28 December".into());
        ui.set_data_used("0.9 GB".into());
        ui.set_data_limit_on(true);
        ui.set_data_limit("5".into());
        ui.set_steady(true);
        ui.set_can_block_microsoft(true);
        ui.set_allow_phone_connect(true);
        ui.set_speed_limits(ModelRc::new(VecModel::from(vec![SharedString::from(
            "No limit",
        )])));
        ui.set_pair_enabled(true);
        for (theme, pick) in [("light", ThemePick::Light), ("dark", ThemePick::Dark)] {
            apply_theme(&ui, pick);
            for (name, way, count) in [
                ("auto", 0, 1),
                ("usb", 1, 1),
                ("wifi", 2, 1),
                ("several", 0, 3),
                ("none", 0, 0),
            ] {
                ui.set_way(way);
                ui.set_phones_note(
                    "No phone found. Plug it in with USB debugging turned on".into(),
                );
                ui.set_paired_phones(phones(count));
                ui.set_settings_page(true);
                shot(&format!("settings-{name}-{theme}"));
            }
            ui.set_data_limit_on(false);
            ui.set_paired_phones(phones(1));
            shot(&format!("settings-nolimit-{theme}"));
            ui.set_data_limit_on(true);
            ui.set_paired_phones(phones(3));
            ui.set_sub("phones".into());
            shot(&format!("settings-phones-{theme}"));
            ui.set_sub("advanced".into());
            shot(&format!("settings-advanced-{theme}"));
            ui.set_settings_page(false);
            ui.set_link_pill("WiFi · Waiting".into());
            ui.set_headline("Phone not found on WiFi".into());
            ui.set_detail("Open Kite on your phone and turn on Share over WiFi. If it has a VPN on, allow LAN access in it".into());
            ui.set_next_label("Use the cable".into());
            ui.set_other_label("Show me how".into());
            shot(&format!("stuck-wifi-{theme}"));
            ui.set_next_label("".into());
            ui.set_link_pill("USB · Waiting".into());
            ui.set_headline("Not connected".into());
            ui.set_detail(
                "The phone did not answer.\nOpen Kite on the phone and turn it on".into(),
            );
            ui.set_details(
                "Kite 0.1.0 · Windows\nTransport: USB · Mode: Full\nError: handshake timed out"
                    .into(),
            );
            ui.set_details_title("Not connected".into());
            ui.set_details_says(
                "The phone did not answer.\nOpen Kite on the phone and turn it on".into(),
            );
            ui.set_more_details(true);
            ui.set_action_label("Try again".into());
            ui.set_action_enabled(true);
            shot(&format!("failed-{theme}"));
            let at = |y: f32| {
                let (position, button) = (LogicalPosition::new(198.0, y), PointerEventButton::Left);
                screen.dispatch_event(WindowEvent::PointerMoved { position });
                screen.dispatch_event(WindowEvent::PointerPressed { position, button });
                screen.dispatch_event(WindowEvent::PointerReleased { position, button });
            };
            at(362.0);
            shot(&format!("wrong-{theme}"));
            ui.set_details("".into());
            ui.set_settings_page(false);
            ui.set_more_details(false);
            shot("");
        }
    }

    #[test]
    fn everyday_settings_fit_without_a_scroll() {
        let screen = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        slint::platform::set_platform(Box::new(Screen(screen.clone()))).unwrap();
        let ui = AppWindow::new().unwrap();
        screen.set_size(PhysicalSize::new(396, 524));
        ui.show().unwrap();
        let settle = || {
            let mut pixels = vec![slint::Rgb8Pixel::default(); 396 * 524];
            for _ in 0..8 {
                slint::platform::update_timers_and_animations();
                screen.request_redraw();
                screen.draw_if_needed(|r| {
                    r.render(&mut pixels, 396);
                });
            }
            pixels
        };
        let click = |x: f32, y: f32| {
            let (position, button) = (LogicalPosition::new(x, y), PointerEventButton::Left);
            screen.dispatch_event(WindowEvent::PointerMoved { position });
            screen.dispatch_event(WindowEvent::PointerPressed { position, button });
            screen.dispatch_event(WindowEvent::PointerReleased { position, button });
            settle();
        };
        let long = "The phone with the very long name of somebody's whole family";
        let phones = |n: usize| -> Vec<PairedPhone> {
            let names = ["Anna's Galaxy A54", long, "Leo's Pixel 8"];
            let phone = |name: &&str| PairedPhone {
                key: (*name).into(),
                name: (*name).into(),
                fingerprint: "51C2 0B7E 94AD 66F0".into(),
            };
            names.iter().take(n).map(phone).collect()
        };
        ui.set_version("0.1.0".into());
        ui.set_counts_data(true);
        ui.set_data_since("28 December".into());
        ui.set_data_used("1,023.4 GB".into());
        ui.set_data_limit_on(true);
        ui.set_data_limit("1500".into());
        ui.set_can_block_microsoft(true);
        ui.set_speed_limits(ModelRc::new(VecModel::from(vec![SharedString::from(
            "No limit",
        )])));
        ui.set_pair_enabled(true);
        ui.set_steady_cannot(true);
        click(358.0, 38.0);
        for (way, count) in [(0, 1), (1, 1), (2, 1), (0, 0), (0, 3), (2, 3)] {
            ui.set_way(way);
            ui.set_phones_note("No phone found. Plug it in with USB debugging turned on".into());
            ui.set_paired_phones(ModelRc::new(VecModel::from(phones(count))));
            settle();
            assert!(!ui.get_scrolls(), "way {way}, {count} phones");
            assert!(ui.get_cut() <= 0.0, "way {way}, {count} phones");
        }
        // The last row opens what is not needed every day.
        click(200.0, 490.0);
        assert_eq!(ui.get_sub(), "advanced");
        assert!(!ui.get_scrolls());
        // Back to Settings, then out of it.
        click(50.0, 38.0);
        assert_eq!(ui.get_sub(), "");
        click(200.0, 440.0);
        assert_eq!(ui.get_sub(), "phones");
        ui.set_paired_phones(ModelRc::new(VecModel::from(phones(1))));
        settle();
        assert_eq!(ui.get_sub(), "", "one phone has no page of its own");
    }

    #[test]
    fn a_phone_is_picked_with_the_keyboard_and_the_mouse() {
        let screen = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        slint::platform::set_platform(Box::new(Screen(screen.clone()))).unwrap();
        let ui = AppWindow::new().unwrap();
        screen.set_size(PhysicalSize::new(396, 524));
        let picked = Rc::new(RefCell::new(Vec::new()));
        let p = picked.clone();
        ui.on_choose_phone(move |i| p.borrow_mut().push(i));
        let p = picked.clone();
        ui.on_choose_cancel(move || p.borrow_mut().push(-1));
        let phones: Vec<SharedString> = ["Galaxy S22 (last used)", "Galaxy A17", "LG G5"]
            .map(Into::into)
            .into();
        ui.set_choices(ModelRc::new(VecModel::from(phones)));
        ui.set_headline("Which phone?".into());
        ui.set_detail(present::choice_detail(3).into());
        ui.set_action_enabled(true);
        ui.show().unwrap();
        screen.dispatch_event(WindowEvent::WindowActiveChanged(true));
        let settle = || {
            let mut pixels = vec![slint::Rgb8Pixel::default(); 396 * 524];
            for _ in 0..3 {
                slint::platform::update_timers_and_animations();
                screen.request_redraw();
                screen.draw_if_needed(|r| {
                    r.render(&mut pixels, 396);
                });
            }
        };
        settle();
        ui.set_choosing(true);
        settle();
        let press = |key: Key| {
            let text = SharedString::from(char::from(key));
            screen.dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
            screen.dispatch_event(WindowEvent::KeyReleased { text });
            settle();
        };
        // The one used last is ready for Enter; the arrows stop at both ends.
        press(Key::Return);
        for _ in 0..3 {
            press(Key::DownArrow);
        }
        press(Key::Return);
        press(Key::UpArrow);
        press(Key::Return);
        press(Key::Escape);
        assert_eq!(picked.take(), [0, 2, 1, -1]);

        // The filled row follows the mouse, and so does Enter.
        let mut position = LogicalPosition::new(198.0, 450.0);
        while picked.borrow().last() != Some(&0) && position.y > 200.0 {
            screen.dispatch_event(WindowEvent::PointerMoved { position });
            settle();
            press(Key::Return);
            position.y -= 10.0;
        }
        let mut rows = picked.take();
        rows.dedup();
        assert_eq!(rows, [1, 2, 1, 0]);
        position.y += 10.0;
        let button = PointerEventButton::Left;
        screen.dispatch_event(WindowEvent::PointerPressed { position, button });
        screen.dispatch_event(WindowEvent::PointerReleased { position, button });
        assert_eq!(picked.take(), [0]);
        // A new phone is the row after them.
        ui.set_new_phone(true);
        settle();
        for _ in 0..5 {
            press(Key::DownArrow);
        }
        press(Key::Return);
        press(Key::UpArrow);
        press(Key::Return);
        assert_eq!(picked.take(), [3, 2]);
    }
}
