//! Windows: the adb server that ships with Kite. Some phones come with a USB driver that WinUSB
//! cannot replace (Samsung's, for one), so [`crate::usb`] cannot reach them, but adb can. When no
//! adb server runs and the USB layer says the driver is the problem, the caller starts Google's
//! `adb.exe` from the folder of the running `kite.exe` and goes through it.
//!
//! That folder is under Program Files, which only administrators can change; the service runs
//! this as SYSTEM, so nothing is ever started from `PATH`, the current directory or a user folder.
//! The installer checks the signature of the files, see `scripts/fetch-adb.ps1`.

use std::io::{self, Write};
use std::os::windows::io::OwnedHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::time::{sleep, timeout};

/// Starts allowed in `WINDOW`, and the least time between two: a server that dies at once is
/// not started again in a loop. But some VPN clients close every TCP connection when they connect, which
/// ends adb, and the phone has to be back within the 10 s that a lost link may take.
const MAX_STARTS: u32 = 10;
const WINDOW: Duration = Duration::from_secs(10 * 60);
const GAP: Duration = Duration::from_secs(1);
/// Time the first answer of the server may take.
const READY: Duration = Duration::from_secs(10);
const STOP: Duration = Duration::from_secs(5);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct Tries {
    count: u32,
    since: Option<Instant>,
    last: Option<Instant>,
}

impl Tries {
    const fn new() -> Self {
        Self {
            count: 0,
            since: None,
            last: None,
        }
    }

    /// Counts a start if one is allowed now.
    fn take(&mut self, now: Instant) -> bool {
        if self.since.is_none_or(|s| now.duration_since(s) > WINDOW) {
            (self.count, self.since) = (0, Some(now));
        }
        if self.count >= MAX_STARTS || self.last.is_some_and(|t| now.duration_since(t) < GAP) {
            return false;
        }
        self.count += 1;
        self.last = Some(now);
        true
    }
}

/// A server that this process started, and the job that ends it with this process.
struct Server {
    process: Child,
    _job: OwnedHandle,
}

struct Own {
    server: Option<Server>,
    tries: Tries,
    held: bool,
}

impl Own {
    const fn new() -> Self {
        Self {
            server: None,
            tries: Tries::new(),
            held: false,
        }
    }

    fn running(&mut self) -> bool {
        self.server
            .as_mut()
            .is_some_and(|s| matches!(s.process.try_wait(), Ok(None)))
    }

    /// Whether a server of ours runs, after starting one with `spawn` if none does and it is allowed.
    fn ensure(&mut self, now: Instant, spawn: impl FnOnce() -> Option<Server>) -> bool {
        if self.held {
            return false;
        }
        if !self.running() && self.tries.take(now) {
            self.server = spawn();
        }
        self.running()
    }

    /// Ends our server if it still runs, and gives it back to wait for.
    fn kill(&mut self) -> Option<Server> {
        let running = self.running();
        let mut server = self.server.take().filter(|_| running)?;
        // Only a server that dies by itself counts against the next start.
        self.tries = Tries::new();
        let _ = server.process.kill();
        Some(server)
    }
}

static OWN: Mutex<Own> = Mutex::new(Own::new());

fn own() -> MutexGuard<'static, Own> {
    OWN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// While held, [`start`] starts nothing.
pub fn hold(on: bool) {
    own().held = on;
}

/// Starts the bundled adb server unless it runs already, and waits until it answers. False when it
/// cannot be started (held, too many tries, no adb next to `kite.exe`, or no answer in time).
pub async fn start() -> bool {
    if !own().ensure(Instant::now(), spawn) {
        return false;
    }
    timeout(READY, async {
        while crate::connect_local(crate::adb::SERVER).await.is_err() {
            if !own().running() {
                return false;
            }
            sleep(Duration::from_millis(250)).await;
        }
        true
    })
    .await
    .unwrap_or(false)
}

/// Stops the server that [`start`] started, and waits until the port, the phone and `adb.exe` are free.
/// It ends that process and asks nothing of the port, where another program's server may listen by now.
pub async fn stop() {
    let Some(mut server) = own().kill() else {
        return;
    };
    let gone = timeout(STOP, async {
        while matches!(server.process.try_wait(), Ok(None)) {
            sleep(Duration::from_millis(10)).await;
        }
    });
    log(match gone.await {
        Ok(()) => "stopped the adb server that comes with Kite",
        Err(_) => "the adb server that comes with Kite does not end",
    });
}

/// Not `eprintln!`: on a full disk that panics, and the log is a file.
fn log(what: &str) {
    let _ = writeln!(io::stderr(), "kite: {what}");
}

/// Runs the server without a window, as a child of this process: `adb start-server` would detach it,
/// and then nothing tells it from the server of another program.
fn spawn() -> Option<Server> {
    let mut process = Command::new(adb_path()?)
        .args(["nodaemon", "server"])
        // A port other than 5037 would be one nobody here asks.
        .env_remove("ANDROID_ADB_SERVER_PORT")
        .env_remove("ADB_SERVER_SOCKET")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .inspect_err(|e| log(&format!("cannot start adb: {e}")))
        .ok()?;
    match kite_win::end_with_this_process(&process) {
        Ok(job) => {
            log("started the adb server that comes with Kite");
            Some(Server { process, _job: job })
        }
        Err(e) => {
            log(&format!("cannot keep hold of adb: {e}"));
            let _ = process.kill();
            None
        }
    }
}

/// `adb.exe` next to the running `kite.exe`, if that folder is under Program Files.
fn adb_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?.to_str()?;
    let trusted = ["ProgramFiles", "ProgramW6432"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .any(|root| under(dir, &root));
    let adb = Path::new(dir).join("adb.exe");
    (trusted && adb.is_file()).then_some(adb)
}

/// Whether `dir` is `root` or inside it, ignoring case, and has no `..` in it.
fn under(dir: &str, root: &str) -> bool {
    let (dir, root) = (
        dir.to_lowercase(),
        root.trim_end_matches('\\').to_lowercase(),
    );
    !root.is_empty()
        && !dir.split('\\').any(|c| c == "..")
        && dir
            .strip_prefix(&root)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_program_files_is_trusted() {
        let pf = r"C:\Program Files";
        assert!(under(r"C:\Program Files\Kite", pf));
        assert!(under(r"c:\program files\kite", r"C:\Program Files\"));
        assert!(!under(r"C:\Program Files (x86)\Kite", pf));
        assert!(!under(r"C:\Program FilesX\Kite", pf));
        assert!(!under(r"C:\Users\me\Kite", pf));
        assert!(!under(r"C:\Program Files\..\Users\me", pf));
        assert!(!under(r"C:\Program Files\Kite", ""));
        assert!(!under(r"\\?\C:\Program Files\Kite", pf));
    }

    #[test]
    fn starts_are_capped() {
        let t0 = Instant::now();
        let mut tries = Tries::new();
        assert!(tries.take(t0));
        // Not again at once, nor within the gap.
        assert!(!tries.take(t0));
        assert!(!tries.take(t0 + GAP / 2));
        // Only so many in the window.
        for n in 1..MAX_STARTS {
            assert!(tries.take(t0 + GAP * n));
        }
        assert!(!tries.take(t0 + GAP * MAX_STARTS));
        // A new window starts after it has passed.
        assert!(tries.take(t0 + WINDOW + Duration::from_secs(1)));
    }
    /// Stands in for adb: runs for a minute, without a port or a phone.
    fn stand_in() -> Option<Server> {
        let process = Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let job = kite_win::end_with_this_process(&process).unwrap();
        Some(Server { process, _job: job })
    }

    #[test]
    fn a_stop_that_was_asked_for_leaves_the_next_start_free() {
        let now = Instant::now();
        let mut own = Own::new();
        for _ in 0..MAX_STARTS * 2 {
            assert!(own.ensure(now, stand_in));
            // One is enough.
            assert!(own.ensure(now, || unreachable!()));
            let mut ended = own.kill().unwrap();
            assert!(!ended.process.wait().unwrap().success());
            assert!(own.kill().is_none());
        }
    }

    #[test]
    fn a_server_that_died_is_not_ours_to_stop_and_counts() {
        let now = Instant::now();
        let mut own = Own::new();
        assert!(own.ensure(now, stand_in));
        let server = own.server.as_mut().unwrap();
        server.process.kill().unwrap();
        server.process.wait().unwrap();
        assert!(own.kill().is_none());
        assert!(!own.ensure(now, || unreachable!()));
        assert!(own.ensure(now + GAP, stand_in));
        own.kill().unwrap();
    }

    #[test]
    fn nothing_starts_while_held() {
        let mut own = Own::new();
        own.held = true;
        assert!(!own.ensure(Instant::now(), || unreachable!()));
        own.held = false;
        assert!(own.ensure(Instant::now(), stand_in));
        own.kill().unwrap();
    }
}
