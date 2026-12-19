#[cfg(target_os = "android")]
use std::os::android::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{SocketAddr as UnixAddr, UnixStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// Computers at once. The app serves fewer and closes those over its own caps at once.
const MAX_OPEN: usize = 16;
/// Android's shell user: not filtered, and far less than root.
const SHELL: u32 = 2000;

pub fn run(mut args: impl Iterator<Item = String>) -> io::Result<()> {
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidInput, what.to_owned());
    let name = args.next().ok_or_else(|| bad("no socket name"))?;
    let app = UnixAddr::from_abstract_name(name.as_bytes())?;
    let at = args
        .map(|a| match a.parse::<SocketAddr>() {
            // Never a wildcard, and never an address the Internet can reach.
            Ok(at) if matches!(at.ip(), IpAddr::V4(ip) if ip.is_private()) => Ok(at),
            _ => Err(bad("not a private IPv4 address and port")),
        })
        .collect::<io::Result<Vec<_>>>()?;
    if at.is_empty() {
        return Err(bad("no address"));
    }
    let listeners = at.iter().map(bind).collect::<io::Result<Vec<_>>>()?;
    // Before any thread: the change is for the calling thread only on Android.
    drop_root()?;
    let open = Arc::new(AtomicUsize::new(0));
    for listener in listeners {
        let (app, open) = (app.clone(), open.clone());
        thread::spawn(move || accept(&listener, &app, &open));
    }
    println!("ready");
    io::stdout().flush()?;
    // Nothing is ever sent; the read ends when the app closes the pipe or is gone.
    let mut end = [0; 64];
    while matches!(io::stdin().read(&mut end), Ok(n) if n > 0) {}
    Ok(())
}

/// The app's own listener gives the port up a moment before this starts.
fn bind(at: &SocketAddr) -> io::Result<TcpListener> {
    let mut tries = 0;
    loop {
        match TcpListener::bind(at) {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && tries < 50 => {
                tries += 1;
                thread::sleep(Duration::from_millis(20));
            }
            bound => return bound,
        }
    }
}

fn accept(listener: &TcpListener, app: &UnixAddr, open: &Arc<AtomicUsize>) {
    loop {
        match listener.accept() {
            Ok((computer, from)) => {
                let IpAddr::V4(from) = from.ip() else {
                    continue;
                };
                if open.fetch_add(1, Ordering::Relaxed) >= MAX_OPEN {
                    open.fetch_sub(1, Ordering::Relaxed);
                    continue;
                }
                let place = Place(open.clone());
                let app = app.clone();
                // Out of threads: the connection closes, the next one may find room.
                let _ = thread::Builder::new().spawn(move || {
                    let _place = place;
                    let _ = pass(computer, from, &app);
                });
            }
            // Out of file descriptors, for one; do not spin.
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
}

struct Place(Arc<AtomicUsize>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Passes bytes both ways until one side ends, then ends the other: a computer that stays silent
/// after the app has closed must not keep its place.
fn pass(computer: TcpStream, from: Ipv4Addr, app: &UnixAddr) -> io::Result<()> {
    computer.set_nodelay(true)?;
    let mut app = UnixStream::connect_addr(app)?;
    app.write_all(&from.octets())?;
    let (mut from_computer, mut to_app) = (computer.try_clone()?, app.try_clone()?);
    let up = thread::Builder::new().spawn(move || {
        let _ = io::copy(&mut from_computer, &mut to_app);
        let _ = from_computer.shutdown(Shutdown::Both);
        let _ = to_app.shutdown(Shutdown::Both);
    })?;
    let _ = io::copy(&mut app, &mut &computer);
    let _ = app.shutdown(Shutdown::Both);
    let _ = computer.shutdown(Shutdown::Both);
    let _ = up.join();
    Ok(())
}

/// Root becomes the shell user with no groups, for good. Anyone else stays who they are.
#[allow(unsafe_code)]
fn drop_root() -> io::Result<()> {
    let ok = |result: libc::c_int| {
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    // SAFETY: these calls take plain integers, and an empty list needs no pointer.
    unsafe {
        if libc::geteuid() != 0 {
            return Ok(());
        }
        ok(libc::setgroups(0, std::ptr::null()))?;
        ok(libc::setresgid(SHELL, SHELL, SHELL))?;
        ok(libc::setresuid(SHELL, SHELL, SHELL))?;
        // There must be no way back.
        if libc::setuid(0) == 0 || libc::geteuid() != SHELL {
            return Err(io::Error::other("still root"));
        }
        ok(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
    }
}
