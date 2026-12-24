#[cfg(target_os = "android")]
use std::os::android::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{SocketAddr as UnixAddr, UnixStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

/// Connections at once, and from one address, so that one device cannot take every place. The app has
/// lower caps of its own and closes what is over them.
const MAX_OPEN: usize = 16;
const MAX_PER_ADDRESS: usize = 4;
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
    let open = Places::default();
    for listener in listeners {
        let (app, open) = (app.clone(), open.clone());
        thread::spawn(move || {
            accept(&listener, &app, &open);
            // The app starts another one.
            std::process::exit(1);
        });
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

/// Returns when the system closed the listener, as Android does when the address is taken away, for a moment
/// too.
fn accept(listener: &TcpListener, app: &UnixAddr, open: &Places) {
    loop {
        match listener.accept() {
            Ok((computer, from)) => {
                let IpAddr::V4(from) = from.ip() else {
                    continue;
                };
                let Some(place) = open.take(from) else {
                    continue;
                };
                let app = app.clone();
                // Out of threads: the connection closes, the next one may find room.
                let _ = thread::Builder::new().spawn(move || {
                    let _place = place;
                    let _ = pass(computer, from, &app);
                });
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => return,
            // Out of file descriptors, for one; do not spin.
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// The addresses of the open connections.
#[derive(Clone, Default)]
struct Places(Arc<Mutex<Vec<Ipv4Addr>>>);

/// A connection's place; give it back by dropping it.
struct Place(Places, Ipv4Addr);

impl Places {
    fn take(&self, from: Ipv4Addr) -> Option<Place> {
        let mut open = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if open.len() >= MAX_OPEN || open.iter().filter(|&&a| a == from).count() >= MAX_PER_ADDRESS
        {
            return None;
        }
        open.push(from);
        Some(Place(self.clone(), from))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut open = self.0 .0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = open.iter().position(|&a| a == self.1) {
            open.swap_remove(at);
        }
    }
}

/// Passes bytes both ways until one side ends, then ends the other: a computer that stays silent
/// after the app has closed must not keep its place.
fn pass(computer: TcpStream, from: Ipv4Addr, app: &UnixAddr) -> io::Result<()> {
    computer.set_nodelay(true)?;
    // As the app does for the computers it takes in itself, see `kite_relay::wifi::notice_a_lost_peer`.
    let socket = socket2::SockRef::from(&computer);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5))
        .with_retries(3);
    socket.set_tcp_keepalive(&keepalive)?;
    socket.set_tcp_user_timeout(Some(Duration::from_secs(30)))?;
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

/// Root becomes the shell user with no groups, for good. Anyone without a trace of root stays who they
/// are.
#[allow(unsafe_code)]
fn drop_root() -> io::Result<()> {
    let ok = |result: libc::c_int| {
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    // Real, effective and saved.
    let (mut u, mut g) = ([0; 3], [0; 3]);
    // SAFETY: the pointers are to three integers each that live past the calls; the other calls take
    // plain integers, and an empty list needs no pointer.
    unsafe {
        ok(libc::getresuid(&mut u[0], &mut u[1], &mut u[2]))?;
        if !u.contains(&0) {
            return Ok(());
        }
        ok(libc::setgroups(0, std::ptr::null()))?;
        ok(libc::setresgid(SHELL, SHELL, SHELL))?;
        ok(libc::setresuid(SHELL, SHELL, SHELL))?;
        ok(libc::getresuid(&mut u[0], &mut u[1], &mut u[2]))?;
        ok(libc::getresgid(&mut g[0], &mut g[1], &mut g[2]))?;
        // There must be no way back.
        if u != [SHELL; 3] || g != [SHELL; 3] || libc::setuid(0) == 0 {
            return Err(io::Error::other("still root"));
        }
        ok(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_capped_in_total_and_per_address_and_given_back() {
        let places = Places::default();
        let ip = |n| Ipv4Addr::new(192, 168, 43, n);
        let mut held: Vec<_> = (0..MAX_PER_ADDRESS)
            .map(|_| places.take(ip(2)).unwrap())
            .collect();
        assert!(places.take(ip(2)).is_none(), "per address");
        held.extend((held.len()..MAX_OPEN).map(|n| places.take(ip(n as u8 + 10)).unwrap()));
        assert!(places.take(ip(3)).is_none(), "total");
        held.remove(0);
        assert!(places.take(ip(2)).is_some());
    }
}
