//! Looks for the phone and opens a TCP connection to the address given.
use std::time::{Duration, Instant};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use tokio::io::AsyncReadExt;

extern "C" {
    fn unshare(flags: i32) -> i32;
    fn setns(fd: i32, kind: i32) -> i32;
}
const CLONE_NEWNET: i32 = 0x4000_0000;

/// `relay SOCKET ADDR` passes connections on a Unix socket on to ADDR from this namespace.
fn relay(socket: &str, to: &str) -> ! {
    let _ = std::fs::remove_file(socket);
    let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
    for client in listener.incoming().flatten() {
        let Ok(server) = std::net::TcpStream::connect(to) else {
            continue;
        };
        let (mut a, mut b) = (client.try_clone().unwrap(), server.try_clone().unwrap());
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut a, &mut b);
            let _ = b.shutdown(std::net::Shutdown::Write);
        });
        let (mut a, mut b) = (server, client);
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut a, &mut b);
            let _ = b.shutdown(std::net::Shutdown::Write);
        });
    }
    unreachable!()
}

/// `hold PIDFILE` keeps a new network namespace open; `in PID CMD...` runs a command in it. Old
/// Android images have no unshare or nsenter.
fn namespace(args: &[String]) {
    if args[1] == "hold" {
        assert_eq!(unsafe { unshare(CLONE_NEWNET) }, 0);
        std::fs::write(&args[2], std::process::id().to_string()).unwrap();
        std::thread::sleep(Duration::from_secs(100_000));
    } else if args[1] == "in" {
        let ns = std::fs::File::open(format!("/proc/{}/ns/net", args[2])).unwrap();
        assert_eq!(unsafe { setns(ns.as_raw_fd(), CLONE_NEWNET) }, 0);
        panic!("{}", std::process::Command::new(&args[3]).args(&args[4..]).exec());
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    namespace(&args);
    if args[1] == "relay" {
        relay(&args[2], &args[3]);
    }
    // `pipe LISTEN NAME-OR-ADDR`: a TCP listener that passes bytes to Kite's abstract socket or port.
    if args[1] == "pipe" {
        use std::os::linux::net::SocketAddrExt;
        let l = std::net::TcpListener::bind(&args[2]).unwrap();
        for client in l.incoming().flatten() {
            let (r, w): (Box<dyn std::io::Read + Send>, Box<dyn std::io::Write + Send>) =
                if let Some(name) = args[3].strip_prefix('@') {
                    let at = std::os::unix::net::SocketAddr::from_abstract_name(name).unwrap();
                    match std::os::unix::net::UnixStream::connect_addr(&at) {
                        Ok(s) => (Box::new(s.try_clone().unwrap()), Box::new(s)),
                        Err(e) => {
                            println!("{}: {e}", args[3]);
                            continue;
                        }
                    }
                } else {
                    let s = std::net::TcpStream::connect(&args[3]).unwrap();
                    (Box::new(s.try_clone().unwrap()), Box::new(s))
                };
            println!("{}: connected", args[3]);
            let (mut r, mut w) = (r, w);
            let (mut a, mut b) = (client.try_clone().unwrap(), client);
            std::thread::spawn(move || std::io::copy(&mut a, &mut w));
            std::thread::spawn(move || std::io::copy(&mut r, &mut b));
        }
    }
    if args[1] == "listen" {
        let l = std::net::TcpListener::bind(&args[2]).unwrap();
        loop {
            let _ = l.accept().map(|(mut s, _)| std::io::Write::write_all(&mut s, b"hello"));
        }
    }
    if args[1] == "tcp" {
        for at in &args[2..] {
            tcp(at).await;
        }
        return;
    }
    let addr = std::env::args().nth(1).expect("ADDR:PORT");
    match kite_link::mdns::discover(None).await {
        Ok(found) => println!("mdns: {found:?}"),
        Err(e) => println!("mdns: error {e}"),
    }
    let gateways = kite_link::knock::gateways();
    let at: Vec<std::net::SocketAddr> = gateways.iter().map(|&ip| (ip, 47810).into()).collect();
    println!("gateways: {gateways:?} knock: {:?}", kite_link::knock::knock(&at, None).await);
    tcp(&addr).await;
}

async fn tcp(addr: &str) {
    let t = Instant::now();
    let c = tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(addr)).await;
    match c {
        Ok(Ok(mut s)) => {
            let mut b = [0u8; 16];
            let r = tokio::time::timeout(Duration::from_millis(500), s.read(&mut b)).await;
            println!("tcp {addr}: CONNECTED in {:?}, then read {r:?}", t.elapsed());
        }
        Ok(Err(e)) => println!("tcp {addr}: error {e} after {:?}", t.elapsed()),
        Err(_) => println!("tcp {addr}: TIMEOUT"),
    }
}
