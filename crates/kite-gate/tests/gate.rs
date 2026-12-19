#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream, UdpSocket};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::process::{Command, Stdio};
use std::time::Duration;

/// A private address of this machine, if it has one; nothing is sent.
fn private_address() -> Option<IpAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:9").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    matches!(ip, IpAddr::V4(v4) if v4.is_private()).then_some(ip)
}

fn gate() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_kite-gate"));
    c.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    c
}

#[test]
fn passes_bytes_both_ways_and_ends_with_the_app() {
    let Some(ip) = private_address() else {
        return;
    };
    let name = format!("kite-gate-test-{}", std::process::id());
    let app = UnixListener::bind_addr(&SocketAddr::from_abstract_name(&name).unwrap()).unwrap();
    let port = std::net::TcpListener::bind((ip, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = gate()
        .arg(&name)
        .arg(format!("{ip}:{port}"))
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "ready\n");

    let mut computer = TcpStream::connect((ip, port)).unwrap();
    computer
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let (mut stream, _) = app.accept().unwrap();
    let mut from = [0; 4];
    stream.read_exact(&mut from).unwrap();
    assert_eq!(IpAddr::from(from), ip, "the computer's address comes first");
    computer.write_all(b"up").unwrap();
    let mut got = [0; 2];
    stream.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"up");
    stream.write_all(b"down").unwrap();
    let mut got = [0; 4];
    computer.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"down");
    // The app closing ends the computer's connection though the computer never closes.
    drop(stream);
    assert_eq!(computer.read(&mut got).unwrap(), 0);

    drop(child.stdin.take());
    assert!(child.wait().unwrap().success(), "ends with its input");
    assert!(TcpStream::connect((ip, port)).is_err());
}

#[test]
fn refuses_addresses_that_are_not_private() {
    for at in [
        "0.0.0.0:47810",
        "127.0.0.1:47810",
        "8.8.8.8:47810",
        "[::1]:47810",
        "x",
    ] {
        assert!(
            !gate().args(["kite-x", at]).status().unwrap().success(),
            "{at}"
        );
    }
    assert!(
        !gate().arg("kite-x").status().unwrap().success(),
        "no address"
    );
}
