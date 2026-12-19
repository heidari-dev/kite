//! Android 10 and newer drop what WiFi and the hotspot bring to an app that a full VPN covers, but
//! not what they bring to system users. On a rooted phone the Kite app starts this program with
//! `su`. It listens where the app cannot, and passes the bytes on to the app's abstract socket.
//!
//! Usage: `kite-gate SOCKET ADDR:PORT...`. It binds as root, then becomes the shell user for good,
//! prints `ready` and runs until its standard input ends, which is when the app goes away.
//!
//! It reads nothing of what it passes on. Who may connect is decided by the app, which gets the
//! computer's IPv4 address as four bytes before the computer's own.

#![deny(unsafe_code)]

#[cfg(any(target_os = "linux", target_os = "android"))]
mod gate;

fn main() -> std::process::ExitCode {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return match gate::run(std::env::args().skip(1)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kite-gate: {e}");
            std::process::ExitCode::FAILURE
        }
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        eprintln!("kite-gate runs on Android only");
        std::process::ExitCode::FAILURE
    }
}
