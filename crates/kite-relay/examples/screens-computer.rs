//! Plays the computer for `scripts/android-screens.sh`: pairs with the Android app the way the
//! desktop's Pair this phone does, then holds a tunnel open so the app shows Connected.
//!
//! Usage: `cargo run -p kite-relay --example screens-computer -- 127.0.0.1:PORT`, with the app's
//! socket forwarded there (`adb forward tcp:PORT localabstract:kite`). It prints `code NNNNNN`,
//! then `accepted` once the phone's user typed it. Each line on stdin moves it on: Done (prints
//! `paired`), then connect (prints `connected`), then close and exit.

use kite_relay::{noise, pair};
use std::io::{self, BufRead};

fn main() -> io::Result<()> {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:7100".into());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let key = noise::StaticKey::generate()?;
    let mut stdin = io::stdin().lock();
    let mut next = || {
        let mut line = String::new();
        stdin.read_line(&mut line).map(|_| ())
    };
    rt.block_on(async {
        let stream = tokio::net::TcpStream::connect(&addr).await?;
        let mut attempt = pair::start_usb_display(stream, &key).await?;
        let (_, code) = attempt
            .displayed_code()
            .ok_or_else(|| io::Error::other("no code to show"))?;
        println!("code {code}");
        let deadline = tokio::time::Instant::now() + pair::CODE_LIFETIME;
        attempt.phone_accepted(deadline).await?;
        println!("accepted");
        next()?;
        let (phone, _) = attempt.confirm_display_with_io().await?;
        println!("paired");
        next()?;
        let stream = tokio::net::TcpStream::connect(&addr).await?;
        let _tunnel = pair::connect(stream, &key, &[phone]).await?;
        println!("connected");
        next()
    })
}
