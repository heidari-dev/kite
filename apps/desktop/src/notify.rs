//! A desktop notification, for what the user should know with the window closed. One that cannot be shown
//! is dropped: the window says the same.

#[cfg(windows)]
pub fn show(text: &str) {
    if !kite_win::prefs::notify("Kite", text) {
        eprintln!("kite-desktop: no notification");
    }
}

/// Through the session bus, on a thread of its own: the desktop's service may be slow or missing.
#[cfg(target_os = "linux")]
pub fn show(text: &str) {
    let text = text.to_owned();
    let send = move || -> zbus::Result<()> {
        let hints = std::collections::HashMap::<&str, zbus::zvariant::Value<'_>>::new();
        zbus::blocking::Connection::session()?.call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "Notify",
            &(
                "Kite",
                0u32,
                "kite",
                "Kite",
                text,
                [""; 0].as_slice(),
                hints,
                -1i32,
            ),
        )?;
        Ok(())
    };
    let _ = std::thread::Builder::new()
        .name("kite-notify".into())
        .spawn(move || {
            if let Err(e) = send() {
                eprintln!("kite-desktop: no notification: {e}");
            }
        });
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn show(_: &str) {}
