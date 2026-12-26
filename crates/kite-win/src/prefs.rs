//! What the user chose in Windows settings that the desktop app should follow.

use raw_window_handle::{HasWindowHandle, RawWindowHandle, WindowHandle};
use std::ffi::c_void;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HWND, RECT};
use windows_sys::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_CAPTION_COLOR, DWMWA_COLOR_DEFAULT, DWMWA_TEXT_COLOR,
    DWMWA_USE_IMMERSIVE_DARK_MODE,
};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, GetUpdateRect, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST,
};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
use windows_sys::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconGetRect, Shell_NotifyIconW, NIF_INFO, NIIF_NONE, NIM_MODIFY, NOTIFYICONDATAW,
    NOTIFYICONIDENTIFIER,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowExW, GetWindowRect, GetWindowThreadProcessId, PostMessageW, RegisterWindowMessageW,
    SetWindowPos, SystemParametersInfoW, HWND_MESSAGE, SPI_GETCLIENTAREAANIMATION,
    SPI_GETHIGHCONTRAST, SWP_NOACTIVATE, SWP_NOZORDER,
};

/// Whether "Animation effects" is on; `None` when Windows does not say.
pub fn animations() -> Option<bool> {
    let mut on: i32 = 1;
    // SAFETY: for SPI_GETCLIENTAREAANIMATION `pvParam` is a pointer to a BOOL (an i32) that
    // Windows writes; `on` lives through the call and uiParam and fWinIni are 0 for a get.
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            (&raw mut on).cast::<c_void>(),
            0,
        )
    };
    (ok != 0).then_some(on != 0)
}

/// The "Make text bigger" scale in percent (100 to 225); `None` while the user never set it.
pub fn text_scale_percent() -> Option<u32> {
    let key: Vec<u16> = "Software\\Microsoft\\Accessibility\0"
        .encode_utf16()
        .collect();
    let value: Vec<u16> = "TextScaleFactor\0".encode_utf16().collect();
    let mut data: u32 = 0;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: `key` and `value` are NUL-terminated UTF-16 that outlive the call; `data` is a
    // u32 and `size` says so (4 bytes), and RRF_RT_REG_DWORD makes Windows write at most that.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&raw mut data).cast::<c_void>(),
            &raw mut size,
        )
    };
    (status == ERROR_SUCCESS).then_some(data)
}

/// The number Slint's tray registers its icon with.
const TRAY_ICON: u32 = 1;

/// The hidden window of this process that Slint's tray icon belongs to.
fn icon_window() -> Option<HWND> {
    let class: Vec<u16> = "SlintSystemTrayWindow\0".encode_utf16().collect();
    let mut icon = std::ptr::null_mut();
    loop {
        // SAFETY: `class` is NUL-terminated UTF-16 that outlives the call, a null title matches any, and
        // `icon` is null or the window the last call returned.
        icon = unsafe { FindWindowExW(HWND_MESSAGE, icon, class.as_ptr(), std::ptr::null()) };
        if icon.is_null() {
            return None;
        }
        let mut process = 0;
        // SAFETY: `icon` is a window handle, which may be gone by now (the call then returns 0), and
        // `process` is a u32 that Windows writes.
        unsafe { GetWindowThreadProcessId(icon, &raw mut process) };
        if process == std::process::id() {
            return Some(icon);
        }
    }
}

/// Puts the tray icon back when the taskbar has lost it: Explorer forgets every icon when it starts again,
/// and tells all windows but those of the kind that Slint's tray has. Cheap while the icon is there.
pub fn restore_icon() {
    let Some(icon) = icon_window() else { return };
    let this = NOTIFYICONIDENTIFIER {
        cbSize: size_of::<NOTIFYICONIDENTIFIER>() as u32,
        hWnd: icon,
        uID: TRAY_ICON,
        ..Default::default()
    };
    let mut place = RECT::default();
    // SAFETY: `this` is initialised and says its own size, and `place` is a RECT that Windows writes.
    if unsafe { Shell_NotifyIconGetRect(&raw const this, &raw mut place) } == 0 {
        return;
    }
    let name: Vec<u16> = "TaskbarCreated\0".encode_utf16().collect();
    // SAFETY: `name` is NUL-terminated UTF-16 that outlives the call; the message carries no pointers, and
    // a window that is gone by now makes the post fail.
    unsafe { PostMessageW(icon, RegisterWindowMessageW(name.as_ptr()), 0, 0) };
}

/// Shows a notification from this process's tray icon. `false` when there is none or Windows says no.
pub fn notify(title: &str, text: &str) -> bool {
    let Some(icon) = icon_window() else {
        return false;
    };
    // SAFETY: NOTIFYICONDATAW is plain data; all zeroes is a valid value of it.
    let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    data.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = icon;
    data.uID = TRAY_ICON;
    data.uFlags = NIF_INFO;
    data.dwInfoFlags = NIIF_NONE;
    fill(&mut data.szInfoTitle, title);
    fill(&mut data.szInfo, text);
    // SAFETY: `data` is initialised, says its own size, and lives through the call.
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &raw const data) != 0 }
}

/// Copies `text`, cut to leave the last unit of `to` as the terminating NUL.
fn fill(to: &mut [u16], text: &str) {
    let room = to.len().saturating_sub(1);
    for (to, unit) in to.iter_mut().zip(text.encode_utf16().take(room)) {
        *to = unit;
    }
}

fn hwnd(handle: &WindowHandle<'_>) -> Option<HWND> {
    match handle.as_raw() {
        RawWindowHandle::Win32(handle) => Some(handle.hwnd.get() as HWND),
        _ => None,
    }
}

/// Whether Windows lost what the window showed and asks for it again. A redraw the program asked for
/// itself leaves no such area.
pub fn lost_content(window: &impl HasWindowHandle) -> bool {
    let Ok(handle) = window.window_handle() else {
        return false;
    };
    // SAFETY: the handle stays borrowed; no rectangle is asked for, and nothing is erased.
    hwnd(&handle).is_some_and(|hwnd| unsafe { GetUpdateRect(hwnd, std::ptr::null_mut(), 0) != 0 })
}

/// Keeps the initial frame inside the work area, including at high display scaling.
pub fn fit_window_to_work_area(window: &impl HasWindowHandle) {
    let Ok(handle) = window.window_handle() else {
        return;
    };
    let Some(hwnd) = hwnd(&handle) else {
        return;
    };
    let mut bounds = RECT::default();
    let mut monitor = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: the live HWND and the correctly sized output structures are valid for these calls.
    let known = unsafe {
        GetWindowRect(hwnd, &raw mut bounds) != 0
            && GetMonitorInfoW(
                MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST),
                &raw mut monitor,
            ) != 0
    };
    if !known {
        return;
    }
    let area = monitor.rcWork;
    let width = (bounds.right - bounds.left).min(area.right - area.left);
    let height = (bounds.bottom - bounds.top).min(area.bottom - area.top);
    let x = bounds.left.clamp(area.left, area.right - width);
    let y = bounds.top.clamp(area.top, area.bottom - height);
    if (x, y, x + width, y + height) != (bounds.left, bounds.top, bounds.right, bounds.bottom) {
        // SAFETY: the HWND is still borrowed. NOZORDER makes the insertion handle irrelevant.
        unsafe {
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                x,
                y,
                width,
                height,
                SWP_NOACTIVATE | SWP_NOZORDER,
            )
        };
    }
}

/// Matches the native caption to the client surface. Older versions of DWM can ignore colors.
pub fn theme_caption(window: &impl HasWindowHandle, dark: bool, surface: [u8; 3], text: [u8; 3]) {
    let Ok(handle) = window.window_handle() else {
        return;
    };
    let Some(hwnd) = hwnd(&handle) else {
        return;
    };
    let mut contrast = HIGHCONTRASTW {
        cbSize: size_of::<HIGHCONTRASTW>() as u32,
        ..Default::default()
    };
    // SAFETY: SPI_GETHIGHCONTRAST writes to the initialized, correctly sized structure.
    let queried = unsafe {
        SystemParametersInfoW(
            SPI_GETHIGHCONTRAST,
            contrast.cbSize,
            (&raw mut contrast).cast(),
            0,
        )
    };
    let system_colors = queried == 0 || contrast.dwFlags & HCF_HIGHCONTRASTON != 0;
    let color = |[r, g, b]: [u8; 3]| {
        if system_colors {
            DWMWA_COLOR_DEFAULT
        } else {
            u32::from_le_bytes([r, g, b, 0])
        }
    };
    for (attribute, value) in [
        (
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            u32::from(dark && !system_colors),
        ),
        (DWMWA_CAPTION_COLOR, color(surface)),
        (DWMWA_TEXT_COLOR, color(text)),
    ] {
        // SAFETY: the live HWND is borrowed from the window. Each attribute takes a
        // four-byte BOOL or COLORREF, and DWM only reads it during the call.
        unsafe { DwmSetWindowAttribute(hwnd, attribute as u32, (&raw const value).cast(), 4) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_answers_or_says_nothing() {
        // A CI session may have no answer for either; what comes back must be sane.
        let _ = animations();
        assert!(text_scale_percent().is_none_or(|p| (100..=225).contains(&p)));
    }
}
