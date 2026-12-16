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
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetWindowLongW, GetWindowRect, SetWindowLongW, SetWindowPos, SystemParametersInfoW, GWL_STYLE,
    SPI_GETCLIENTAREAANIMATION, SPI_GETHIGHCONTRAST, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE,
    SWP_NOSIZE, SWP_NOZORDER, WS_MAXIMIZEBOX, WS_THICKFRAME,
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

/// Removes the resize frame and maximize action from a fixed-size window.
pub fn lock_window_size(window: &impl HasWindowHandle) {
    let Ok(handle) = window.window_handle() else {
        return;
    };
    let Some(hwnd) = hwnd(&handle) else {
        return;
    };
    // SAFETY: the handle stays borrowed. The style and frame flags only affect this HWND.
    unsafe {
        let style = GetWindowLongW(hwnd, GWL_STYLE);
        let fixed = style & !(WS_MAXIMIZEBOX | WS_THICKFRAME) as i32;
        if style != fixed {
            SetWindowLongW(hwnd, GWL_STYLE, fixed);
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_FRAMECHANGED | SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE | SWP_NOZORDER,
            );
        }
    }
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
