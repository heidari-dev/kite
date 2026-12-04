//! Windows consent for the installed desktop pairing dialog.

use std::io;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, WAIT_FAILED, WAIT_OBJECT_0};
use windows_sys::Win32::System::Com::{
    CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED,
};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramFilesX64, SHGetKnownFolderPath, ShellExecuteExW, SEE_MASK_FLAG_NO_UI,
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

pub const PAIRED_EXIT_CODE: u32 = 0x4B495445;

fn program_files() -> io::Result<PathBuf> {
    let mut path = null_mut();
    // SAFETY: the folder ID and writable output pointer are valid. The shell owns allocation.
    let result =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFilesX64, 0, null_mut(), &mut path) };
    let folder = if result >= 0 && !path.is_null() {
        // SAFETY: on success the shell returns a zero-terminated UTF-16 path.
        Ok(PathBuf::from(unsafe { crate::from_wide(path) }))
    } else {
        Err(io::Error::other("Windows could not locate Program Files"))
    };
    // SAFETY: this is the shell's allocation or null.
    unsafe { CoTaskMemFree(path.cast()) };
    folder
}

fn installed_desktop(base: &Path, current: &Path) -> io::Result<PathBuf> {
    let relative = Path::new("Kite").join("kite-desktop.exe");
    let installed = base.join(&relative);
    let expected = base.canonicalize()?.join(relative);
    // Canonicalize both paths to refuse a copy or an installation redirected outside Program Files.
    if installed.canonicalize()? != expected || current.canonicalize()? != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Open the installed copy of Kite from the Start menu to pair",
        ));
    }
    Ok(installed)
}

/// Opens Windows consent for the installed desktop executable and waits for its dialog to close.
/// Returns true only if the dialog reports a completed pairing.
/// Call on a worker thread. Arguments must already be validated by the caller.
pub fn run_installed_pairing(args: &str) -> io::Result<bool> {
    let exe = installed_desktop(&program_files()?, &std::env::current_exe()?).map_err(|_| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "Open the installed copy of Kite from the Start menu to pair.",
        )
    })?;
    let dir = exe
        .parent()
        .ok_or_else(|| io::Error::other("missing installation folder"))?;
    let (verb, file, args, dir) = (
        crate::wide("runas"),
        crate::wide(exe.as_os_str()),
        crate::wide(args),
        crate::wide(dir.as_os_str()),
    );
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: args.as_ptr(),
        lpDirectory: dir.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: initializes this worker thread's COM apartment and takes no input pointer.
    let com = unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED as u32) };
    if com < 0 {
        return Err(io::Error::other(
            "Windows could not open the pairing dialog",
        ));
    }
    // SAFETY: info and its UTF-16 buffers live through this call.
    let started = unsafe { ShellExecuteExW(&mut info) };
    let error = io::Error::last_os_error();
    // SAFETY: balances the successful call to CoInitializeEx on this thread.
    unsafe { CoUninitialize() };
    if started == 0 {
        return if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Windows consent was canceled.",
            ))
        } else {
            Err(error)
        };
    }
    if info.hProcess.is_null() {
        return Err(io::Error::other(
            "Windows did not return the pairing process",
        ));
    }
    // SAFETY: the shell returned a process handle owned by this thread.
    let status = unsafe { WaitForSingleObject(info.hProcess, INFINITE) };
    let mut exit_code = 0;
    let result = if status == WAIT_OBJECT_0 {
        // SAFETY: the process has terminated and the output is a writable u32.
        if unsafe { GetExitCodeProcess(info.hProcess, &mut exit_code) } == 0 {
            Err(io::Error::last_os_error())
        } else if exit_code == 0 || exit_code == PAIRED_EXIT_CODE {
            Ok(exit_code == PAIRED_EXIT_CODE)
        } else {
            Err(io::Error::other(
                "The pairing window could not complete its startup",
            ))
        }
    } else if status == WAIT_FAILED {
        Err(io::Error::last_os_error())
    } else {
        Err(io::Error::other("Could not wait for the pairing window"))
    };
    // SAFETY: the handle is closed exactly once, after the wait.
    unsafe { CloseHandle(info.hProcess) };
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_installed_image_can_request_elevation() {
        let root = std::env::temp_dir().join(format!("kite-elevate-{}", std::process::id()));
        let install = root.join("Kite");
        let copy = root.join("kite-desktop.exe");
        let installed = install.join("kite-desktop.exe");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::write(&installed, []).unwrap();
        std::fs::write(&copy, []).unwrap();
        assert_eq!(installed_desktop(&root, &installed).unwrap(), installed);
        assert!(installed_desktop(&root, &copy).is_err());
    }
}
