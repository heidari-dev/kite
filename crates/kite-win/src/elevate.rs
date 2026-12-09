//! Windows consent and the private channel for the pairing helper: the helper reports progress,
//! and the window sends back only the user's Done click.

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    ERROR_CANCELLED, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA,
    OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE,
};
use windows_sys::Win32::System::Com::{
    CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};
use windows_sys::Win32::System::Rpc::UuidCreate;
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessId, OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramFilesX64, SHGetKnownFolderPath, ShellExecuteExW, ShellExecuteW,
    SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

/// `SE_ERR_ACCESSDENIED`: what ShellExecute answers when the user declines the prompt.
const DECLINED: usize = 5;

/// Starts `exe` with the command line `args` as an administrator. The system shows its consent
/// prompt; this returns when the program has been started, not when it ends. A prompt the user
/// declined is a `PermissionDenied` error. Nothing from `args` is interpreted by a shell, but
/// the program splits it on spaces and quotes, so callers pass only text they have checked.
pub fn run_as_admin(exe: &Path, args: &str) -> io::Result<()> {
    let (verb, file, args) = (crate::wide("runas"), crate::wide(exe), crate::wide(args));
    // SAFETY: all three strings are zero-terminated and outlive the call; no window, no
    // directory.
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            args.as_ptr(),
            null(),
            SW_SHOWNORMAL,
        )
    } as usize;
    match result {
        // Above 32 the call worked; the value is an instance handle.
        33.. => Ok(()),
        DECLINED => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the Windows prompt was declined",
        )),
        code => Err(io::Error::other(format!(
            "Windows could not start the program (code {code})"
        ))),
    }
}

pub const PAIRED_EXIT_CODE: u32 = 0x4B495445;
const WRITER_ACCESS: u32 = FILE_WRITE_DATA | FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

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

fn pipe_name(parent: u32, nonce: &str) -> io::Result<String> {
    if parent == 0 || nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid pairing channel",
        ));
    }
    Ok(format!(r"\\.\pipe\kite-pair-{parent}-{nonce}"))
}

/// Creates a single instance before asking for consent: reports in, the Done click out.
pub fn pairing_listener() -> io::Result<(String, NamedPipeServer)> {
    let mut id = GUID::from_u128(0);
    // SAFETY: the call writes one GUID into this buffer.
    crate::check(unsafe { UuidCreate(&mut id) } as u32)?;
    let nonce = format!(
        "{:08x}{:04x}{:04x}{:016x}",
        id.data1,
        id.data2,
        id.data3,
        u64::from_be_bytes(id.data4)
    );
    let name = pipe_name(std::process::id(), &nonce)?;
    let sid = crate::current_user_sid()?;
    // Administrators may read and write data, including when UAC uses a different account.
    // FILE_CREATE_PIPE_INSTANCE is excluded, so no one can add an instance of their own.
    let sd = crate::Descriptor::parse(&format!("D:P(A;;GA;;;{sid})(A;;0x{WRITER_ACCESS:x};;;BA)"))?;
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };
    // SAFETY: the system copies the live descriptor and attributes during pipe creation.
    let server = unsafe {
        ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .max_instances(1)
            .in_buffer_size(256)
            .out_buffer_size(16)
            .create_with_security_attributes_raw(
                &name,
                (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
            )
    }?;
    Ok((nonce, server))
}

/// Opens the fixed local pipe as the helper's end and verifies the installed process on the other
/// end. The helper writes reports and reads one byte, the Done click.
pub fn pairing_writer(parent: u32, nonce: &str) -> io::Result<NamedPipeClient> {
    let installed = installed_desktop(&program_files()?, &std::env::current_exe()?)?;
    let pipe = open_writer(parent, nonce)?;
    verify_reader(&pipe, parent, &installed)?;
    Ok(pipe)
}

fn open_writer(parent: u32, nonce: &str) -> io::Result<NamedPipeClient> {
    let name = crate::wide(pipe_name(parent, nonce)?);
    // SAFETY: these flags open an overlapped read-write handle. Identification-level QoS
    // prevents the server from using the elevated client's identity.
    let pipe = unsafe {
        CreateFileW(
            name.as_ptr(),
            WRITER_ACCESS,
            0,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    };
    if pipe == INVALID_HANDLE_VALUE {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("Could not open the pairing channel: {error}"),
        ));
    }
    // SAFETY: CreateFileW returned a new owned handle.
    unsafe { NamedPipeClient::from_raw_handle(pipe) }.map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("Could not register the pairing channel: {error}"),
        )
    })
}

fn verify_reader(pipe: &NamedPipeClient, parent: u32, installed: &Path) -> io::Result<()> {
    let mut pid = 0;
    // SAFETY: the pipe is open and pid is writable.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if pid != parent {
        return Err(wrong_process());
    }
    // SAFETY: OpenProcess takes no pointers and returns an owned handle on success.
    let process = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcess returned a new owned handle.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let mut image = [0u16; 1024];
    let mut len = image.len() as u32;
    // SAFETY: the process is open and the output buffer has len writable code units.
    if unsafe {
        QueryFullProcessImageNameW(
            process.as_raw_handle(),
            PROCESS_NAME_WIN32,
            image.as_mut_ptr(),
            &mut len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let path = OsString::from_wide(&image[..len as usize]);
    // SAFETY: zero timeout checks liveness without blocking, holding the PID through the check.
    let alive = unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } == WAIT_TIMEOUT;
    if !alive || !installed.as_os_str().eq_ignore_ascii_case(&path) {
        return Err(wrong_process());
    }
    Ok(())
}

fn wrong_process() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Could not verify the pairing channel.",
    )
}

pub struct PairingProcess(OwnedHandle);

impl PairingProcess {
    pub fn verify_writer(&self, pipe: &NamedPipeServer) -> io::Result<()> {
        let mut pid = 0;
        // SAFETY: both handles are open and pid is writable.
        if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the launch handle keeps the process ID reserved.
        if pid == 0 || pid != unsafe { GetProcessId(self.0.as_raw_handle()) } {
            return Err(wrong_process());
        }
        Ok(())
    }

    pub fn exit_code(&self) -> io::Result<Option<u32>> {
        let handle = self.0.as_raw_handle();
        // SAFETY: self owns the process handle.
        match unsafe { WaitForSingleObject(handle, 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0;
                // SAFETY: the terminated process is still open and code is writable.
                if unsafe { GetExitCodeProcess(handle, &mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Some(code))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// Opens Windows consent on a worker thread. Arguments must already be validated.
pub fn launch_pairing(args: &str) -> io::Result<PairingProcess> {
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
        nShow: SW_HIDE,
        ..Default::default()
    };
    // SAFETY: initializes this worker thread's COM apartment and takes no input pointer.
    let com = unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED as u32) };
    if com < 0 {
        return Err(io::Error::other(
            "Windows could not start the pairing helper",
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
    // SAFETY: the shell returned a new owned process handle.
    Ok(PairingProcess(unsafe {
        OwnedHandle::from_raw_handle(info.hProcess)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn private_pipe_authenticates_the_reader_and_detects_disconnect() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let pid = std::process::id();
            let (nonce, mut reader) = pairing_listener().unwrap();
            let mut writer = open_writer(pid, &nonce).unwrap();
            reader.connect().await.unwrap();
            let image = std::env::current_exe().unwrap();
            verify_reader(&writer, pid, &image).unwrap();
            assert!(verify_reader(&writer, 0, &image).is_err());
            assert!(verify_reader(&writer, pid, Path::new("other.exe")).is_err());
            writer.write_all(b"123456").await.unwrap();
            let mut code = [0; 6];
            reader.read_exact(&mut code).await.unwrap();
            assert_eq!(&code, b"123456");
            // The window's one byte back: the Done click.
            reader.write_all(b"\x07").await.unwrap();
            let mut done = [0];
            writer.read_exact(&mut done).await.unwrap();
            assert_eq!(done, [7]);
            reader.disconnect().unwrap();
            // An overlapped write can return before the disconnect is delivered.
            while writer.write_all(b".").await.is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("pairing pipe should finish");
    }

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
