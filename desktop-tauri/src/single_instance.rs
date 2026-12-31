//! Single-instance guard and focus-wakeup channel for the ProxyVane desktop shell.
//!
//! - Windows: per-session Named Mutex (`Local\...`) + auto-reset Named Event so a second
//!   launch immediately signals the running instance (even when hidden/destroyed in the tray)
//!   and exits without touching `ProxyVaneSvc` or creating a duplicate tray icon.
//! - Linux: exclusive non-blocking `flock` lockfile + owner-only Unix domain socket in
//!   `$XDG_RUNTIME_DIR` (or temp dir fallback) with `SO_PEERCRED` UID verification.

#[cfg(all(unix, any(target_os = "linux", test)))]
use std::io::{Read, Write};
#[cfg(all(unix, any(target_os = "linux", test)))]
use std::os::unix::net::UnixStream;
#[cfg(all(unix, any(target_os = "linux", test)))]
use std::path::Path;
#[cfg(all(unix, any(target_os = "linux", test)))]
use std::time::Duration;

#[cfg(all(unix, any(target_os = "linux", test)))]
const WAKEUP_CMD: &[u8] = b"show\n";

pub enum AcquireOutcome {
    Primary(Option<SingleInstanceGuard>),
    #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
    Secondary,
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn is_wakeup_payload(buf: &[u8]) -> bool {
    buf.starts_with(b"show")
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn read_wakeup_command(stream: &mut UnixStream) -> bool {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf = [0u8; 16];
    match stream.read(&mut buf) {
        Ok(n) if n > 0 => is_wakeup_payload(&buf[..n]),
        _ => false,
    }
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn send_unix_wakeup(sock_path: &Path) -> bool {
    for _ in 0..6 {
        if let Ok(mut stream) = UnixStream::connect(sock_path) {
            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
            let _ = stream.write_all(WAKEUP_CMD);
            let _ = stream.flush();
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[cfg(windows)]
mod platform {
    use super::AcquireOutcome;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, INVALID_HANDLE_VALUE,
        WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateMutexW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE,
        INFINITE,
    };

    const MUTEX_NAME: &str = r"Local\io.github.shuangxingtian.proxyvane.SingleInstanceMutex";
    const WAKEUP_EVENT_NAME: &str = r"Local\io.github.shuangxingtian.proxyvane.SingleInstanceWakeup";

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn is_valid_handle(h: HANDLE) -> bool {
        !h.is_null() && h != INVALID_HANDLE_VALUE
    }

    struct OwnedHandle(HANDLE);
    // SAFETY: Win32 kernel mutex/event handles are process-wide handles safe to transfer/share
    // across threads and closed once in `Drop` after the listener thread has joined.
    unsafe impl Send for OwnedHandle {}
    unsafe impl Sync for OwnedHandle {}

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if is_valid_handle(self.0) {
                // SAFETY: `OwnedHandle` uniquely owns `self.0` and closes it once.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    #[derive(Clone, Copy)]
    struct SendHandle(HANDLE);
    // SAFETY: Shared read-only copy of `SingleInstanceGuard::wakeup_event` whose lifetime
    // strictly outlives the listener thread because `Drop` joins the thread first.
    unsafe impl Send for SendHandle {}

    impl SendHandle {
        fn raw(self) -> HANDLE {
            self.0
        }
    }

    pub struct SingleInstanceGuard {
        _mutex: OwnedHandle,
        wakeup_event: Option<OwnedHandle>,
        stop: Arc<AtomicBool>,
        thread: Mutex<Option<JoinHandle<()>>>,
    }

    fn signal_existing_instance() {
        let ev_name = wide(WAKEUP_EVENT_NAME);
        for _ in 0..10 {
            // SAFETY: `ev_name` is a valid NUL-terminated UTF-16 string.
            let ev = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, ev_name.as_ptr()) };
            if is_valid_handle(ev) {
                // SAFETY: `ev` is a valid open event handle with `EVENT_MODIFY_STATE`.
                unsafe {
                    SetEvent(ev);
                    CloseHandle(ev);
                }
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    impl SingleInstanceGuard {
        pub fn acquire() -> AcquireOutcome {
            let mutex_name = wide(MUTEX_NAME);
            // SAFETY: `mutex_name` is a valid NUL-terminated UTF-16 string.
            let mutex = unsafe { CreateMutexW(null(), 0, mutex_name.as_ptr()) };
            if !is_valid_handle(mutex) {
                return AcquireOutcome::Primary(None);
            }
            // SAFETY: `GetLastError` reads the thread-local error code from `CreateMutexW`.
            let err = unsafe { GetLastError() };
            let owned_mutex = OwnedHandle(mutex);
            if err == ERROR_ALREADY_EXISTS {
                drop(owned_mutex);
                signal_existing_instance();
                return AcquireOutcome::Secondary;
            }

            let ev_name = wide(WAKEUP_EVENT_NAME);
            // Auto-reset, initially non-signaled event so a wakeup sent before `start_listener`
            // remains pending and is delivered as soon as the listener starts waiting.
            // SAFETY: `ev_name` is a valid NUL-terminated UTF-16 string.
            let ev = unsafe { CreateEventW(null(), 0, 0, ev_name.as_ptr()) };
            let wakeup_event = if is_valid_handle(ev) {
                Some(OwnedHandle(ev))
            } else {
                None
            };

            AcquireOutcome::Primary(Some(Self {
                _mutex: owned_mutex,
                wakeup_event,
                stop: Arc::new(AtomicBool::new(false)),
                thread: Mutex::new(None),
            }))
        }

        pub fn start_listener<F>(&mut self, on_activate: F)
        where
            F: Fn() + Send + 'static,
        {
            let Some(ref ev) = self.wakeup_event else {
                return;
            };
            let ev_handle = SendHandle(ev.0);
            let stop = Arc::clone(&self.stop);
            let spawned = thread::Builder::new()
                .name("single-instance".into())
                .spawn(move || loop {
                    // SAFETY: `ev_handle` stays valid until `SingleInstanceGuard::drop` joins this thread.
                    let wait = unsafe { WaitForSingleObject(ev_handle.raw(), INFINITE) };
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    if wait == WAIT_OBJECT_0 {
                        on_activate();
                    } else {
                        break;
                    }
                });
            if let Ok(handle) = spawned {
                if let Ok(mut slot) = self.thread.lock() {
                    *slot = Some(handle);
                }
            }
        }
    }

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(ref ev) = self.wakeup_event {
                // SAFETY: `ev.0` is an open event handle owned by this guard.
                unsafe { SetEvent(ev.0) };
            }
            if let Ok(mut slot) = self.thread.lock() {
                if let Some(handle) = slot.take() {
                    let _ = handle.join();
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::{read_wakeup_command, send_unix_wakeup, AcquireOutcome};
    use std::fs::{File, OpenOptions, Permissions};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};

    fn current_euid() -> libc::uid_t {
        // SAFETY: `geteuid` is thread-safe and has no preconditions.
        unsafe { libc::geteuid() }
    }

    fn lock_and_socket_paths() -> (PathBuf, PathBuf) {
        let uid = current_euid();
        let dir = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let lock = dir.join(format!("proxyvane-gui-{uid}.lock"));
        let sock = dir.join(format!("proxyvane-gui-{uid}.sock"));
        (lock, sock)
    }

    fn peer_matches_current_uid(stream: &UnixStream) -> bool {
        // SAFETY: `stream.as_raw_fd()` is a live AF_UNIX descriptor and `cred` is POD.
        unsafe {
            let mut cred: libc::ucred = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let rc = libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut _ as *mut libc::c_void,
                &mut len,
            );
            rc == 0 && cred.uid == current_euid()
        }
    }

    pub struct SingleInstanceGuard {
        _lock_file: File,
        sock_path: PathBuf,
        listener: Mutex<Option<UnixListener>>,
        stop: Arc<AtomicBool>,
        thread: Mutex<Option<JoinHandle<()>>>,
    }

    impl SingleInstanceGuard {
        pub fn acquire() -> AcquireOutcome {
            let (lock_path, sock_path) = lock_and_socket_paths();
            let Ok(file) = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .open(&lock_path)
            else {
                return AcquireOutcome::Primary(None);
            };

            // SAFETY: `file.as_raw_fd()` is a valid open file descriptor owned by `file`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::EWOULDBLOCK) || err == Some(libc::EAGAIN) {
                    let _ = send_unix_wakeup(&sock_path);
                    return AcquireOutcome::Secondary;
                }
                return AcquireOutcome::Primary(None);
            }

            let _ = std::fs::remove_file(&sock_path);
            let listener = UnixListener::bind(&sock_path).ok();
            if listener.is_some() {
                let _ = std::fs::set_permissions(&sock_path, Permissions::from_mode(0o600));
            }

            AcquireOutcome::Primary(Some(Self {
                _lock_file: file,
                sock_path,
                listener: Mutex::new(listener),
                stop: Arc::new(AtomicBool::new(false)),
                thread: Mutex::new(None),
            }))
        }

        pub fn start_listener<F>(&mut self, on_activate: F)
        where
            F: Fn() + Send + 'static,
        {
            let Ok(mut slot) = self.listener.lock() else {
                return;
            };
            let Some(listener) = slot.take() else {
                return;
            };
            let stop = Arc::clone(&self.stop);
            let spawned = thread::Builder::new()
                .name("single-instance".into())
                .spawn(move || {
                    for conn in listener.incoming() {
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                        if let Ok(mut stream) = conn {
                            if peer_matches_current_uid(&stream)
                                && read_wakeup_command(&mut stream)
                            {
                                on_activate();
                            }
                        }
                    }
                });
            if let Ok(handle) = spawned {
                if let Ok(mut tslot) = self.thread.lock() {
                    *tslot = Some(handle);
                }
            }
        }
    }

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = UnixStream::connect(&self.sock_path);
            if let Ok(mut tslot) = self.thread.lock() {
                if let Some(handle) = tslot.take() {
                    let _ = handle.join();
                }
            }
            let _ = std::fs::remove_file(&self.sock_path);
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod platform {
    use super::AcquireOutcome;

    pub struct SingleInstanceGuard;

    impl SingleInstanceGuard {
        pub fn acquire() -> AcquireOutcome {
            AcquireOutcome::Primary(None)
        }

        pub fn start_listener<F>(&mut self, _on_activate: F)
        where
            F: Fn() + Send + 'static,
        {
        }
    }
}

pub use platform::SingleInstanceGuard;

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::*;

    #[cfg(unix)]
    #[test]
    fn wakeup_payload_accepts_show_and_rejects_noise() {
        assert!(is_wakeup_payload(b"show\n"));
        assert!(is_wakeup_payload(b"show"));
        assert!(!is_wakeup_payload(b""));
        assert!(!is_wakeup_payload(b"quit\n"));
    }

    #[cfg(unix)]
    #[test]
    fn unix_wakeup_round_trip_delivers_command() {
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let sock_path = std::env::temp_dir().join(format!(
            "pv_single_inst_test_{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind test unix socket");
        let received = Arc::new(AtomicBool::new(false));
        let received_bg = Arc::clone(&received);

        let srv = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                if read_wakeup_command(&mut stream) {
                    received_bg.store(true, Ordering::Release);
                }
            }
        });

        assert!(send_unix_wakeup(&sock_path));
        srv.join().expect("server thread exits");
        let _ = std::fs::remove_file(&sock_path);
        assert!(received.load(Ordering::Acquire));
    }
}
