// Windows Named Pipe IPC client matching Windows/src/service/pb_proto.h (protocol v6).
use crate::config_sync::{apply_windows_atomic, SyncPayload, WindowsAppliedState, WindowsPipeTransport};
use crate::engine::EngineBackend;
use crate::models::{ActivityLog, ConnectionLog, EngineStateInfo, ProfileSnapshot, RunningApp};
use chrono::Local;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING,
    ERROR_PIPE_BUSY, ERROR_SERVICE_DOES_NOT_EXIST, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    GetNamedPipeServerProcessId, SetNamedPipeHandleState, PIPE_READMODE_MESSAGE,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, QueryServiceStatusEx,
    StartServiceW, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS, SERVICE_STATUS_PROCESS,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

const SERVICE_NAME: &str = "ProxyVaneSvc";
const PIPE_CTL: &str = r"\\.\pipe\ProxyVaneCtl";
const PIPE_EVT: &str = r"\\.\pipe\ProxyVaneEvt";
const PB_PROTO_VERSION: u32 = 6;
const PB_MSG_MAX: usize = 64 * 1024;
const PB_NULL_STR: u32 = 0xFFFF_FFFF;
const PB_CTL_IO_TIMEOUT_MS: u32 = 15_000;

const PBOP_HELLO: u32 = 1;
const PBOP_ADD_PROXY: u32 = 2;
const PBOP_DELETE_PROXY: u32 = 4;
const PBOP_ADD_RULE: u32 = 6;
const PBOP_DISABLE_RULE: u32 = 8;
const PBOP_RULE_TRANSACTION: u32 = 20;
const PBOP_START_EX: u32 = 21;
const PBOP_SET_TRAFFIC_LOG: u32 = 13;
const PBOP_CLEAR_CONN_LOGS: u32 = 14;
const PBOP_START: u32 = 15;
const PBOP_STOP: u32 = 16;
const PBOP_SET_ENABLED: u32 = 17;

const PBEVT_LOG: u32 = 1;
const PBEVT_CONN: u32 = 2;
const PB_HELLO_CAP_START_ERROR: u32 = 0x0000_0001;

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

struct PipeHandle(HANDLE);
// SAFETY: A Win32 named pipe HANDLE is an opaque kernel object handle uniquely owned by this
// PipeHandle (closed once in Drop) and serialized by Mutex<Option<PipeHandle>> or exclusively
// moved to the single event-reader thread.
unsafe impl Send for PipeHandle {}

struct EventGuard(HANDLE);
impl Drop for EventGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: EventGuard uniquely owns the Win32 manual-reset event handle created by CreateEventW.
            unsafe { CloseHandle(self.0) };
        }
    }
}

impl PipeHandle {
    fn wait_overlapped(&self, ov: &mut OVERLAPPED, event: HANDLE, timeout_ms: u32) -> Result<usize, u32> {
        let mut transferred = 0u32;
        // SAFETY: `event` is a valid Win32 event owned by the caller's EventGuard for the duration of this call.
        let wait = unsafe { WaitForSingleObject(event, timeout_ms) };
        if wait == WAIT_OBJECT_0 {
            // SAFETY: `self.0` is a valid open pipe handle and `ov` remains pinned on stack until GetOverlappedResult returns.
            let ok = unsafe { GetOverlappedResult(self.0, ov, &mut transferred, 0) };
            if ok != 0 {
                Ok(transferred as usize)
            } else {
                // SAFETY: GetLastError reads thread-local Win32 error code.
                Err(unsafe { GetLastError() })
            }
        } else {
            // Cancel pending I/O and block in GetOverlappedResult(..., TRUE) until the kernel
            // releases `ov` and the caller's buffer, preventing any UAF on stack/heap memory.
            // SAFETY: `self.0` is open and `ov` is live until GetOverlappedResult completes.
            unsafe {
                CancelIoEx(self.0, ov);
                let _ = GetOverlappedResult(self.0, ov, &mut transferred, 1);
            }
            // SAFETY: GetLastError reads the thread-local Win32 error code.
            Err(if wait == WAIT_TIMEOUT { WAIT_TIMEOUT } else { unsafe { GetLastError() } })
        }
    }

    fn write_msg_timeout(&self, data: &[u8], timeout_ms: u32) -> Result<(), u32> {
        // SAFETY: Creating a local unnamed manual-reset event owned by EventGuard.
        let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
        if ev.is_null() {
            // SAFETY: GetLastError reads the thread-local Win32 error code.
            return Err(unsafe { GetLastError() });
        }
        let _ev_guard = EventGuard(ev);
        // SAFETY: OVERLAPPED is a plain C struct safe to zero-initialize; hEvent is owned by _ev_guard.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = ev;
        let mut written = 0u32;
        // SAFETY: `self.0` is open with FILE_FLAG_OVERLAPPED; `data` and `ov` remain valid until I/O completes or is cancelled.
        let ok = unsafe { WriteFile(self.0, data.as_ptr(), data.len() as u32, &mut written, &mut ov) };
        if ok != 0 {
            // SAFETY: GetLastError reads the thread-local Win32 error code.
            if written as usize == data.len() { Ok(()) } else { Err(unsafe { GetLastError() }) }
        } else {
            // SAFETY: GetLastError reads the thread-local Win32 error code.
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(err);
            }
            let n = self.wait_overlapped(&mut ov, ev, timeout_ms)?;
            // SAFETY: GetLastError reads the thread-local Win32 error code.
            if n == data.len() { Ok(()) } else { Err(unsafe { GetLastError() }) }
        }
    }

    fn read_msg_timeout(&self, buf: &mut [u8], timeout_ms: u32) -> Result<usize, u32> {
        // SAFETY: Creating a local unnamed manual-reset event owned by EventGuard.
        let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
        if ev.is_null() {
            // SAFETY: GetLastError reads the thread-local Win32 error code.
            return Err(unsafe { GetLastError() });
        }
        let _ev_guard = EventGuard(ev);
        // SAFETY: OVERLAPPED is a plain C struct safe to zero-initialize; hEvent is owned by _ev_guard.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = ev;
        let mut read = 0u32;
        // SAFETY: `self.0` is open with FILE_FLAG_OVERLAPPED; `buf` and `ov` remain valid until I/O completes or is cancelled.
        let ok = unsafe { ReadFile(self.0, buf.as_mut_ptr(), buf.len() as u32, &mut read, &mut ov) };
        if ok != 0 {
            // SAFETY: GetLastError reads the thread-local Win32 error code.
            if read > 0 { Ok(read as usize) } else { Err(unsafe { GetLastError() }) }
        } else {
            // SAFETY: GetLastError reads the thread-local Win32 error code.
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(err);
            }
            let n = self.wait_overlapped(&mut ov, ev, timeout_ms)?;
            // SAFETY: GetLastError reads the thread-local Win32 error code.
            if n > 0 { Ok(n) } else { Err(unsafe { GetLastError() }) }
        }
    }

    fn read_msg(&self, buf: &mut [u8]) -> Result<usize, u32> {
        let mut read = 0u32;
        // SAFETY: `self.0` is a valid non-overlapped event pipe handle and `buf` is valid for `buf.len()` bytes.
        let ok = unsafe { ReadFile(self.0, buf.as_mut_ptr(), buf.len() as u32, &mut read, null_mut()) };
        if ok != 0 && read > 0 {
            Ok(read as usize)
        } else {
            // SAFETY: GetLastError reads the thread-local Win32 error code.
            Err(unsafe { GetLastError() })
        }
    }
}

impl Drop for PipeHandle {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
            // SAFETY: PipeHandle uniquely owns `self.0` and closes it once on Drop.
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn try_start_service() -> Result<(), String> {
    let svc_name = wide(SERVICE_NAME);
    // SAFETY: `svc_name` is a valid NUL-terminated UTF-16 string; SCM and service handles are
    // checked for null and closed on every exit path; `SERVICE_STATUS` is POD and zero-initialized.
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            let err = GetLastError();
            return Err(format!("Failed to open Service Control Manager (Win32 error {err})."));
        }
        let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_START | SERVICE_QUERY_STATUS);
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            return if err == ERROR_SERVICE_DOES_NOT_EXIST {
                Err("ProxyVaneSvc service is not installed. Run the installer as Administrator.".into())
            } else if err == ERROR_ACCESS_DENIED {
                Err("Access denied opening ProxyVaneSvc service (Win32 error 5).".into())
            } else {
                Err(format!("Failed to open ProxyVaneSvc service (Win32 error {err})."))
            };
        }
        let started = StartServiceW(svc, 0, null());
        let start_err = if started == 0 { GetLastError() } else { 0 };
        // ERROR_SERVICE_ALREADY_RUNNING (1056) is fine; continue waiting/checking status.
        if started == 0 && start_err != 1056 {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return Err(format!(
                "Failed to start ProxyVaneSvc service (Win32 error {start_err})."
            ));
        }
        let mut st: SERVICE_STATUS = std::mem::zeroed();
        let mut running = false;
        for _ in 0..50 {
            if QueryServiceStatus(svc, &mut st) == 0 {
                let err = GetLastError();
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                return Err(format!(
                    "Failed to query ProxyVaneSvc status (Win32 error {err})."
                ));
            }
            if st.dwCurrentState == SERVICE_RUNNING {
                running = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if running {
            Ok(())
        } else {
            Err("Timed out waiting for ProxyVaneSvc service to reach RUNNING state.".into())
        }
    }
}

/// Pure identity check matching `PbIpcServerIsOurs` in Windows/api/pb_ipc.h.
/// Both PIPE_CTL and PIPE_EVT must prove they are served by SCM's active ProxyVaneSvc PID.
pub(crate) fn verify_service_identity(
    pipe_name: &str,
    pipe_pid: Option<u32>,
    service_pid: Option<u32>,
    service_active: bool,
) -> Result<(), String> {
    if !service_active {
        return Err(format!(
            "Refusing {pipe_name}: {SERVICE_NAME} service is not active in SCM."
        ));
    }
    let Some(svc_pid) = service_pid.filter(|&pid| pid != 0) else {
        return Err(format!(
            "Refusing {pipe_name}: {SERVICE_NAME} reported no valid service PID."
        ));
    };
    let Some(srv_pid) = pipe_pid.filter(|&pid| pid != 0) else {
        return Err(format!(
            "Refusing {pipe_name}: could not determine named pipe server PID."
        ));
    };
    if srv_pid != svc_pid {
        return Err(format!(
            "Refusing {pipe_name}: server PID {srv_pid} does not match {SERVICE_NAME} PID {svc_pid}."
        ));
    }
    Ok(())
}

/// Verifies both control and event pipes belong to the exact same RUNNING ProxyVaneSvc PID.
pub(crate) fn verify_pipe_pair_identity(
    ctl_pid: Option<u32>,
    evt_pid: Option<u32>,
    service_pid: Option<u32>,
    service_running: bool,
) -> Result<(), String> {
    verify_service_identity(PIPE_CTL, ctl_pid, service_pid, service_running)?;
    verify_service_identity(PIPE_EVT, evt_pid, service_pid, service_running)?;
    if ctl_pid != evt_pid {
        return Err(format!(
            "Refusing pipe pair: {PIPE_CTL} PID ({ctl_pid:?}) does not match {PIPE_EVT} PID ({evt_pid:?})."
        ));
    }
    Ok(())
}

fn query_service_process_info() -> Result<(u32, bool), String> {
    let svc_name = wide(SERVICE_NAME);
    // SAFETY: `svc_name` is a NUL-terminated UTF-16 string; `ssp` is a POD struct sized with
    // `size_of::<SERVICE_STATUS_PROCESS>()`; SCM and service handles are always closed before return.
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            let err = GetLastError();
            return Err(format!("Failed to open Service Control Manager (Win32 error {err})."));
        }
        let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            return Err(format!(
                "Failed to open {SERVICE_NAME} for identity check (Win32 error {err})."
            ));
        }
        let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
        let mut needed = 0u32;
        let ok = QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            &mut ssp as *mut _ as *mut u8,
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        );
        let err = if ok == 0 { GetLastError() } else { 0 };
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if ok == 0 {
            return Err(format!(
                "QueryServiceStatusEx failed for {SERVICE_NAME} (Win32 error {err})."
            ));
        }
        // Only trust a fully RUNNING service instance (reject START_PENDING/STOPPING/etc.).
        let active = ssp.dwCurrentState == SERVICE_RUNNING;
        Ok((ssp.dwProcessId, active))
    }
}

fn pipe_server_pid(handle: HANDLE) -> Option<u32> {
    let mut pipe_pid = 0u32;
    // SAFETY: `handle` is an open named pipe handle owned by the caller's PipeHandle and `pipe_pid` is writable.
    let ok = unsafe { GetNamedPipeServerProcessId(handle, &mut pipe_pid) } != 0;
    if ok { Some(pipe_pid) } else { None }
}

fn verify_pipe_handle(pipe_name: &str, handle: HANDLE) -> Result<u32, String> {
    let pipe_pid = pipe_server_pid(handle);
    let (svc_pid, svc_active) = query_service_process_info()?;
    verify_service_identity(pipe_name, pipe_pid, Some(svc_pid), svc_active)?;
    Ok(svc_pid)
}

fn open_pipe(name: &str, access: u32, overlapped: bool) -> Result<PipeHandle, u32> {
    let wname = wide(name);
    let mut last_err = 0u32;
    let flags = SECURITY_SQOS_PRESENT
        | SECURITY_IDENTIFICATION
        | if overlapped { FILE_FLAG_OVERLAPPED } else { 0 };
    for _ in 0..20 {
        // SAFETY: `wname` is NUL-terminated UTF-16 and `flags` are valid CreateFileW attributes.
        let h = unsafe {
            CreateFileW(
                wname.as_ptr(),
                access,
                0,
                null(),
                OPEN_EXISTING,
                flags,
                null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE {
            let mode = PIPE_READMODE_MESSAGE;
            // SAFETY: `h` is a valid named pipe handle returned by CreateFileW.
            unsafe { SetNamedPipeHandleState(h, &mode, null(), null()) };
            return Ok(PipeHandle(h));
        }
        // SAFETY: GetLastError reads the thread-local Win32 error code from CreateFileW.
        last_err = unsafe { GetLastError() };
        if last_err != ERROR_PIPE_BUSY {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(last_err)
}

struct PbWriter(Vec<u8>);
impl PbWriter {
    fn new() -> Self {
        Self(Vec::with_capacity(256))
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn str_opt(&mut self, s: Option<&str>) {
        match s {
            None => self.u32(PB_NULL_STR),
            Some(v) => {
                let b = v.as_bytes();
                self.u32(b.len() as u32);
                self.0.extend_from_slice(b);
            }
        }
    }
}

struct PbReader<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> PbReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn u32(&mut self) -> Option<u32> {
        if self.pos + 4 > self.buf.len() {
            return None;
        }
        let b = [
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ];
        self.pos += 4;
        Some(u32::from_le_bytes(b))
    }
    fn str(&mut self) -> Option<String> {
        let len = self.u32()?;
        if len == PB_NULL_STR {
            return Some(String::new());
        }
        let n = len as usize;
        if self.pos + n > self.buf.len() {
            return None;
        }
        let s = String::from_utf8_lossy(&self.buf[self.pos..self.pos + n]).to_string();
        self.pos += n;
        Some(s)
    }
}

fn parse_hello_response(rsp: &[u8]) -> Result<(u32, u32), String> {
    let mut reader = PbReader::new(rsp);
    let version = reader.u32().ok_or("Truncated HELLO response")?;
    if reader.u32() != Some(1) {
        return Err("Update ProxyVaneSvc and its DLL for transactional rules".into());
    }
    // Old v6 services end after the transaction flag. New services append capabilities;
    // any future capability bits can be ignored without changing protocol v6.
    let capabilities = match rsp.len() {
        8 => 0,
        n if n >= 12 => reader.u32().ok_or("Truncated HELLO capabilities")?,
        _ => return Err("Malformed extended HELLO response".into()),
    };
    Ok((version, capabilities))
}

#[derive(Debug, PartialEq, Eq)]
struct StartReply {
    started: bool,
    stage: Option<u32>,
    code: Option<u32>,
}

fn parse_start_response(rsp: &[u8], extended: bool) -> Result<StartReply, String> {
    let mut reader = PbReader::new(rsp);
    let started = reader.u32().ok_or("Truncated START response")? != 0;
    if !extended {
        return Ok(StartReply { started, stage: None, code: None });
    }
    let stage = reader.u32().ok_or("Truncated START_EX stage")?;
    let code = reader.u32().ok_or("Truncated START_EX error code")?;
    Ok(StartReply { started, stage: Some(stage), code: Some(code) })
}

fn start_operation(capabilities: u32) -> u32 {
    if capabilities & PB_HELLO_CAP_START_ERROR != 0 { PBOP_START_EX } else { PBOP_START }
}

fn describe_start_failure(stage: Option<u32>, code: Option<u32>) -> (String, Option<String>, Option<u32>) {
    let Some(stage) = stage else {
        return (
            "ProxyVaneSvc failed to start WinDivert engine. Check Activity Logs and driver installation.".into(),
            None,
            None,
        );
    };
    let stage_name = match stage {
        1 => "already-running",
        2 => "tcp-relay-thread",
        3 => "cleanup-thread",
        4 => "udp-relay",
        5 => "windivert-open",
        6 => "packet-thread",
        7 => "faulted",
        _ => "unknown",
    };
    let code = code.filter(|&value| value != 0);
    let base = match (stage, code) {
        (5, Some(1450)) => "WinDivert could not start (ERROR_NO_SYSTEM_RESOURCES). Check Activity Logs for the SCM driver path, whitelist WinDivert64.sys in your antivirus/EDR (e.g. after switching install directory to ProxyVane), and verify Windows Memory Integrity / HVCI",
        (5, _) => "Failed to open the WinDivert driver",
        (1, _) => "Engine start was rejected because the engine is already running",
        (2, _) => "Failed to create the TCP relay thread",
        (3, _) => "Failed to create the cleanup thread",
        (4, _) => "Failed to start the UDP relay",
        (6, _) => "Failed to create the packet processor thread",
        (7, _) => "Engine is faulted after an incomplete stop/rollback; restart ProxyVaneSvc to recover",
        _ => "ProxyVane engine startup failed at an unknown stage",
    };
    let message = match code {
        Some(code) => format!("{base} (stage: {stage_name}, Win32/WSA error {code})."),
        None => format!("{base} (stage: {stage_name}; Win32/WSA error code unavailable)."),
    };
    (message, Some(stage_name.into()), code)
}

pub struct WindowsIpc {
    ctl: Arc<Mutex<Option<PipeHandle>>>,
    applied: Mutex<WindowsAppliedState>,
    started: std::sync::atomic::AtomicBool,
    capabilities: AtomicU32,
    generation: Arc<AtomicU64>,
    state: Arc<Mutex<EngineStateInfo>>,
    on_conn: Arc<dyn Fn(ConnectionLog) + Send + Sync>,
    on_log: Arc<dyn Fn(ActivityLog) + Send + Sync>,
    on_status: Arc<dyn Fn(EngineStateInfo) + Send + Sync>,
    log_seq: Arc<AtomicU64>,
    conn_seq: Arc<AtomicU64>,
}

impl WindowsIpc {
    fn emit_log(
        on_log: &Arc<dyn Fn(ActivityLog) + Send + Sync>,
        log_seq: &Arc<AtomicU64>,
        level: &str,
        message: impl Into<String>,
    ) {
        let ts = Local::now().format("%H:%M:%S").to_string();
        let id = log_seq.fetch_add(1, Ordering::Relaxed);
        on_log(ActivityLog {
            id,
            timestamp: ts,
            level: level.to_string(),
            message: message.into(),
        });
    }

    fn set_state(&self, next: EngineStateInfo) -> EngineStateInfo {
        if let Ok(mut g) = self.state.lock() {
            *g = next.clone();
        }
        (self.on_status)(next.clone());
        next
    }

    pub fn connect(
        on_conn: Arc<dyn Fn(ConnectionLog) + Send + Sync>,
        on_log: Arc<dyn Fn(ActivityLog) + Send + Sync>,
        on_status: Arc<dyn Fn(EngineStateInfo) + Send + Sync>,
    ) -> Self {
        let ipc = Self {
            ctl: Arc::new(Mutex::new(None)),
            started: std::sync::atomic::AtomicBool::new(false),
            capabilities: AtomicU32::new(0),
            generation: Arc::new(AtomicU64::new(0)),
            applied: Mutex::new(WindowsAppliedState::default()),
            state: Arc::new(Mutex::new(EngineStateInfo::disconnected(
                "Connecting to ProxyVaneSvc...",
            ))),
            on_conn,
            on_log,
            on_status,
            log_seq: Arc::new(AtomicU64::new(1)),
            conn_seq: Arc::new(AtomicU64::new(1)),
        };

        if let Err(err) = ipc.establish_connection() {
            Self::emit_log(&ipc.on_log, &ipc.log_seq, "ERROR", err.clone());
            ipc.set_state(EngineStateInfo::disconnected(err));
        }

        ipc
    }

    fn establish_connection(&self) -> Result<EngineStateInfo, String> {
        self.capabilities.store(0, Ordering::SeqCst);
        let mut ctl_res = open_pipe(PIPE_CTL, GENERIC_READ | GENERIC_WRITE, true);
        if ctl_res.as_ref().err().copied() == Some(ERROR_FILE_NOT_FOUND) {
            try_start_service()?;
            ctl_res = open_pipe(PIPE_CTL, GENERIC_READ | GENERIC_WRITE, true);
        }

        let ctl_pipe = ctl_res.map_err(|err| {
            let reason = if err == ERROR_ACCESS_DENIED {
                "Access denied opening ProxyVaneSvc pipe. Re-sign in or run the installer as administrator."
            } else if err == ERROR_FILE_NOT_FOUND {
                "ProxyVaneSvc service is not running or not installed."
            } else if err == ERROR_PIPE_BUSY {
                "ProxyVaneSvc is busy (another ProxyVane window may already be open)."
            } else {
                "Failed to connect to ProxyVaneSvc."
            };
            format!("{reason} (Win32 error {err})")
        })?;

        // Verify control pipe server PID matches SCM's RUNNING ProxyVaneSvc BEFORE opening event pipe or sending HELLO/config.
        let ctl_svc_pid = verify_pipe_handle(PIPE_CTL, ctl_pipe.0)?;

        // CRITICAL: pb_service.c waits for PIPE_EVT to connect BEFORE entering ServeClient() to read PBOP_HELLO.
        let evt_pipe = open_pipe(PIPE_EVT, GENERIC_READ, false).map_err(|err| {
            format!("Failed to open ProxyVaneEvt pipe (Win32 error {err}).")
        })?;

        // Verify event pipe server PID matches the SAME RUNNING ProxyVaneSvc instance as control pipe.
        let evt_svc_pid = verify_pipe_handle(PIPE_EVT, evt_pipe.0)?;
        verify_pipe_pair_identity(
            pipe_server_pid(ctl_pipe.0),
            pipe_server_pid(evt_pipe.0),
            Some(evt_svc_pid),
            ctl_svc_pid == evt_svc_pid,
        )?;
        crate::e2e_startup("ipc_identity", "result=ok");

        let generation = self.generation.clone();
        let session = generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.started.store(false, Ordering::SeqCst);
        {
            let mut g = self
                .ctl
                .lock()
                .map_err(|_| "IPC pipe lock poisoned".to_string())?;
            *g = Some(ctl_pipe);
        }
        if let Ok(mut app) = self.applied.lock() {
            *app = WindowsAppliedState::default();
        }

        let mut hello = PbWriter::new();
        hello.u32(PBOP_HELLO);
        hello.u32(1);
        let proto_res = self
            .exchange(&hello.0)
            .and_then(|rsp| parse_hello_response(&rsp));

        match proto_res {
            Ok((v, capabilities)) if v == PB_PROTO_VERSION => {
                self.capabilities.store(capabilities, Ordering::SeqCst);
                crate::e2e_startup("ipc_hello", "result=ok");
            }
            Ok((v, _)) => {
                if let Ok(mut g) = self.ctl.lock() {
                    *g = None;
                }
                return Err(format!(
                    "ProxyVaneSvc protocol mismatch (expected v{PB_PROTO_VERSION}, got v{v})."
                ));
            }
            Err(e) => {
                if let Ok(mut g) = self.ctl.lock() {
                    *g = None;
                }
                return Err(format!("ProxyVaneSvc handshake failed: {e}"));
            }
        }

        Self::emit_log(
            &self.on_log,
            &self.log_seq,
            "INFO",
            "Connected to ProxyVaneSvc (protocol v6).",
        );

        let ctl_clone = Arc::clone(&self.ctl);
        let state_clone = Arc::clone(&self.state);
        let on_conn = Arc::clone(&self.on_conn);
        let on_log = Arc::clone(&self.on_log);
        let on_status = Arc::clone(&self.on_status);
        let log_seq = Arc::clone(&self.log_seq);
        let conn_seq = Arc::clone(&self.conn_seq);

        thread::spawn(move || {
            let mut buf = vec![0u8; PB_MSG_MAX];
            while let Ok(n) = evt_pipe.read_msg(&mut buf) {
                if n < 4 {
                    continue;
                }
                let mut r = PbReader::new(&buf[..n]);
                let ts = Local::now().format("%H:%M:%S").to_string();
                match r.u32() {
                    Some(PBEVT_LOG) => {
                        if let Some(msg) = r.str() {
                            let upper = msg.to_uppercase();
                            let level = if upper.contains("ERROR") || upper.contains("FAIL") {
                                "ERROR"
                            } else if upper.contains("WARN") {
                                "WARN"
                            } else {
                                "INFO"
                            };
                            let id = log_seq.fetch_add(1, Ordering::Relaxed);
                            on_log(ActivityLog {
                                id,
                                timestamp: ts,
                                level: level.into(),
                                message: msg,
                            });
                        }
                    }
                    Some(PBEVT_CONN) => {
                        let (Some(proc_name), Some(_pid), Some(ip), Some(port), Some(info)) =
                            (r.str(), r.u32(), r.str(), r.u32(), r.str())
                        else {
                            continue;
                        };
                        let upper = info.to_uppercase();
                        let proto = if upper.contains("UDP") { "UDP" } else { "TCP" };
                        let route_kind = if upper.contains("BLOCK") {
                            "block"
                        } else if upper.starts_with("DIRECT") {
                            "direct"
                        } else {
                            "proxy"
                        };
                        let id = conn_seq.fetch_add(1, Ordering::Relaxed);
                        on_conn(ConnectionLog {
                            id,
                            timestamp: ts,
                            protocol: proto.into(),
                            process: proc_name,
                            destination: ip,
                            port: port.to_string(),
                            route_kind: route_kind.into(),
                            route_label: info,
                            matched_rule_id: None,
                            matched_rule_name: None,
                        });
                    }
                    _ => {}
                }
            }

            let mut lost = false;
            if let Ok(mut g) = ctl_clone.lock() {
                if generation.load(Ordering::SeqCst) != session { return; }
                if g.is_some() {
                    *g = None;
                    lost = true;
                }
            }
            if lost {
                let msg = "Lost connection to ProxyVaneSvc.".to_string();
                let next = EngineStateInfo::disconnected(msg.clone());
                if let Ok(mut sg) = state_clone.lock() {
                    *sg = next.clone();
                }
                Self::emit_log(&on_log, &log_seq, "ERROR", msg);
                on_status(next);
            }
        });

        let st = EngineStateInfo::stopped(true, None);
        self.set_state(st.clone());
        Ok(st)
    }

    fn exchange(&self, req: &[u8]) -> Result<Vec<u8>, String> {
        let mut guard = self
            .ctl
            .lock()
            .map_err(|_| "IPC pipe lock poisoned".to_string())?;
        let Some(pipe) = guard.as_ref() else {
            return Err("Not connected to ProxyVaneSvc.".into());
        };
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_millis(PB_CTL_IO_TIMEOUT_MS as u64);
        if let Err(err) = pipe.write_msg_timeout(req, PB_CTL_IO_TIMEOUT_MS) {
            *guard = None;
            let msg = if err == WAIT_TIMEOUT {
                format!("Timed out writing to ProxyVaneSvc pipe after {PB_CTL_IO_TIMEOUT_MS}ms.")
            } else {
                format!("Failed to write to ProxyVaneSvc pipe (Win32 error {err}).")
            };
            drop(guard);
            self.set_state(EngineStateInfo::disconnected(msg.clone()));
            return Err(msg);
        }
        let remaining_ms = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_millis()
            .min(u32::MAX as u128) as u32;
        if remaining_ms == 0 {
            *guard = None;
            let msg = format!(
                "Timed out waiting for ProxyVaneSvc pipe reply after {PB_CTL_IO_TIMEOUT_MS}ms."
            );
            drop(guard);
            self.set_state(EngineStateInfo::disconnected(msg.clone()));
            return Err(msg);
        }
        let mut rsp = vec![0u8; PB_MSG_MAX];
        match pipe.read_msg_timeout(&mut rsp, remaining_ms) {
            Ok(n) if n >= 4 => {
                rsp.truncate(n);
                Ok(rsp)
            }
            Ok(n) => {
                *guard = None;
                let msg = format!("Truncated response ({n} bytes) from ProxyVaneSvc.");
                drop(guard);
                self.set_state(EngineStateInfo::disconnected(msg.clone()));
                Err(msg)
            }
            Err(err) => {
                *guard = None;
                let msg = if err == WAIT_TIMEOUT {
                    format!("Timed out waiting for ProxyVaneSvc pipe reply after {PB_CTL_IO_TIMEOUT_MS}ms.")
                } else {
                    format!("Failed to read from ProxyVaneSvc pipe (Win32 error {err}).")
                };
                drop(guard);
                self.set_state(EngineStateInfo::disconnected(msg.clone()));
                Err(msg)
            }
        }
    }

    fn exchange_u32(&self, req: &[u8]) -> Result<u32, String> {
        let rsp = self.exchange(req)?;
        PbReader::new(&rsp)
            .u32()
            .ok_or_else(|| "Malformed u32 response from ProxyVaneSvc.".into())
    }
}

impl WindowsPipeTransport for WindowsIpc {
    fn add_proxy(
        &self,
        ptype: u32,
        host: &str,
        port: u16,
        user: Option<&str>,
        pass: Option<&str>,
        send_domain: bool,
    ) -> Result<u32, String> {
        let mut w = PbWriter::new();
        w.u32(PBOP_ADD_PROXY);
        w.u32(ptype);
        w.str_opt(Some(host));
        w.u32(port as u32);
        w.str_opt(user);
        w.str_opt(pass);
        w.u32(if send_domain { 1 } else { 0 });
        self.exchange_u32(&w.0)
    }

    fn delete_proxy(&self, id: u32) -> Result<(), String> {
        let mut w = PbWriter::new();
        w.u32(PBOP_DELETE_PROXY);
        w.u32(id);
        let ret = self.exchange_u32(&w.0)?;
        if ret != 0 {
            Ok(())
        } else {
            Err(format!("Service refused deleting proxy {id}"))
        }
    }

    fn add_rule(
        &self,
        process_names: &str,
        hosts: &str,
        ports: &str,
        domains: &str,
        proto: u32,
        action: u32,
        proxy_cfg_id: u32,
        include_localhost: bool,
    ) -> Result<u32, String> {
        let mut w = PbWriter::new();
        w.u32(PBOP_ADD_RULE);
        w.str_opt(Some(process_names));
        w.str_opt(Some(hosts));
        w.str_opt(Some(ports));
        w.str_opt(Some(domains));
        w.u32(proto);
        w.u32(action);
        w.u32(proxy_cfg_id);
        w.u32(if include_localhost { 1 } else { 0 });
        self.exchange_u32(&w.0)
    }

    fn disable_rule(&self, id: u32) -> Result<(), String> {
        let mut w = PbWriter::new();
        w.u32(PBOP_DISABLE_RULE);
        w.u32(id);
        let ret = self.exchange_u32(&w.0)?;
        if ret != 0 {
            Ok(())
        } else {
            Err(format!("Service refused disabling rule {id}"))
        }
    }

    fn rule_transaction(&self, mode: u32) -> Result<(), String> {
        let mut w = PbWriter::new();
        w.u32(PBOP_RULE_TRANSACTION);
        w.u32(mode);
        if self.exchange_u32(&w.0)? == 0 { return Err(format!("Rule transaction {mode} rejected")); }
        Ok(())
    }

    fn set_traffic_logging(&self, enabled: bool) -> Result<(), String> {
        let mut w = PbWriter::new();
        w.u32(PBOP_SET_TRAFFIC_LOG);
        w.u32(if enabled { 1 } else { 0 });
        self.exchange(&w.0).map(|_| ())
    }
}

impl EngineBackend for WindowsIpc {
    fn platform_name(&self) -> &'static str {
        "Windows"
    }

    fn status(&self) -> EngineStateInfo {
        self.state
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| EngineStateInfo::failed(false, "Engine state lock poisoned"))
    }

    fn is_connected(&self) -> bool {
        self.ctl.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    fn reconnect(&self) -> Result<EngineStateInfo, String> {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.started.store(false, Ordering::SeqCst);
        if let Ok(mut g) = self.ctl.lock() {
            *g = None;
        }
        match self.establish_connection() {
            Ok(st) => Ok(st),
            Err(err) => {
                Self::emit_log(&self.on_log, &self.log_seq, "ERROR", err.clone());
                self.set_state(EngineStateInfo::disconnected(err.clone()));
                Err(err)
            }
        }
    }

    fn start(&self) -> Result<EngineStateInfo, String> {
        if !self.is_connected() {
            let err = self
                .status()
                .error
                .unwrap_or_else(|| "Not connected to ProxyVaneSvc.".into());
            return Err(err);
        }
        if self.started.load(Ordering::SeqCst) { return self.set_enabled(true); }
        self.set_state(EngineStateInfo::starting());
        let capabilities = self.capabilities.load(Ordering::SeqCst);
        let extended = capabilities & PB_HELLO_CAP_START_ERROR != 0;
        let mut w = PbWriter::new();
        w.u32(start_operation(capabilities));
        match self.exchange(&w.0).and_then(|rsp| parse_start_response(&rsp, extended)) {
            Ok(StartReply { started: true, .. }) => {
                self.started.store(true, Ordering::SeqCst);
                let mut ew = PbWriter::new();
                ew.u32(PBOP_SET_ENABLED);
                ew.u32(1);
                if let Err(e) = self.exchange(&ew.0) {
                    let st = EngineStateInfo::failed(self.is_connected(), e.clone());
                    self.set_state(st);
                    return Err(e);
                }
                Self::emit_log(
                    &self.on_log,
                    &self.log_seq,
                    "INFO",
                    "ProxyVane WinDivert engine started.",
                );
                Ok(self.set_state(EngineStateInfo::running()))
            }
            Ok(reply) => {
                let (msg, stage, code) = describe_start_failure(reply.stage, reply.code);
                Self::emit_log(&self.on_log, &self.log_seq, "ERROR", msg.clone());
                self.set_state(EngineStateInfo::failed_with_diagnostics(
                    self.is_connected(),
                    msg.clone(),
                    stage,
                    code,
                ));
                Err(msg)
            }
            Err(err) => {
                Self::emit_log(&self.on_log, &self.log_seq, "ERROR", err.clone());
                let next = if self.is_connected() {
                    EngineStateInfo::failed(true, err.clone())
                } else {
                    EngineStateInfo::disconnected(err.clone())
                };
                self.set_state(next);
                Err(err)
            }
        }
    }

    fn stop(&self) -> Result<EngineStateInfo, String> {
        if !self.is_connected() {
            return Err("Not connected to ProxyVaneSvc.".into());
        }
        let mut w = PbWriter::new();
        w.u32(PBOP_STOP);
        match self.exchange_u32(&w.0) {
            Ok(0) => return Err("Service rejected engine stop".into()),
            Ok(_) => {
                self.started.store(false, Ordering::SeqCst);
                Self::emit_log(
                    &self.on_log,
                    &self.log_seq,
                    "INFO",
                    "ProxyVane WinDivert engine stopped.",
                );
                Ok(self.set_state(EngineStateInfo::stopped(true, None)))
            }
            Err(err) => {
                let next = if self.is_connected() {
                    EngineStateInfo::failed(true, err.clone())
                } else {
                    EngineStateInfo::disconnected(err.clone())
                };
                self.set_state(next);
                Err(err)
            }
        }
    }

    fn set_enabled(&self, enabled: bool) -> Result<EngineStateInfo, String> {
        if !self.is_connected() {
            return Err("Not connected to ProxyVaneSvc.".into());
        }
        if enabled && !self.started.load(Ordering::SeqCst) {
            return self.start();
        }
        let mut w = PbWriter::new();
        w.u32(PBOP_SET_ENABLED);
        w.u32(if enabled { 1 } else { 0 });
        match self.exchange(&w.0) {
            Ok(_) => {
                let st = if enabled {
                    EngineStateInfo::running()
                } else {
                    EngineStateInfo::stopped(true, None)
                };
                Ok(self.set_state(st))
            }
            Err(err) => {
                let next = if self.is_connected() {
                    EngineStateInfo::failed(true, err.clone())
                } else {
                    EngineStateInfo::disconnected(err.clone())
                };
                self.set_state(next);
                Err(err)
            }
        }
    }

    fn supports_boot(&self) -> bool {
        false
    }

    fn set_boot(&self, _enabled: bool, _active_profile: Option<&ProfileSnapshot>) -> Result<(), String> {
        Err("Launch at startup is not yet implemented on Windows.".into())
    }

    fn persist_daemon_profile(&self, _snap: &ProfileSnapshot, _start_at_boot: bool) -> Result<(), String> {
        Ok(())
    }

    fn load_daemon_boot_state(&self) -> Result<Option<(String, bool)>, String> {
        Ok(None)
    }

    fn sync_config(&self, payload: &SyncPayload) -> Result<(), String> {
        if !self.is_connected() {
            let err = self
                .status()
                .error
                .unwrap_or_else(|| "Not connected to ProxyVaneSvc.".into());
            return Err(err);
        }
        let current = self
            .applied
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let next = apply_windows_atomic(self, payload, &current)?;
        if !self.is_connected() { return Err("Disconnected during proxy cleanup".into()); }
        if let Ok(mut g) = self.applied.lock() {
            *g = next;
        }
        Ok(())
    }

    fn clear_connections(&self) -> Result<(), String> {
        if !self.is_connected() {
            return Ok(());
        }
        let mut w = PbWriter::new();
        w.u32(PBOP_CLEAR_CONN_LOGS);
        self.exchange(&w.0).map(|_| ())
    }

    fn list_running_apps(&self) -> Vec<RunningApp> {
        list_running_apps_windows()
    }
}

pub fn list_running_apps_windows() -> Vec<RunningApp> {
    let mut apps = Vec::new();
    let mut seen = std::collections::HashSet::new();
    // SAFETY: `CreateToolhelp32Snapshot` handle is checked against `INVALID_HANDLE_VALUE` and closed
    // before returning; `PROCESSENTRY32W` is a POD Win32 struct with `dwSize` set to its exact byte size.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return apps;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                if !name.is_empty() && seen.insert(name.to_lowercase()) {
                    apps.push(RunningApp {
                        name: name.clone(),
                        process: name,
                        pid: entry.th32ProcessID,
                    });
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    apps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_identity_accepts_matching_active_service() {
        assert!(verify_service_identity(PIPE_CTL, Some(4242), Some(4242), true).is_ok());
        assert!(verify_service_identity(PIPE_EVT, Some(4242), Some(4242), true).is_ok());
    }

    #[test]
    fn service_identity_rejects_mismatch_inactive_or_missing_pids() {
        let mismatch = verify_service_identity(PIPE_CTL, Some(9999), Some(4242), true).unwrap_err();
        assert!(mismatch.contains("does not match"));
        assert!(verify_service_identity(PIPE_EVT, Some(9999), Some(4242), true).is_err());
        assert!(verify_service_identity(PIPE_CTL, Some(4242), Some(4242), false).is_err());
        assert!(verify_service_identity(PIPE_CTL, None, Some(4242), true).is_err());
        assert!(verify_service_identity(PIPE_EVT, Some(0), Some(4242), true).is_err());
        assert!(verify_service_identity(PIPE_CTL, Some(4242), Some(0), true).is_err());
        assert!(verify_service_identity(PIPE_CTL, Some(4242), None, true).is_err());
        assert!(verify_pipe_pair_identity(Some(4242), Some(4242), Some(4242), true).is_ok());
        assert!(verify_pipe_pair_identity(Some(4242), Some(4243), Some(4242), true).is_err());
        assert!(verify_pipe_pair_identity(Some(4242), Some(4242), Some(4242), false).is_err());
    }

    fn u32s(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|value| value.to_le_bytes()).collect()
    }

    #[test]
    fn hello_capability_is_optional_for_bidirectional_v6_compatibility() {
        // New client -> old service: two fields means no START_EX capability, so START is used.
        assert_eq!(parse_hello_response(&u32s(&[6, 1])).unwrap(), (6, 0));
        assert_eq!(start_operation(0), PBOP_START);
        // Old client -> new service is covered by test_service.c: legacy HELLO remains four bytes.
        assert_eq!(
            parse_hello_response(&u32s(&[6, 1, PB_HELLO_CAP_START_ERROR])).unwrap(),
            (6, PB_HELLO_CAP_START_ERROR)
        );
        assert!(parse_hello_response(&u32s(&[6, 1, 0x8000_0000])).is_ok());
        assert_eq!(start_operation(PB_HELLO_CAP_START_ERROR), PBOP_START_EX);
        assert_eq!(start_operation(0x8000_0000), PBOP_START);
        assert!(parse_hello_response(&[6, 0, 0, 0, 1, 0, 0, 0, 1]).is_err());
    }

    #[test]
    fn start_response_preserves_stage_and_real_error_code() {
        assert_eq!(
            parse_start_response(&u32s(&[0]), false).unwrap(),
            StartReply { started: false, stage: None, code: None }
        );
        let reply = parse_start_response(&u32s(&[0, 5, 1450]), true).unwrap();
        assert_eq!(reply, StartReply { started: false, stage: Some(5), code: Some(1450) });
        let (message, stage, code) = describe_start_failure(reply.stage, reply.code);
        assert_eq!(stage.as_deref(), Some("windivert-open"));
        assert_eq!(code, Some(1450));
        assert!(message.contains("1450") && message.contains("ERROR_NO_SYSTEM_RESOURCES"));
        assert!(parse_start_response(&u32s(&[0, 5]), true).is_err());
    }

    #[test]
    fn non_driver_stages_are_not_mislabeled_and_unknown_code_is_not_fabricated() {
        for stage in 1..=6 {
            let (message, name, code) = describe_start_failure(Some(stage), Some(0));
            assert_eq!(code, None);
            assert!(name.is_some());
            assert!(message.contains("unavailable"));
            assert_eq!(message.contains("WinDivert"), stage == 5);
        }
        let (legacy, stage, code) = describe_start_failure(None, None);
        assert!(legacy.contains("Check Activity Logs"));
        assert_eq!(stage, None);
        assert_eq!(code, None);
    }
}
