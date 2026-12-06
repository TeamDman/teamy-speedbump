use super::incident_record::IncidentRecord;
use super::incident_record::IncidentStatus;
use super::incident_record::IncidentStoreV1;
use super::notifications::dispatch_toast_to_active_user_session;
use super::process_control::inspect_process;
use super::process_control::suspend_process_tree;
use super::process_control::terminate_process_tree;
use super::response_action::ResponseAction;
use super::speedbump_config_v1::SpeedbumpConfigV1;
use super::speedbump_timestamp::SpeedbumpTimestamp;
use eyre::Result;
use eyre::bail;
use std::collections::HashMap;
use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use std::time::Instant;
use teamy_cancellation::CancellationScope;

/// Run the Windows ETW `Microsoft-Windows-Kernel-File` tripwire monitor until `cancellation` triggers.
///
/// # Errors
/// Returns an error if ETW session startup fails (for example when not running elevated) or
/// on non-Windows platforms.
pub fn run_etw_monitor(
    config: &SpeedbumpConfigV1,
    incidents_path: PathBuf,
    cancellation: &CancellationScope,
) -> Result<()> {
    #[cfg(windows)]
    {
        run_etw_monitor_windows(config, incidents_path, cancellation)
    }
    #[cfg(not(windows))]
    {
        let _ = (config, incidents_path, cancellation);
        bail!("ETW kernel file monitoring is only supported on Windows")
    }
}

#[cfg(windows)]
const PID_DEBOUNCE_WINDOW: Duration = Duration::from_secs(5);

#[cfg(windows)]
struct MonitorRuntimeState {
    ramp_prefixes: Vec<String>,
    dos_device_map: Vec<(String, String)>,
    config: SpeedbumpConfigV1,
    incidents_path: PathBuf,
    self_pid: u32,
    recent_pids: Mutex<HashMap<u32, Instant>>,
}

#[cfg(windows)]
impl MonitorRuntimeState {
    fn resolve_dos_path(&self, raw: &str) -> String {
        let lower = raw.to_ascii_lowercase();
        for (nt_prefix, dos_drive) in &self.dos_device_map {
            if let Some(rest) = lower.strip_prefix(nt_prefix) {
                return format!("{dos_drive}{rest}");
            }
        }
        lower.replace('/', "\\")
    }

    fn matches_ramp(&self, dos_path_lower: &str) -> bool {
        self.ramp_prefixes
            .iter()
            .any(|prefix| dos_path_lower.starts_with(prefix))
    }

    fn handle_trigger(&self, pid: u32, dos_path: &str, operation: &str) {
        if pid == 0 || pid == 4 || pid == self.self_pid {
            return;
        }
        {
            let Ok(mut recent) = self.recent_pids.lock() else {
                return;
            };
            let now = Instant::now();
            if let Some(&last_seen) = recent.get(&pid)
                && now.duration_since(last_seen) < PID_DEBOUNCE_WINDOW
            {
                return;
            }
            recent.insert(pid, now);
        }

        let details = inspect_process(pid);
        if self.config.is_allowlisted(&details.name) {
            tracing::debug!(
                pid,
                process = %details.name,
                path = dos_path,
                "Allowlisted process touched speedbump ramp"
            );
            return;
        }

        let (status, affected_pids) = match self.config.response_action {
            ResponseAction::Suspend => match suspend_process_tree(pid) {
                Ok(pids) => (IncidentStatus::Suspended, pids),
                Err(err) => {
                    tracing::error!(pid, error = %err, "Failed to suspend runaway process tree");
                    (IncidentStatus::LoggedOnly, vec![pid])
                }
            },
            ResponseAction::Kill => match terminate_process_tree(pid) {
                Ok(pids) => (IncidentStatus::Killed, pids),
                Err(err) => {
                    tracing::error!(pid, error = %err, "Failed to terminate runaway process tree");
                    (IncidentStatus::LoggedOnly, vec![pid])
                }
            },
            ResponseAction::LogOnly => (IncidentStatus::LoggedOnly, vec![pid]),
        };

        tracing::error!(
            pid,
            parent_pid = ?details.parent_pid,
            process = %details.name,
            exe = ?details.exe_path,
            path = dos_path,
            operation,
            action = ?self.config.response_action,
            status = ?status,
            affected_count = affected_pids.len(),
            "SPEEDBUMP TRIPPED: runaway process intercepted"
        );

        let record = IncidentRecord {
            id: 0,
            timestamp: SpeedbumpTimestamp::now(),
            pid,
            affected_pids,
            parent_pid: details.parent_pid,
            process_name: details.name,
            process_exe: details.exe_path,
            triggered_path: dos_path.to_string(),
            operation: operation.to_string(),
            action_taken: self.config.response_action,
            status,
        };
        if let Ok(mut store) = IncidentStoreV1::load_or_default(&self.incidents_path) {
            let saved = store.push(record);
            if let Err(err) = store.save_single_incident(&self.incidents_path, saved) {
                tracing::error!(error = %err, "Failed to persist per-incident record");
            } else {
                dispatch_toast_to_active_user_session(saved, &self.incidents_path);
            }
        }
    }
}

#[cfg(windows)]
static ACTIVE_MONITOR: Mutex<Option<Arc<MonitorRuntimeState>>> = Mutex::new(None);

#[cfg(windows)]
fn build_dos_device_map() -> Vec<(String, String)> {
    use std::iter::once;
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
    use windows::core::PCWSTR;

    let mut pairs = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wide: Vec<u16> = std::ffi::OsStr::new(&drive)
            .encode_wide()
            .chain(once(0))
            .collect();
        let mut target = vec![0_u16; 512];
        // SAFETY: `wide` is null-terminated UTF-16 and `target` is a writable slice.
        let count = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut target)) };
        if count > 0 {
            let nul = target.iter().position(|&c| c == 0).unwrap_or(count as usize);
            let nt_name = String::from_utf16_lossy(&target[..nul]).to_ascii_lowercase();
            if !nt_name.is_empty() {
                pairs.push((nt_name, drive.to_ascii_lowercase()));
            }
        }
    }
    pairs
}

#[cfg(windows)]
fn extract_utf16_device_path(user_data: &[u8]) -> Option<String> {
    if user_data.len() < 16 {
        return None;
    }
    // Scan for `\Device\` in UTF-16LE (`\` = 0x005C, `D` = 0x0044, `e` = 0x0065, `v` = 0x0076).
    const NEEDLE: [u8; 16] = [
        b'\\', 0, b'D', 0, b'e', 0, b'v', 0, b'i', 0, b'c', 0, b'e', 0, b'\\', 0,
    ];
    let start = user_data
        .windows(NEEDLE.len())
        .position(|window| window == NEEDLE)?;
    let tail = &user_data[start..];
    let mut units = Vec::with_capacity(tail.len() / 2);
    for chunk in tail.chunks_exact(2) {
        let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    if units.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

#[cfg(windows)]
unsafe extern "system" fn etw_event_callback(
    record: *mut windows::Win32::System::Diagnostics::Etw::EVENT_RECORD,
) {
    use std::slice::from_raw_parts;

    if record.is_null() {
        return;
    }
    // SAFETY: ETW guarantees `record` is a valid `EVENT_RECORD` for the duration of the callback.
    let rec = unsafe { &*record };
    let event_id = rec.EventHeader.EventDescriptor.Id;
    // Microsoft-Windows-Kernel-File destructive user-initiated event IDs ONLY:
    // 26 = DeletePath, 27 = RenamePath, 28 = SetLinkPath, 35 = SetDelete.
    // IMPORTANT: Never match Event ID 11 (`NameDelete`) — that is the Windows kernel's
    // internal FILE_OBJECT filename-cache eviction event, which fires on arbitrary unrelated
    // threads/processes long after a file was touched!
    let operation = match event_id {
        26 => "DeletePath",
        27 => "RenamePath",
        28 => "SetLinkPath",
        35 => "SetDelete",
        _ => return,
    };

    if rec.UserData.is_null() || rec.UserDataLength == 0 {
        return;
    }
    // SAFETY: `UserData` is valid for `UserDataLength` bytes during the ETW callback.
    let bytes = unsafe { from_raw_parts(rec.UserData.cast::<u8>(), usize::from(rec.UserDataLength)) };
    let Some(nt_path) = extract_utf16_device_path(bytes) else {
        return;
    };

    let state = {
        let Ok(guard) = ACTIVE_MONITOR.lock() else {
            return;
        };
        guard.clone()
    };
    let Some(state) = state else {
        return;
    };

    let dos_path = state.resolve_dos_path(&nt_path);
    if state.matches_ramp(&dos_path) {
        state.handle_trigger(rec.EventHeader.ProcessId, &dos_path, operation);
    }
}

#[cfg(windows)]
fn run_etw_monitor_windows(
    config: &SpeedbumpConfigV1,
    incidents_path: PathBuf,
    cancellation: &CancellationScope,
) -> Result<()> {
    use std::iter::once;
    use std::os::windows::ffi::OsStrExt;
    use std::thread;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE;
    use windows::Win32::System::Diagnostics::Etw::CloseTrace;
    use windows::Win32::System::Diagnostics::Etw::ControlTraceW;
    use windows::Win32::System::Diagnostics::Etw::EVENT_CONTROL_CODE_ENABLE_PROVIDER;
    use windows::Win32::System::Diagnostics::Etw::EVENT_TRACE_CONTROL_STOP;
    use windows::Win32::System::Diagnostics::Etw::EVENT_TRACE_LOGFILEW;
    use windows::Win32::System::Diagnostics::Etw::EVENT_TRACE_PROPERTIES;
    use windows::Win32::System::Diagnostics::Etw::EVENT_TRACE_REAL_TIME_MODE;
    use windows::Win32::System::Diagnostics::Etw::EnableTraceEx2;
    use windows::Win32::System::Diagnostics::Etw::OpenTraceW;
    use windows::Win32::System::Diagnostics::Etw::PROCESS_TRACE_MODE_EVENT_RECORD;
    use windows::Win32::System::Diagnostics::Etw::PROCESS_TRACE_MODE_REAL_TIME;
    use windows::Win32::System::Diagnostics::Etw::ProcessTrace;
    use windows::Win32::System::Diagnostics::Etw::StartTraceW;
    use windows::Win32::System::Diagnostics::Etw::WNODE_FLAG_TRACED_GUID;
    use windows::core::GUID;
    use windows::core::PCWSTR;
    use windows::core::PWSTR;

    // Microsoft-Windows-Kernel-File provider GUID: {EDD08927-9CC4-4E65-B970-C2560FB5C289}
    const KERNEL_FILE_PROVIDER: GUID = GUID::from_u128(0xedd0_8927_9cc4_4e65_b970_c256_0fb5_c289);
    // Keywords: DELETE_PATH (0x200) | RENAME_SETLINK_PATH (0x400) | SET_DELETE (0x2000).
    // Intentionally excludes FILENAME (0x10) so kernel cache-eviction `NameDelete` events are never enabled.
    const DESTRUCTIVE_KEYWORDS: u64 = 0x0200 | 0x0400 | 0x2000;
    const SESSION_NAME: &str = "TeamySpeedbumpEtw";

    let mut ramp_prefixes = Vec::new();
    for root in &config.roots {
        let resolved = root
            .canonicalize_existing()
            .unwrap_or_else(|_| root.clone());
        let ramp = resolved.ramp_dir(&config.ramp_name);
        ramp_prefixes.push(ramp.normalized_prefix_lower());
    }
    if ramp_prefixes.is_empty() {
        bail!("no protected roots configured; run `teamy-speedbump config add-root --root <DIR>` first");
    }

    let state = Arc::new(MonitorRuntimeState {
        ramp_prefixes: ramp_prefixes.clone(),
        dos_device_map: build_dos_device_map(),
        config: config.clone(),
        incidents_path,
        self_pid: process::id(),
        recent_pids: Mutex::new(HashMap::new()),
    });

    {
        let mut guard = ACTIVE_MONITOR
            .lock()
            .map_err(|_| eyre::eyre!("ETW monitor mutex poisoned"))?;
        *guard = Some(state);
    }

    let session_wide: Vec<u16> = std::ffi::OsStr::new(SESSION_NAME)
        .encode_wide()
        .chain(once(0))
        .collect();
    let props_size = size_of::<EVENT_TRACE_PROPERTIES>() + (session_wide.len() * 2) + 64;
    let mut props_buf = vec![0_u64; props_size.div_ceil(8)];

    let init_props = |buf: &mut [u64]| -> *mut EVENT_TRACE_PROPERTIES {
        buf.fill(0);
        let ptr = buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        // SAFETY: `buf` is 8-byte aligned and sized for `EVENT_TRACE_PROPERTIES` + session name.
        unsafe {
            (*ptr).Wnode.BufferSize = u32::try_from(buf.len() * 8).unwrap_or(0);
            (*ptr).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*ptr).Wnode.ClientContext = 1;
            (*ptr).BufferSize = 4; // 4 KiB buffers for low-latency real-time delivery
            (*ptr).MinimumBuffers = 8;
            (*ptr).MaximumBuffers = 64;
            (*ptr).FlushTimer = 1; // 1-second maximum flush ceiling
            (*ptr).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            (*ptr).LoggerNameOffset = u32::try_from(size_of::<EVENT_TRACE_PROPERTIES>()).unwrap_or(0);
        }
        ptr
    };

    // Stop any stale session with the same name first.
    let stop_ptr = init_props(&mut props_buf);
    // SAFETY: Stopping any prior ETW session named `TeamySpeedbumpEtw`.
    let _ = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(session_wide.as_ptr()),
            stop_ptr,
            EVENT_TRACE_CONTROL_STOP,
        )
    };

    let start_ptr = init_props(&mut props_buf);
    let mut session_handle = CONTROLTRACE_HANDLE::default();
    // SAFETY: `start_ptr` and `session_wide` are valid for `StartTraceW`.
    let start_err = unsafe {
        StartTraceW(
            &raw mut session_handle,
            PCWSTR(session_wide.as_ptr()),
            start_ptr,
        )
    };
    if start_err != ERROR_SUCCESS {
        bail!(
            "StartTraceW failed (Win32 error {}); run elevated as Administrator or via `teamy-speedbump service install`",
            start_err.0
        );
    }

    let provider_guid = KERNEL_FILE_PROVIDER;
    // SAFETY: Enabling `Microsoft-Windows-Kernel-File` on our live ETW session.
    let enable_err = unsafe {
        EnableTraceEx2(
            session_handle,
            &raw const provider_guid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            4, // TRACE_LEVEL_INFORMATION
            DESTRUCTIVE_KEYWORDS,
            0,
            0,
            None,
        )
    };
    if enable_err != ERROR_SUCCESS {
        let cleanup_ptr = init_props(&mut props_buf);
        // SAFETY: Cleaning up the ETW session after EnableTraceEx2 failure.
        let _ = unsafe {
            ControlTraceW(
                session_handle,
                PCWSTR::null(),
                cleanup_ptr,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        bail!(
            "EnableTraceEx2(Microsoft-Windows-Kernel-File) failed (Win32 error {})",
            enable_err.0
        );
    }

    tracing::info!(
        session = SESSION_NAME,
        ramps = ?ramp_prefixes,
        action = ?config.response_action,
        "ETW speedbump monitor active"
    );

    let mut session_name_mut = session_wide.clone();
    let mut logfile = EVENT_TRACE_LOGFILEW::default();
    logfile.LoggerName = PWSTR(session_name_mut.as_mut_ptr());
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(etw_event_callback);

    // SAFETY: `logfile` references valid `session_name_mut` and static `etw_event_callback`.
    let trace_handle = unsafe { OpenTraceW(&raw mut logfile) };
    if trace_handle.Value == u64::MAX {
        let cleanup_ptr = init_props(&mut props_buf);
        // SAFETY: Stopping ETW session after OpenTraceW failure.
        let _ = unsafe {
            ControlTraceW(
                session_handle,
                PCWSTR::null(),
                cleanup_ptr,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        bail!("OpenTraceW failed for ETW session '{SESSION_NAME}'");
    }

    let trace_handle_val = trace_handle.Value;
    let worker = thread::spawn(move || {
        let handles = [windows::Win32::System::Diagnostics::Etw::PROCESSTRACE_HANDLE {
            Value: trace_handle_val,
        }];
        // SAFETY: `handles` contains the open trace handle from `OpenTraceW`.
        let _ = unsafe { ProcessTrace(&handles, None, None) };
    });

    while !cancellation.is_cancelled() {
        if worker.is_finished() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    let final_stop_ptr = init_props(&mut props_buf);
    // SAFETY: Stopping our ETW session unblocks `ProcessTrace`.
    let _ = unsafe {
        ControlTraceW(
            session_handle,
            PCWSTR::null(),
            final_stop_ptr,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    // SAFETY: Closing the trace consumer handle returned by `OpenTraceW`.
    let _ = unsafe { CloseTrace(trace_handle) };
    let _ = worker.join();

    if let Ok(mut guard) = ACTIVE_MONITOR.lock() {
        *guard = None;
    }
    Ok(())
}
