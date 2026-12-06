use super::etw_monitor::run_etw_monitor;
use super::speedbump_config_v1::SpeedbumpConfigV1;
use eyre::Result;
#[cfg(not(windows))]
use eyre::bail;
use facet::Facet;
use std::path::Path;
use std::path::PathBuf;
use teamy_cancellation::CancellationToken;

/// High-level state of the `TeamySpeedbump` Windows Service.
#[derive(Facet, Clone, Copy, Debug, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum WindowsServiceStatus {
    NotInstalled,
    Stopped,
    StartPending,
    StopPending,
    Running,
    Unknown,
}

/// Summary report emitted by `service install|uninstall|start|stop|status`.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
pub struct ServiceOperationReport {
    pub service_name: String,
    pub status: WindowsServiceStatus,
    pub binary_path: Option<String>,
}

/// Check whether the current process is running elevated as Administrator.
#[must_use]
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        is_elevated_windows()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// If the current process is not elevated, relaunch the exact same command line via UAC (`runas`)
/// and return `Ok(true)`. Returns `Ok(false)` if already running elevated.
///
/// # Errors
/// Returns an error if UAC relaunch fails or is cancelled by the user.
pub fn relaunch_elevated_if_needed() -> Result<bool> {
    #[cfg(windows)]
    {
        if is_elevated_windows() {
            return Ok(false);
        }
        relaunch_self_elevated_windows()?;
        Ok(true)
    }
    #[cfg(not(windows))]
    {
        bail!("UAC elevation is only supported on Windows")
    }
}

/// Stop the service if running, stage the freshly built binary to `Program Files`, reinstall, and restart.
///
/// # Errors
/// Returns an error if SCM operations or binary staging fail.
pub fn upgrade_service(
    service_name: &str,
    config_path: &Path,
    incidents_path: &Path,
) -> Result<ServiceOperationReport> {
    let _ = stop_service(service_name);
    // Give SCM a moment to release the executable handle before replacing it.
    std::thread::sleep(std::time::Duration::from_millis(500));
    let _ = install_service(service_name, config_path, incidents_path, true)?;
    start_service(service_name)
}

/// Install the Windows Service configured to auto-start at boot (`SERVICE_AUTO_START`),
/// passing explicit `--config` and `--incidents` paths so `LocalSystem` and user commands share state.
///
/// # Errors
/// Returns an error if not elevated, SCM cannot be opened, or `CreateServiceW` fails.
pub fn install_service(
    service_name: &str,
    config_path: &Path,
    incidents_path: &Path,
    force: bool,
) -> Result<ServiceOperationReport> {
    #[cfg(windows)]
    {
        install_service_windows(service_name, config_path, incidents_path, force)
    }
    #[cfg(not(windows))]
    {
        let _ = (service_name, config_path, incidents_path, force);
        bail!("Windows Service management is only supported on Windows")
    }
}

/// Run the ETW monitor under Windows Service Control Manager (`StartServiceCtrlDispatcherW`).
///
/// # Errors
/// Returns an error if SCM dispatch fails or on non-Windows platforms.
pub fn run_as_windows_service(
    service_name: String,
    config: SpeedbumpConfigV1,
    incidents_path: PathBuf,
) -> Result<()> {
    #[cfg(windows)]
    {
        run_as_windows_service_windows(service_name, config, incidents_path)
    }
    #[cfg(not(windows))]
    {
        let _ = (service_name, config, incidents_path);
        bail!("Windows Service runtime is only supported on Windows")
    }
}

/// Uninstall the Windows Service.
///
/// # Errors
/// Returns an error if SCM cannot be opened or deletion fails.
pub fn uninstall_service(service_name: &str) -> Result<ServiceOperationReport> {
    #[cfg(windows)]
    {
        uninstall_service_windows(service_name)
    }
    #[cfg(not(windows))]
    {
        let _ = service_name;
        bail!("Windows Service management is only supported on Windows")
    }
}

/// Start the installed Windows Service.
///
/// # Errors
/// Returns an error if SCM cannot be opened or starting the service fails.
pub fn start_service(service_name: &str) -> Result<ServiceOperationReport> {
    #[cfg(windows)]
    {
        start_service_windows(service_name)
    }
    #[cfg(not(windows))]
    {
        let _ = service_name;
        bail!("Windows Service management is only supported on Windows")
    }
}

/// Stop the running Windows Service.
///
/// # Errors
/// Returns an error if SCM cannot be opened or stopping the service fails.
pub fn stop_service(service_name: &str) -> Result<ServiceOperationReport> {
    #[cfg(windows)]
    {
        stop_service_windows(service_name)
    }
    #[cfg(not(windows))]
    {
        let _ = service_name;
        bail!("Windows Service management is only supported on Windows")
    }
}

/// Query the current state of the Windows Service.
///
/// # Errors
/// Returns an error if SCM cannot be opened.
pub fn query_service_status(service_name: &str) -> Result<ServiceOperationReport> {
    #[cfg(windows)]
    {
        query_service_status_windows(service_name)
    }
    #[cfg(not(windows))]
    {
        let _ = service_name;
        bail!("Windows Service management is only supported on Windows")
    }
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::iter::once;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s).encode_wide().chain(once(0)).collect()
}

#[cfg(windows)]
fn map_state(raw: u32) -> WindowsServiceStatus {
    use windows::Win32::System::Services::SERVICE_RUNNING;
    use windows::Win32::System::Services::SERVICE_START_PENDING;
    use windows::Win32::System::Services::SERVICE_STOP_PENDING;
    use windows::Win32::System::Services::SERVICE_STOPPED;

    if raw == SERVICE_STOPPED.0 {
        WindowsServiceStatus::Stopped
    } else if raw == SERVICE_START_PENDING.0 {
        WindowsServiceStatus::StartPending
    } else if raw == SERVICE_STOP_PENDING.0 {
        WindowsServiceStatus::StopPending
    } else if raw == SERVICE_RUNNING.0 {
        WindowsServiceStatus::Running
    } else {
        WindowsServiceStatus::Unknown
    }
}

#[cfg(windows)]
const SERVICE_DISPLAY_NAME: &str = "Teamy Speedbump Tripwire";
#[cfg(windows)]
const SERVICE_DESCRIPTION: &str = "Monitors sacrificial speedbump canary ramps via Windows ETW and suspends or terminates runaway processes attempting bulk recursive deletion of protected directories.";

#[cfg(windows)]
fn install_service_windows(
    service_name: &str,
    config_path: &Path,
    incidents_path: &Path,
    force: bool,
) -> Result<ServiceOperationReport> {
    use eyre::Context;
    use std::env::current_exe;
    use windows::Win32::System::Services::ChangeServiceConfig2W;
    use windows::Win32::System::Services::CloseServiceHandle;
    use windows::Win32::System::Services::CreateServiceW;
    use windows::Win32::System::Services::OpenSCManagerW;
    use windows::Win32::System::Services::SC_MANAGER_CREATE_SERVICE;
    use windows::Win32::System::Services::SERVICE_ALL_ACCESS;
    use windows::Win32::System::Services::SERVICE_AUTO_START;
    use windows::Win32::System::Services::SERVICE_CONFIG_DESCRIPTION;
    use windows::Win32::System::Services::SERVICE_DESCRIPTIONW;
    use windows::Win32::System::Services::SERVICE_ERROR_NORMAL;
    use windows::Win32::System::Services::SERVICE_WIN32_OWN_PROCESS;
    use windows::core::PCWSTR;
    use windows::core::PWSTR;

    if force && query_service_status_windows(service_name)?.status != WindowsServiceStatus::NotInstalled {
        let _ = stop_service_windows(service_name);
        let _ = uninstall_service_windows(service_name);
    }

    let exe = current_exe().wrap_err("failed to resolve current executable path")?;
    let staged_exe = stage_hardened_service_binary(&exe)?;
    let bin_cmd = format!(
        "\"{}\" watch --service --config \"{}\" --incidents \"{}\"",
        staged_exe.display(),
        config_path.display(),
        incidents_path.display()
    );
    let name_w = to_wide_null(service_name);
    let display_w = to_wide_null(SERVICE_DISPLAY_NAME);
    let mut description_w = to_wide_null(SERVICE_DESCRIPTION);
    let bin_w = to_wide_null(&bin_cmd);

    // SAFETY: Opening local Service Control Manager with `SC_MANAGER_CREATE_SERVICE`.
    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CREATE_SERVICE) }
        .wrap_err("failed to open Windows Service Control Manager (run elevated as Administrator)")?;

    // SAFETY: All wide strings are valid null-terminated UTF-16 buffers live for the call.
    let create_res = unsafe {
        CreateServiceW(
            scm,
            PCWSTR(name_w.as_ptr()),
            PCWSTR(display_w.as_ptr()),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(bin_w.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    };
    // SAFETY: Closing SCM handle.
    let _ = unsafe { CloseServiceHandle(scm) };

    let svc = create_res.with_context(|| format!("failed to create Windows Service '{service_name}'"))?;
    let desc = SERVICE_DESCRIPTIONW {
        lpDescription: PWSTR(description_w.as_mut_ptr()),
    };
    // SAFETY: `svc` is a valid service handle opened with `SERVICE_ALL_ACCESS` and `desc` points to
    // a valid null-terminated UTF-16 buffer for the duration of the call.
    let desc_res = unsafe {
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_DESCRIPTION,
            Some((&raw const desc).cast()),
        )
    };
    // SAFETY: Closing newly created service handle.
    let _ = unsafe { CloseServiceHandle(svc) };
    desc_res.with_context(|| format!("failed to set description for Windows Service '{service_name}'"))?;

    Ok(ServiceOperationReport {
        service_name: service_name.to_string(),
        status: WindowsServiceStatus::Stopped,
        binary_path: Some(bin_cmd),
    })
}

#[cfg(windows)]
fn uninstall_service_windows(service_name: &str) -> Result<ServiceOperationReport> {
    use eyre::Context;
    use windows::Win32::System::Services::CloseServiceHandle;
    use windows::Win32::System::Services::DeleteService;
    use windows::Win32::System::Services::OpenSCManagerW;
    use windows::Win32::System::Services::OpenServiceW;
    use windows::Win32::System::Services::SC_MANAGER_CONNECT;
    use windows::Win32::System::Services::SERVICE_ALL_ACCESS;
    use windows::core::PCWSTR;

    let name_w = to_wide_null(service_name);
    // SAFETY: Opening local SCM.
    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .wrap_err("failed to open Windows Service Control Manager")?;
    // SAFETY: Opening target service for deletion.
    let svc_res = unsafe { OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_ALL_ACCESS) };
    // SAFETY: Closing SCM handle.
    let _ = unsafe { CloseServiceHandle(scm) };

    let svc = svc_res.with_context(|| format!("failed to open Windows Service '{service_name}'"))?;
    // SAFETY: Deleting opened service handle.
    let del_res = unsafe { DeleteService(svc) };
    // SAFETY: Closing service handle.
    let _ = unsafe { CloseServiceHandle(svc) };
    del_res.with_context(|| format!("failed to delete Windows Service '{service_name}'"))?;

    Ok(ServiceOperationReport {
        service_name: service_name.to_string(),
        status: WindowsServiceStatus::NotInstalled,
        binary_path: None,
    })
}

#[cfg(windows)]
fn start_service_windows(service_name: &str) -> Result<ServiceOperationReport> {
    use eyre::Context;
    use windows::Win32::System::Services::CloseServiceHandle;
    use windows::Win32::System::Services::OpenSCManagerW;
    use windows::Win32::System::Services::OpenServiceW;
    use windows::Win32::System::Services::SC_MANAGER_CONNECT;
    use windows::Win32::System::Services::SERVICE_START;
    use windows::Win32::System::Services::StartServiceW;
    use windows::core::PCWSTR;

    let name_w = to_wide_null(service_name);
    // SAFETY: Opening local SCM.
    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .wrap_err("failed to open Windows Service Control Manager")?;
    // SAFETY: Opening service with `SERVICE_START`.
    let svc_res = unsafe { OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_START) };
    // SAFETY: Closing SCM handle.
    let _ = unsafe { CloseServiceHandle(scm) };

    let svc = svc_res.with_context(|| format!("failed to open Windows Service '{service_name}'"))?;
    // SAFETY: Starting service with no extra arguments.
    let start_res = unsafe { StartServiceW(svc, None) };
    // SAFETY: Closing service handle.
    let _ = unsafe { CloseServiceHandle(svc) };
    start_res.with_context(|| format!("failed to start Windows Service '{service_name}'"))?;

    query_service_status_windows(service_name)
}

#[cfg(windows)]
fn stop_service_windows(service_name: &str) -> Result<ServiceOperationReport> {
    use eyre::Context;
    use windows::Win32::System::Services::CloseServiceHandle;
    use windows::Win32::System::Services::ControlService;
    use windows::Win32::System::Services::OpenSCManagerW;
    use windows::Win32::System::Services::OpenServiceW;
    use windows::Win32::System::Services::SC_MANAGER_CONNECT;
    use windows::Win32::System::Services::SERVICE_CONTROL_STOP;
    use windows::Win32::System::Services::SERVICE_STATUS;
    use windows::Win32::System::Services::SERVICE_STOP;
    use windows::core::PCWSTR;

    let name_w = to_wide_null(service_name);
    // SAFETY: Opening local SCM.
    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .wrap_err("failed to open Windows Service Control Manager")?;
    // SAFETY: Opening service with `SERVICE_STOP`.
    let svc_res = unsafe { OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_STOP) };
    // SAFETY: Closing SCM handle.
    let _ = unsafe { CloseServiceHandle(scm) };

    let svc = svc_res.with_context(|| format!("failed to open Windows Service '{service_name}'"))?;
    let mut status = SERVICE_STATUS::default();
    // SAFETY: Sending `SERVICE_CONTROL_STOP` to open service handle.
    let stop_res = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &raw mut status) };
    // SAFETY: Closing service handle.
    let _ = unsafe { CloseServiceHandle(svc) };
    stop_res.with_context(|| format!("failed to stop Windows Service '{service_name}'"))?;

    Ok(ServiceOperationReport {
        service_name: service_name.to_string(),
        status: map_state(status.dwCurrentState.0),
        binary_path: None,
    })
}

#[cfg(windows)]
fn query_service_status_windows(service_name: &str) -> Result<ServiceOperationReport> {
    use eyre::Context;
    use windows::Win32::System::Services::CloseServiceHandle;
    use windows::Win32::System::Services::OpenSCManagerW;
    use windows::Win32::System::Services::OpenServiceW;
    use windows::Win32::System::Services::QueryServiceStatus;
    use windows::Win32::System::Services::SC_MANAGER_CONNECT;
    use windows::Win32::System::Services::SERVICE_QUERY_STATUS;
    use windows::Win32::System::Services::SERVICE_STATUS;
    use windows::core::PCWSTR;

    let name_w = to_wide_null(service_name);
    // SAFETY: Opening local SCM.
    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .wrap_err("failed to open Windows Service Control Manager")?;
    // SAFETY: Opening service with `SERVICE_QUERY_STATUS`.
    let svc_res = unsafe { OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_QUERY_STATUS) };
    // SAFETY: Closing SCM handle.
    let _ = unsafe { CloseServiceHandle(scm) };

    let Ok(svc) = svc_res else {
        return Ok(ServiceOperationReport {
            service_name: service_name.to_string(),
            status: WindowsServiceStatus::NotInstalled,
            binary_path: None,
        });
    };

    let mut status = SERVICE_STATUS::default();
    // SAFETY: Querying status of open service handle.
    let query_res = unsafe { QueryServiceStatus(svc, &raw mut status) };
    // SAFETY: Closing service handle.
    let _ = unsafe { CloseServiceHandle(svc) };
    query_res.with_context(|| format!("failed to query status for service '{service_name}'"))?;

    Ok(ServiceOperationReport {
        service_name: service_name.to_string(),
        status: map_state(status.dwCurrentState.0),
        binary_path: None,
    })
}

#[cfg(windows)]
struct ActiveServiceContext {
    service_name: String,
    config: SpeedbumpConfigV1,
    incidents_path: PathBuf,
    cancel_token: CancellationToken,
    status_handle_raw: std::sync::atomic::AtomicUsize,
}

#[cfg(windows)]
static SERVICE_CTX: std::sync::Mutex<Option<std::sync::Arc<ActiveServiceContext>>> =
    std::sync::Mutex::new(None);

#[cfg(windows)]
fn set_scm_state(
    handle: windows::Win32::System::Services::SERVICE_STATUS_HANDLE,
    state: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE,
    controls_accepted: u32,
) {
    use windows::Win32::System::Services::SERVICE_STATUS;
    use windows::Win32::System::Services::SERVICE_WIN32_OWN_PROCESS;
    use windows::Win32::System::Services::SetServiceStatus;

    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    // SAFETY: `handle` is the valid `SERVICE_STATUS_HANDLE` registered with SCM.
    let _ = unsafe { SetServiceStatus(handle, &raw const status) };
}

#[cfg(windows)]
unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut std::ffi::c_void,
    _context: *mut std::ffi::c_void,
) -> u32 {
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::System::Services::SERVICE_CONTROL_INTERROGATE;
    use windows::Win32::System::Services::SERVICE_CONTROL_SHUTDOWN;
    use windows::Win32::System::Services::SERVICE_CONTROL_STOP;
    use windows::Win32::System::Services::SERVICE_STOP_PENDING;

    if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
        if let Ok(guard) = SERVICE_CTX.lock()
            && let Some(ctx) = guard.as_ref()
        {
            let raw = ctx
                .status_handle_raw
                .load(std::sync::atomic::Ordering::Acquire);
            if raw != 0 {
                let handle = windows::Win32::System::Services::SERVICE_STATUS_HANDLE(
                    raw as *mut std::ffi::c_void,
                );
                set_scm_state(handle, SERVICE_STOP_PENDING, 0);
            }
            ctx.cancel_token
                .request_cancel("Windows Service stop requested");
        }
        return NO_ERROR.0;
    }
    if control == SERVICE_CONTROL_INTERROGATE {
        return NO_ERROR.0;
    }
    NO_ERROR.0
}

#[cfg(windows)]
unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows::core::PWSTR) {
    use windows::Win32::System::Services::RegisterServiceCtrlHandlerExW;
    use windows::Win32::System::Services::SERVICE_ACCEPT_SHUTDOWN;
    use windows::Win32::System::Services::SERVICE_ACCEPT_STOP;
    use windows::Win32::System::Services::SERVICE_RUNNING;
    use windows::Win32::System::Services::SERVICE_START_PENDING;
    use windows::Win32::System::Services::SERVICE_STOPPED;
    use windows::core::PCWSTR;

    let ctx = {
        let Ok(guard) = SERVICE_CTX.lock() else {
            return;
        };
        guard.clone()
    };
    let Some(ctx) = ctx else {
        return;
    };

    let name_w = to_wide_null(&ctx.service_name);
    // SAFETY: Registering our control handler with SCM for `ctx.service_name`.
    let Ok(handle) = (unsafe {
        RegisterServiceCtrlHandlerExW(
            PCWSTR(name_w.as_ptr()),
            Some(service_ctrl_handler),
            None,
        )
    }) else {
        return;
    };

    ctx.status_handle_raw
        .store(handle.0 as usize, std::sync::atomic::Ordering::Release);

    set_scm_state(handle, SERVICE_START_PENDING, 0);
    set_scm_state(
        handle,
        SERVICE_RUNNING,
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
    );

    let _ = ctx.cancel_token.with_scope(|scope| {
        run_etw_monitor(&ctx.config, ctx.incidents_path.clone(), &scope)
    });

    set_scm_state(handle, SERVICE_STOPPED, 0);
}

#[cfg(windows)]
fn run_as_windows_service_windows(
    service_name: String,
    config: SpeedbumpConfigV1,
    incidents_path: PathBuf,
) -> Result<()> {
    use eyre::Context;
    use std::sync::Arc;
    use windows::Win32::System::Services::SERVICE_TABLE_ENTRYW;
    use windows::Win32::System::Services::StartServiceCtrlDispatcherW;
    use windows::core::PWSTR;

    let mut name_w = to_wide_null(&service_name);
    let ctx = Arc::new(ActiveServiceContext {
        service_name,
        config,
        incidents_path,
        cancel_token: CancellationToken::new(),
        status_handle_raw: std::sync::atomic::AtomicUsize::new(0),
    });

    {
        let mut guard = SERVICE_CTX
            .lock()
            .map_err(|_| eyre::eyre!("service context mutex poisoned"))?;
        *guard = Some(ctx);
    }

    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name_w.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];

    // SAFETY: `table` is null-terminated and `name_w` lives until `StartServiceCtrlDispatcherW` returns.
    let res = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
        .wrap_err("StartServiceCtrlDispatcherW failed (use `watch` without `--service` when running interactively)");

    if let Ok(mut guard) = SERVICE_CTX.lock() {
        *guard = None;
    }
    res
}

/// Copy the service executable into a UAC-protected `Program Files` directory so
/// `LocalSystem` never executes a binary from a user-writable folder like `CARGO_HOME\bin`.
#[cfg(windows)]
fn stage_hardened_service_binary(current_exe: &Path) -> Result<PathBuf> {
    use eyre::Context;
    use std::env;
    use std::fs;

    let program_files = env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
    let install_dir = PathBuf::from(program_files).join("TeamySpeedbump");
    fs::create_dir_all(&install_dir).with_context(|| {
        format!(
            "failed to create hardened service directory '{}'",
            install_dir.display()
        )
    })?;
    let target_exe = install_dir.join("teamy-speedbump.exe");
    let same_path = current_exe
        .canonicalize()
        .ok()
        .zip(target_exe.canonicalize().ok())
        .is_some_and(|(a, b)| a == b);
    if !same_path {
        fs::copy(current_exe, &target_exe).with_context(|| {
            format!(
                "failed to stage hardened service binary from '{}' to '{}'",
                current_exe.display(),
                target_exe.display()
            )
        })?;
    }
    Ok(target_exe)
}

#[cfg(windows)]
fn is_elevated_windows() -> bool {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::GetTokenInformation;
    use windows::Win32::Security::TOKEN_ELEVATION;
    use windows::Win32::Security::TOKEN_QUERY;
    use windows::Win32::Security::TokenElevation;
    use windows::Win32::System::Threading::GetCurrentProcess;
    use windows::Win32::System::Threading::OpenProcessToken;
    use windows::core::Owned;

    // SAFETY: `GetCurrentProcess` returns a pseudo-handle.
    let process = unsafe { GetCurrentProcess() };
    let mut raw_token = HANDLE::default();
    // SAFETY: Opening current process token with `TOKEN_QUERY`.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut raw_token) }.is_err() {
        return false;
    }
    // SAFETY: `raw_token` is an owned Win32 HANDLE returned by `OpenProcessToken`.
    let token = unsafe { Owned::new(raw_token) };
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned: u32 = 0;
    // SAFETY: `elevation` is sized to `size_of::<TOKEN_ELEVATION>()`.
    let ok = unsafe {
        GetTokenInformation(
            *token,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(0),
            &raw mut returned,
        )
    }
    .is_ok();
    ok && elevation.TokenIsElevated != 0
}

#[cfg(windows)]
fn relaunch_self_elevated_windows() -> Result<()> {
    use eyre::Context;
    use std::env::args;
    use std::env::current_exe;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::core::PCWSTR;

    let exe = current_exe().wrap_err("failed to resolve current executable path")?;
    let params: String = args()
        .skip(1)
        .map(|arg| {
            if arg.contains(' ') || arg.contains('"') {
                format!("\"{}\"", arg.replace('"', "\\\""))
            } else {
                arg
            }
        })
        .collect::<Vec<_>>()
        .join(" ");

    let verb_w = to_wide_null("runas");
    let exe_w = to_wide_null(&exe.to_string_lossy());
    let params_w = to_wide_null(&params);

    // SAFETY: `verb_w`, `exe_w`, and `params_w` are valid null-terminated UTF-16 strings.
    let result = unsafe {
        ShellExecuteW(
            Some(HWND::default()),
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR(params_w.as_ptr()),
            PCWSTR::null(),
            windows::Win32::UI::WindowsAndMessaging::SHOW_WINDOW_CMD(1),
        )
    };
    if (result.0 as isize) <= 32 {
        eyre::bail!(
            "UAC elevation via ShellExecuteW(\"runas\") failed or was cancelled (code {})",
            result.0 as isize
        );
    }
    Ok(())
}
