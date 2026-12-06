use eyre::Result;
#[cfg(not(windows))]
use eyre::bail;
use facet::Facet;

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

/// Install the Windows Service configured to auto-start at boot (`SERVICE_AUTO_START`).
///
/// # Errors
/// Returns an error if not elevated, SCM cannot be opened, or `CreateServiceW` fails.
pub fn install_service(service_name: &str, force: bool) -> Result<ServiceOperationReport> {
    #[cfg(windows)]
    {
        install_service_windows(service_name, force)
    }
    #[cfg(not(windows))]
    {
        let _ = (service_name, force);
        bail!("Windows Service management is only supported on Windows")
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
fn install_service_windows(service_name: &str, force: bool) -> Result<ServiceOperationReport> {
    use eyre::Context;
    use std::env::current_exe;
    use windows::Win32::System::Services::CloseServiceHandle;
    use windows::Win32::System::Services::CreateServiceW;
    use windows::Win32::System::Services::OpenSCManagerW;
    use windows::Win32::System::Services::SC_MANAGER_CREATE_SERVICE;
    use windows::Win32::System::Services::SERVICE_ALL_ACCESS;
    use windows::Win32::System::Services::SERVICE_AUTO_START;
    use windows::Win32::System::Services::SERVICE_ERROR_NORMAL;
    use windows::Win32::System::Services::SERVICE_WIN32_OWN_PROCESS;
    use windows::core::PCWSTR;

    if force && query_service_status_windows(service_name)?.status != WindowsServiceStatus::NotInstalled {
        let _ = stop_service_windows(service_name);
        let _ = uninstall_service_windows(service_name);
    }

    let exe = current_exe().wrap_err("failed to resolve current executable path")?;
    let bin_cmd = format!("\"{}\" watch --service", exe.display());
    let name_w = to_wide_null(service_name);
    let display_w = to_wide_null("Teamy Speedbump Tripwire");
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
    // SAFETY: Closing newly created service handle.
    let _ = unsafe { CloseServiceHandle(svc) };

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
