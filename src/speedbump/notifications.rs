use super::incident_record::IncidentRecord;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use std::path::Path;
use std::process::Command;

pub const PROTOCOL_SCHEME: &str = "teamy-speedbump";

/// Register the `teamy-speedbump://` per-user URI protocol handler in `HKCU\Software\Classes\teamy-speedbump`
/// so clicking a Windows Notification Center toast opens a terminal running `teamy-speedbump incident show --id <ID>`.
///
/// # Errors
/// Returns an error if writing registry keys fails or on non-Windows platforms.
pub fn register_uri_protocol() -> Result<String> {
    #[cfg(windows)]
    {
        use std::env::current_exe;
        let exe = current_exe().wrap_err("failed to resolve current executable path")?;
        let open_cmd = format!("\"{}\" incident open-uri --uri \"%1\"", exe.display());

        let base = format!(r"HKCU\Software\Classes\{PROTOCOL_SCHEME}");
        run_reg(&["add", &base, "/ve", "/d", "URL:Teamy Speedbump Protocol", "/f"])?;
        run_reg(&["add", &base, "/v", "URL Protocol", "/d", "", "/f"])?;
        let cmd_key = format!(r"{base}\shell\open\command");
        run_reg(&["add", &cmd_key, "/ve", "/d", &open_cmd, "/f"])?;
        Ok(open_cmd)
    }
    #[cfg(not(windows))]
    {
        bail!("URI protocol registration is only supported on Windows")
    }
}

/// Parse a `teamy-speedbump://incident/<id>` URI and return the incident ID.
///
/// # Errors
/// Returns an error if the URI does not match `teamy-speedbump://incident/<id>`.
pub fn parse_incident_uri(uri: &str) -> Result<u64> {
    let trimmed = uri.trim().trim_end_matches('/');
    let prefix = format!("{PROTOCOL_SCHEME}://incident/");
    let Some(id_str) = trimmed
        .strip_prefix(&prefix)
        .or_else(|| trimmed.to_ascii_lowercase().strip_prefix(&prefix).map(|_| &trimmed[prefix.len()..]))
    else {
        bail!("invalid teamy-speedbump URI '{uri}' (expected '{prefix}<id>')");
    };
    let id = id_str
        .parse::<u64>()
        .with_context(|| format!("invalid incident id '{id_str}' in URI '{uri}'"))?;
    Ok(id)
}

/// Launch a visible terminal window displaying `teamy-speedbump incident show --id <id>`.
///
/// # Errors
/// Returns an error if spawning the terminal process fails.
pub fn open_incident_in_terminal(id: u64) -> Result<()> {
    #[cfg(windows)]
    {
        use std::env::current_exe;
        let exe = current_exe().wrap_err("failed to resolve current executable path")?;
        // Avoid `;` in `wt.exe` arguments because Windows Terminal treats `;` as a subcommand delimiter.
        let ps_cmd = format!("& '{}' incident show --id {id}", exe.display());
        // Prefer Windows Terminal (`wt.exe`) if available, falling back to `pwsh.exe`.
        let wt_attempt = Command::new("wt.exe")
            .args(["-w", "0", "nt", "pwsh.exe", "-NoExit", "-Command", &ps_cmd])
            .spawn();
        if wt_attempt.is_err() {
            Command::new("pwsh.exe")
                .args(["-NoExit", "-Command", &ps_cmd])
                .spawn()
                .wrap_err("failed to open PowerShell window for incident show")?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = id;
        bail!("terminal launch is only supported on Windows")
    }
}

/// Display a native Windows Notification Center Toast for `record` whose click action opens
/// `teamy-speedbump://incident/<id>`.
///
/// # Errors
/// Returns an error if invoking the Windows Toast API fails.
pub fn show_windows_toast(record: &IncidentRecord) -> Result<()> {
    #[cfg(windows)]
    {
        let title = xml_escape(&format!(
            "Speedbump tripped (#{}): {}",
            record.id, record.process_name
        ));
        let line1 = xml_escape(&format!(
            "PID {} ({:?}) — {}",
            record.pid, record.status, record.operation
        ));
        let line2 = xml_escape(&record.triggered_path);
        let launch_uri = format!("{PROTOCOL_SCHEME}://incident/{}", record.id);

        let toast_xml = format!(
            "<toast activationType=\"protocol\" launch=\"{launch_uri}\">\
               <visual>\
                 <binding template=\"ToastGeneric\">\
                   <text>{title}</text>\
                   <text>{line1}</text>\
                   <text>{line2}</text>\
                 </binding>\
               </visual>\
             </toast>"
        );

        // Use Windows PowerShell 5.1 (`powershell.exe`) which ships WinRT ToastNotificationManager
        // built-in on Windows 10/11 without extra modules.
        let ps_script = format!(
            "$null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]; \
             $null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]; \
             $xml = New-Object Windows.Data.Xml.Dom.XmlDocument; \
             $xml.LoadXml(@'\n{toast_xml}\n'@); \
             $toast = New-Object Windows.UI.Notifications.ToastNotification $xml; \
             $appId = '{{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}}\\WindowsPowerShell\\v1.0\\powershell.exe'; \
             [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)"
        );

        // Use `CREATE_NO_WINDOW` (NOT `-WindowStyle Hidden`, which hides the caller's own console window!).
        use std::os::windows::process::CommandExt;
        use windows::Win32::System::Threading::CREATE_NO_WINDOW;

        let status = Command::new("powershell.exe")
            .creation_flags(CREATE_NO_WINDOW.0)
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
            .status()
            .wrap_err("failed to invoke powershell.exe for Windows Toast notification")?;
        if !status.success() {
            bail!("Windows Toast notification exited with status {status}");
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = record;
        bail!("Windows Toast notifications are only supported on Windows")
    }
}

/// Spawn `teamy-speedbump incident notify --id <id> --incidents <path>` inside the active
/// interactive desktop user session (bridging Session 0 Windows Service -> Session 1 Notification Center).
pub fn dispatch_toast_to_active_user_session(incident_id: u64, incidents_path: &Path) {
    #[cfg(windows)]
    {
        if let Err(err) = dispatch_toast_windows(incident_id, incidents_path) {
            tracing::warn!(
                incident_id,
                error = %err,
                "Failed to dispatch desktop toast notification"
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (incident_id, incidents_path);
    }
}

#[cfg(windows)]
fn dispatch_toast_windows(incident_id: u64, incidents_path: &Path) -> Result<()> {
    use std::env::current_exe;
    use std::ffi::OsStr;
    use std::iter::once;
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
    use windows::Win32::System::RemoteDesktop::WTSQueryUserToken;
    use windows::Win32::System::Threading::CREATE_NO_WINDOW;
    use windows::Win32::System::Threading::CreateProcessAsUserW;
    use windows::Win32::System::Threading::PROCESS_INFORMATION;
    use windows::Win32::System::Threading::STARTUPINFOW;
    use windows::core::Owned;
    use windows::core::PCWSTR;
    use windows::core::PWSTR;

    let exe = current_exe().wrap_err("failed to resolve current exe")?;
    let cmd_line = format!(
        "\"{}\" incident notify --id {incident_id} --incidents \"{}\"",
        exe.display(),
        incidents_path.display()
    );

    // SAFETY: `WTSGetActiveConsoleSessionId` takes no pointers.
    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    if session_id == u32::MAX {
        bail!("no active interactive console session");
    }

    let mut raw_token = HANDLE::default();
    // SAFETY: Querying primary token for active console session (succeeds when running as LocalSystem).
    let token_res = unsafe { WTSQueryUserToken(session_id, &raw mut raw_token) };
    if token_res.is_err() {
        // Fallback for interactive foreground `watch` (not running as LocalSystem): spawn directly.
        Command::new(&exe)
            .args([
                "incident",
                "notify",
                "--id",
                &incident_id.to_string(),
                "--incidents",
                &incidents_path.to_string_lossy(),
            ])
            .spawn()
            .wrap_err("failed to spawn direct incident notify helper")?;
        return Ok(());
    }
    // SAFETY: `raw_token` is an owned Win32 HANDLE returned by `WTSQueryUserToken`.
    let user_token = unsafe { Owned::new(raw_token) };

    let mut cmd_w: Vec<u16> = OsStr::new(&cmd_line).encode_wide().chain(once(0)).collect();
    let mut desktop_w: Vec<u16> = OsStr::new(r"winsta0\default")
        .encode_wide()
        .chain(once(0))
        .collect();
    let si = STARTUPINFOW {
        cb: u32::try_from(size_of::<STARTUPINFOW>()).unwrap_or(0),
        lpDesktop: PWSTR(desktop_w.as_mut_ptr()),
        ..STARTUPINFOW::default()
    };
    let mut pi = PROCESS_INFORMATION::default();

    // SAFETY: `user_token`, `cmd_w`, `si`, and `pi` are valid for `CreateProcessAsUserW`.
    unsafe {
        CreateProcessAsUserW(
            Some(*user_token),
            PCWSTR::null(),
            Some(PWSTR(cmd_w.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_NO_WINDOW,
            None,
            PCWSTR::null(),
            &raw const si,
            &raw mut pi,
        )
    }
    .wrap_err("CreateProcessAsUserW failed for incident notify helper")?;

    // SAFETY: Closing process & thread handles returned by `CreateProcessAsUserW`.
    let _proc_handle = unsafe { Owned::new(pi.hProcess) };
    // SAFETY: Closing thread handle returned by `CreateProcessAsUserW`.
    let _thread_handle = unsafe { Owned::new(pi.hThread) };
    Ok(())
}

#[cfg(windows)]
fn run_reg(args: &[&str]) -> Result<()> {
    let status = Command::new("reg.exe")
        .args(args)
        .status()
        .wrap_err("failed to execute reg.exe")?;
    if !status.success() {
        bail!("reg.exe {:?} failed with status {status}", args);
    }
    Ok(())
}

#[cfg(windows)]
fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
