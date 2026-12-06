use eyre::Result;
use eyre::bail;
use std::collections::HashMap;
use std::collections::HashSet;
use std::collections::VecDeque;

/// Basic forensic details resolved for a running Windows process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessDetails {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub exe_path: Option<String>,
}

/// Inspect a PID and collect its parent PID, executable name, and full image path.
#[must_use]
pub fn inspect_process(pid: u32) -> ProcessDetails {
    #[cfg(windows)]
    {
        inspect_process_windows(pid)
    }
    #[cfg(not(windows))]
    {
        ProcessDetails {
            pid,
            parent_pid: None,
            name: format!("pid-{pid}"),
            exe_path: None,
        }
    }
}

/// Collect `root_pid` and all of its live descendant PIDs (breadth-first).
#[must_use]
pub fn collect_process_tree(root_pid: u32) -> Vec<u32> {
    #[cfg(windows)]
    {
        collect_process_tree_windows(root_pid)
    }
    #[cfg(not(windows))]
    {
        vec![root_pid]
    }
}

/// Suspend `root_pid` and its descendant processes via `ntdll!NtSuspendProcess`.
///
/// # Errors
/// Returns an error if the root process cannot be opened or suspended.
pub fn suspend_process_tree(root_pid: u32) -> Result<Vec<u32>> {
    #[cfg(windows)]
    {
        let pids = collect_process_tree_windows(root_pid);
        let mut suspended = Vec::new();
        let mut root_err = None;
        for pid in pids {
            match suspend_single_process(pid) {
                Ok(()) => suspended.push(pid),
                Err(err) if pid == root_pid => root_err = Some(err),
                Err(_) => {}
            }
        }
        if let Some(err) = root_err {
            return Err(err);
        }
        Ok(suspended)
    }
    #[cfg(not(windows))]
    {
        bail!("process suspension is only supported on Windows (pid {root_pid})")
    }
}

/// Resume `root_pid` and any suspended descendants via `ntdll!NtResumeProcess`.
///
/// # Errors
/// Returns an error if the root process cannot be opened or resumed.
pub fn resume_process_tree(root_pid: u32) -> Result<Vec<u32>> {
    #[cfg(windows)]
    {
        let pids = collect_process_tree_windows(root_pid);
        let mut resumed = Vec::new();
        let mut root_err = None;
        for pid in pids {
            match resume_single_process(pid) {
                Ok(()) => resumed.push(pid),
                Err(err) if pid == root_pid => root_err = Some(err),
                Err(_) => {}
            }
        }
        if let Some(err) = root_err {
            return Err(err);
        }
        Ok(resumed)
    }
    #[cfg(not(windows))]
    {
        bail!("process resume is only supported on Windows (pid {root_pid})")
    }
}

/// Terminate `root_pid` and its descendant processes via `TerminateProcess`.
///
/// # Errors
/// Returns an error if the root process cannot be opened or terminated.
pub fn terminate_process_tree(root_pid: u32) -> Result<Vec<u32>> {
    #[cfg(windows)]
    {
        let pids = collect_process_tree_windows(root_pid);
        let mut killed = Vec::new();
        let mut root_err = None;
        // Terminate children before parent so parent cannot respawn.
        for pid in pids.into_iter().rev() {
            match terminate_single_process(pid) {
                Ok(()) => killed.push(pid),
                Err(err) if pid == root_pid => root_err = Some(err),
                Err(_) => {}
            }
        }
        if let Some(err) = root_err {
            return Err(err);
        }
        Ok(killed)
    }
    #[cfg(not(windows))]
    {
        bail!("process termination is only supported on Windows (pid {root_pid})")
    }
}

#[cfg(windows)]
fn snapshot_process_entries() -> Vec<(u32, u32, String)> {
    use windows::Win32::System::Diagnostics::ToolHelp::CreateToolhelp32Snapshot;
    use windows::Win32::System::Diagnostics::ToolHelp::PROCESSENTRY32W;
    use windows::Win32::System::Diagnostics::ToolHelp::Process32FirstW;
    use windows::Win32::System::Diagnostics::ToolHelp::Process32NextW;
    use windows::Win32::System::Diagnostics::ToolHelp::TH32CS_SNAPPROCESS;
    use windows::core::Owned;

    // SAFETY: `CreateToolhelp32Snapshot` with `TH32CS_SNAPPROCESS` takes no pointers.
    let Ok(raw_snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return Vec::new();
    };
    // SAFETY: `raw_snap` is a valid owned handle returned by `CreateToolhelp32Snapshot`.
    let snap = unsafe { Owned::new(raw_snap) };

    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0),
        ..PROCESSENTRY32W::default()
    };
    let mut rows = Vec::new();
    // SAFETY: `entry` has `dwSize` initialized and `*snap` is a live toolhelp snapshot handle.
    if unsafe { Process32FirstW(*snap, &raw mut entry) }.is_ok() {
        loop {
            let nul = entry
                .szExeFile
                .iter()
                .position(|&ch| ch == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..nul]);
            rows.push((entry.th32ProcessID, entry.th32ParentProcessID, name));
            // SAFETY: `entry` and `*snap` remain valid for enumeration.
            if unsafe { Process32NextW(*snap, &raw mut entry) }.is_err() {
                break;
            }
        }
    }
    rows
}

#[cfg(windows)]
fn collect_process_tree_windows(root_pid: u32) -> Vec<u32> {
    let rows = snapshot_process_entries();
    let mut children_by_parent: HashMap<u32, Vec<u32>> = HashMap::new();
    for (pid, ppid, _) in rows {
        if pid != ppid {
            children_by_parent.entry(ppid).or_default().push(pid);
        }
    }
    let mut visited = HashSet::new();
    let mut order = Vec::new();
    let mut queue = VecDeque::new();
    visited.insert(root_pid);
    queue.push_back(root_pid);
    while let Some(pid) = queue.pop_front() {
        order.push(pid);
        if let Some(children) = children_by_parent.get(&pid) {
            for &child in children {
                if visited.insert(child) {
                    queue.push_back(child);
                }
            }
        }
    }
    order
}

#[cfg(windows)]
fn inspect_process_windows(pid: u32) -> ProcessDetails {
    use windows::Win32::System::Threading::OpenProcess;
    use windows::Win32::System::Threading::PROCESS_NAME_WIN32;
    use windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;
    use windows::Win32::System::Threading::QueryFullProcessImageNameW;
    use windows::core::Owned;
    use windows::core::PWSTR;

    let rows = snapshot_process_entries();
    let mut parent_pid = None;
    let mut name = format!("pid-{pid}");
    for (row_pid, row_ppid, row_name) in rows {
        if row_pid == pid {
            parent_pid = Some(row_ppid);
            name = row_name;
            break;
        }
    }

    let mut exe_path = None;
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is read-only.
    if let Ok(raw_handle) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        // SAFETY: `raw_handle` is a valid owned process handle.
        let handle = unsafe { Owned::new(raw_handle) };
        let mut buf = vec![0_u16; 1024];
        let mut len = u32::try_from(buf.len()).unwrap_or(1024);
        // SAFETY: `buf` has capacity `len` UTF-16 code units and `*handle` is valid.
        if unsafe {
            QueryFullProcessImageNameW(
                *handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &raw mut len,
            )
        }
        .is_ok()
        {
            exe_path = Some(String::from_utf16_lossy(&buf[..len as usize]));
        }
    }

    ProcessDetails {
        pid,
        parent_pid,
        name,
        exe_path,
    }
}

#[cfg(windows)]
fn suspend_single_process(pid: u32) -> Result<()> {
    call_nt_process_control(pid, c"NtSuspendProcess")
}

#[cfg(windows)]
fn resume_single_process(pid: u32) -> Result<()> {
    call_nt_process_control(pid, c"NtResumeProcess")
}

#[cfg(windows)]
fn call_nt_process_control(pid: u32, symbol: &std::ffi::CStr) -> Result<()> {
    use eyre::Context;
    use std::mem::transmute;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::LibraryLoader::GetProcAddress;
    use windows::Win32::System::Threading::OpenProcess;
    use windows::Win32::System::Threading::PROCESS_SUSPEND_RESUME;
    use windows::core::Owned;
    use windows::core::PCSTR;
    use windows::core::w;

    // SAFETY: `ntdll.dll` is always loaded in every Win32 process.
    let ntdll = unsafe { GetModuleHandleW(w!("ntdll.dll")) }
        .wrap_err("failed to locate ntdll.dll module handle")?;
    // SAFETY: `symbol` is a valid null-terminated ASCII export name.
    let proc = unsafe { GetProcAddress(ntdll, PCSTR(symbol.as_ptr().cast())) }
        .ok_or_else(|| eyre::eyre!("failed to resolve {} in ntdll.dll", symbol.to_string_lossy()))?;

    type NtProcessFn = unsafe extern "system" fn(HANDLE) -> i32;
    // SAFETY: `NtSuspendProcess` and `NtResumeProcess` share signature `extern "system" fn(HANDLE) -> NTSTATUS`.
    let func: NtProcessFn = unsafe { transmute(proc) };

    // SAFETY: Opening process `pid` for `PROCESS_SUSPEND_RESUME`.
    let raw_handle = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, false, pid) }
        .with_context(|| format!("failed to open pid {pid} for suspend/resume"))?;
    // SAFETY: `raw_handle` is an owned Win32 HANDLE returned by `OpenProcess`.
    let handle = unsafe { Owned::new(raw_handle) };

    // SAFETY: `*handle` is a valid process handle with `PROCESS_SUSPEND_RESUME`.
    let ntstatus = unsafe { func(*handle) };
    if ntstatus < 0 {
        bail!(
            "{} failed for pid {pid} with NTSTATUS 0x{:08x}",
            symbol.to_string_lossy(),
            ntstatus
        );
    }
    Ok(())
}

#[cfg(windows)]
fn terminate_single_process(pid: u32) -> Result<()> {
    use eyre::Context;
    use windows::Win32::System::Threading::OpenProcess;
    use windows::Win32::System::Threading::PROCESS_TERMINATE;
    use windows::Win32::System::Threading::TerminateProcess;
    use windows::core::Owned;

    // SAFETY: Opening process `pid` for `PROCESS_TERMINATE`.
    let raw_handle = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }
        .with_context(|| format!("failed to open pid {pid} for termination"))?;
    // SAFETY: `raw_handle` is an owned Win32 HANDLE returned by `OpenProcess`.
    let handle = unsafe { Owned::new(raw_handle) };

    // SAFETY: `*handle` is a valid process handle with `PROCESS_TERMINATE`.
    unsafe { TerminateProcess(*handle, 1) }
        .with_context(|| format!("TerminateProcess failed for pid {pid}"))?;
    Ok(())
}
