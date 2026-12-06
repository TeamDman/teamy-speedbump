use crate::cli::output::CliOutput;
use crate::speedbump::DEFAULT_RAMP_NAME;
use crate::speedbump::ProtectedRootPath;
use crate::speedbump::RampEnsureRequest;
use crate::speedbump::inspect_process;
use crate::speedbump::resume_process_tree;
use crate::speedbump::suspend_process_tree;
use crate::speedbump::terminate_process_tree;
use arbitrary::Arbitrary;
use eyre::Context;
use facet::Facet;
use figue as args;
use std::env::temp_dir;
use std::fs;
use std::process::Command;
use std::process::Stdio;
use std::process::{self};
use teamy_cancellation::CancellationScope;

/// Run a self-contained sanity test of ramp creation and `NtSuspendProcess` / `NtResumeProcess` / `TerminateProcess`.
#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct TestRampArgs {
    /// Number of canary files to create inside the temporary test ramp (default: 200).
    #[facet(args::named, default = 200)]
    pub file_count: u32,
}

#[derive(Facet, Debug)]
struct TestRampReport {
    pub ramp_files_created: u32,
    pub test_child_pid: u32,
    pub test_child_name: String,
    pub suspended_ok: bool,
    pub resumed_ok: bool,
    pub terminated_ok: bool,
}

impl TestRampArgs {
    /// # Errors
    /// Returns an error if creating the temp ramp or exercising process suspend/resume/kill fails.
    pub fn invoke(self, cancellation: &CancellationScope) -> eyre::Result<CliOutput> {
        let scratch = temp_dir().join(format!("teamy-speedbump-selftest-{}", process::id()));
        if scratch.exists() {
            let _ = fs::remove_dir_all(&scratch);
        }
        fs::create_dir_all(&scratch)
            .with_context(|| format!("failed to create test dir '{}'", scratch.display()))?;

        let result = (|| -> eyre::Result<TestRampReport> {
            let ensure = RampEnsureRequest {
                root: ProtectedRootPath::from_path(&scratch),
                ramp_name: DEFAULT_RAMP_NAME.to_string(),
                file_count: self.file_count,
            }
            .execute(cancellation)?;

            #[cfg(windows)]
            let mut child = Command::new("cmd.exe")
                .args(["/C", "ping", "-n", "30", "127.0.0.1"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .wrap_err("failed to spawn harmless test child process")?;

            #[cfg(not(windows))]
            let mut child = Command::new("sleep")
                .arg("30")
                .spawn()
                .wrap_err("failed to spawn test child process")?;

            let pid = child.id();
            let details = inspect_process(pid);
            let suspended = suspend_process_tree(pid)?;
            let resumed = resume_process_tree(pid)?;
            let killed = terminate_process_tree(pid)?;
            let _ = child.wait();

            Ok(TestRampReport {
                ramp_files_created: ensure.created_this_run,
                test_child_pid: pid,
                test_child_name: details.name,
                suspended_ok: suspended.contains(&pid),
                resumed_ok: resumed.contains(&pid),
                terminated_ok: killed.contains(&pid),
            })
        })();

        let _ = fs::remove_dir_all(&scratch);
        Ok(CliOutput::facet(result?))
    }
}
