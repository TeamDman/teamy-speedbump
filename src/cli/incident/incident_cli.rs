use crate::cli::output::CliOutput;
use crate::speedbump::IncidentStatus;
use crate::speedbump::IncidentStoreV1;
use crate::speedbump::relaunch_elevated_if_needed;
use crate::speedbump::resume_process_tree;
use crate::speedbump::terminate_process_tree;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;

/// Inspect recorded speedbump incidents and resume ("false alarm") or terminate frozen processes.
#[derive(Facet, Arbitrary, Debug, PartialEq)]
pub struct IncidentArgs {
    #[facet(args::subcommand)]
    pub command: IncidentCommand,
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum IncidentCommand {
    /// List all recorded speedbump incidents.
    List,
    /// Resume a suspended process tree ("false alarm, continue running").
    Resume(IncidentPidArgs),
    /// Resume every currently suspended incident (self-elevates via UAC if needed for SYSTEM processes).
    ResumeAll,
    /// Terminate a suspended or active runaway process tree.
    Kill(IncidentPidArgs),
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct IncidentPidArgs {
    /// Root PID of the intercepted process tree.
    #[facet(args::named)]
    pub pid: u32,
}

#[derive(Facet, Debug)]
struct IncidentActionReport {
    pub pid: u32,
    pub status: IncidentStatus,
    pub affected_pids: Vec<u32>,
}

impl IncidentArgs {
    /// # Errors
    /// Returns an error if loading/saving incidents or resuming/terminating the process fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let store_path = IncidentStoreV1::default_path()?;
        match self.command {
            IncidentCommand::List => {
                let store = IncidentStoreV1::load_or_default(&store_path)?;
                Ok(CliOutput::facet(store))
            }
            IncidentCommand::Resume(args) => {
                let affected = resume_process_tree(args.pid)?;
                let mut store = IncidentStoreV1::load_or_default(&store_path)?;
                for rec in &mut store.incidents {
                    if rec.pid == args.pid && rec.status == IncidentStatus::Suspended {
                        rec.status = IncidentStatus::Resumed;
                    }
                }
                store.save_atomic(&store_path)?;
                Ok(CliOutput::facet(IncidentActionReport {
                    pid: args.pid,
                    status: IncidentStatus::Resumed,
                    affected_pids: affected,
                }))
            }
            IncidentCommand::ResumeAll => {
                if relaunch_elevated_if_needed()? {
                    return Ok(CliOutput::facet(IncidentActionReport {
                        pid: 0,
                        status: IncidentStatus::Resumed,
                        affected_pids: Vec::new(),
                    }));
                }
                let mut store = IncidentStoreV1::load_or_default(&store_path)?;
                let mut all_resumed = Vec::new();
                for rec in &mut store.incidents {
                    if rec.status == IncidentStatus::Suspended {
                        if let Ok(pids) = resume_process_tree(rec.pid) {
                            all_resumed.extend(pids);
                        }
                        rec.status = IncidentStatus::Resumed;
                    }
                }
                store.save_atomic(&store_path)?;
                Ok(CliOutput::facet(IncidentActionReport {
                    pid: 0,
                    status: IncidentStatus::Resumed,
                    affected_pids: all_resumed,
                }))
            }
            IncidentCommand::Kill(args) => {
                let affected = terminate_process_tree(args.pid)?;
                let mut store = IncidentStoreV1::load_or_default(&store_path)?;
                for rec in &mut store.incidents {
                    if rec.pid == args.pid
                        && matches!(rec.status, IncidentStatus::Suspended | IncidentStatus::LoggedOnly)
                    {
                        rec.status = IncidentStatus::Killed;
                    }
                }
                store.save_atomic(&store_path)?;
                Ok(CliOutput::facet(IncidentActionReport {
                    pid: args.pid,
                    status: IncidentStatus::Killed,
                    affected_pids: affected,
                }))
            }
        }
    }
}
