use crate::cli::output::CliOutput;
use crate::speedbump::IncidentStatus;
use crate::speedbump::IncidentStoreV1;
use crate::speedbump::open_incident_in_terminal;
use crate::speedbump::parse_incident_uri;
use crate::speedbump::register_uri_protocol;
use crate::speedbump::relaunch_elevated_if_needed;
use crate::speedbump::resume_process_tree;
use crate::speedbump::show_windows_toast;
use crate::speedbump::terminate_process_tree;
use arbitrary::Arbitrary;
use eyre::bail;
use facet::Facet;
use figue as args;
use std::path::PathBuf;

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
    /// Show detailed information for a single incident by ID.
    Show(IncidentIdArgs),
    /// Send a Windows Notification Center Toast for an incident (click opens `incident show`).
    Notify(IncidentNotifyArgs),
    /// Register the `teamy-speedbump://` URI protocol handler for clickable toast notifications.
    RegisterProtocol,
    /// Handle a `teamy-speedbump://incident/<id>` URI by opening a terminal with `incident show`.
    OpenUri(IncidentOpenUriArgs),
    /// Resume a suspended process tree ("false alarm, continue running").
    Resume(IncidentPidArgs),
    /// Resume every currently suspended incident (self-elevates via UAC if needed for SYSTEM processes).
    ResumeAll,
    /// Terminate a suspended or active runaway process tree.
    Kill(IncidentPidArgs),
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct IncidentIdArgs {
    /// Incident ID to display.
    #[facet(args::named)]
    pub id: u64,
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct IncidentNotifyArgs {
    /// Incident ID to announce in Windows Notification Center.
    #[facet(args::named)]
    pub id: u64,

    /// Optional explicit incidents directory/file path (passed by the Windows Service).
    #[facet(args::named, default)]
    pub incidents: Option<String>,
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct IncidentOpenUriArgs {
    /// `teamy-speedbump://incident/<id>` URI passed by Windows protocol activation.
    #[facet(args::named)]
    pub uri: String,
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

#[derive(Facet, Debug)]
struct ProtocolRegistrationReport {
    pub scheme: String,
    pub command: String,
}

impl IncidentArgs {
    /// # Errors
    /// Returns an error if loading/saving incidents, notifications, or resuming/terminating fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let store_path = IncidentStoreV1::default_path()?;
        match self.command {
            IncidentCommand::List => {
                let store = IncidentStoreV1::load_or_default(&store_path)?;
                Ok(CliOutput::facet(store))
            }
            IncidentCommand::Show(args) => {
                let store = IncidentStoreV1::load_or_default(&store_path)?;
                let Some(record) = store.incidents.into_iter().find(|r| r.id == args.id) else {
                    bail!("incident #{} not found", args.id);
                };
                Ok(CliOutput::facet(record))
            }
            IncidentCommand::Notify(args) => {
                let path = args.incidents.map_or(store_path, PathBuf::from);
                let store = IncidentStoreV1::load_or_default(&path)?;
                let Some(record) = store.incidents.into_iter().find(|r| r.id == args.id) else {
                    bail!("incident #{} not found in '{}'", args.id, path.display());
                };
                show_windows_toast(&record)?;
                Ok(CliOutput::none())
            }
            IncidentCommand::RegisterProtocol => {
                let command = register_uri_protocol()?;
                Ok(CliOutput::facet(ProtocolRegistrationReport {
                    scheme: crate::speedbump::PROTOCOL_SCHEME.to_string(),
                    command,
                }))
            }
            IncidentCommand::OpenUri(args) => {
                let id = parse_incident_uri(&args.uri)?;
                open_incident_in_terminal(id)?;
                Ok(CliOutput::none())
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
