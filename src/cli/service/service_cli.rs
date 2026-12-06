use crate::cli::output::CliOutput;
use crate::speedbump::IncidentStoreV1;
use crate::speedbump::ServiceOperationReport;
use crate::speedbump::SpeedbumpConfigV1;
use crate::speedbump::WindowsServiceStatus;
use crate::speedbump::install_service;
use crate::speedbump::query_service_status;
use crate::speedbump::relaunch_elevated_if_needed;
use crate::speedbump::start_service;
use crate::speedbump::stop_service;
use crate::speedbump::uninstall_service;
use crate::speedbump::upgrade_service;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;

/// Install, uninstall, start, stop, or inspect the `TeamySpeedbump` Windows Service.
#[derive(Facet, Arbitrary, Debug, PartialEq)]
pub struct ServiceArgs {
    #[facet(args::subcommand)]
    pub command: ServiceCommand,
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum ServiceCommand {
    /// Register the auto-starting Windows Service (self-elevates via UAC if needed).
    Install(ServiceInstallArgs),
    /// Stop, restage binary into `Program Files`, reinstall, and restart the Windows Service (self-elevates via UAC if needed).
    Upgrade,
    /// Remove the Windows Service registration (self-elevates via UAC if needed).
    Uninstall,
    /// Start the installed Windows Service (self-elevates via UAC if needed).
    Start,
    /// Stop the running Windows Service (self-elevates via UAC if needed).
    Stop,
    /// Query the current Windows Service state.
    Status,
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ServiceInstallArgs {
    /// Replace an existing service registration if already installed.
    #[facet(args::named, default)]
    pub force: bool,
}

impl ServiceArgs {
    /// # Errors
    /// Returns an error if config loading or Windows Service Control Manager calls fail.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let cfg_path = SpeedbumpConfigV1::default_path()?;
        let cfg = SpeedbumpConfigV1::load_or_default(&cfg_path)?;
        let incidents_path = IncidentStoreV1::default_path()?;
        let needs_elevation = !matches!(self.command, ServiceCommand::Status);
        if needs_elevation && relaunch_elevated_if_needed()? {
            return Ok(CliOutput::facet(ServiceOperationReport {
                service_name: cfg.service_name,
                status: WindowsServiceStatus::Unknown,
                binary_path: Some("relaunched elevated via UAC".to_string()),
            }));
        }
        let report = match self.command {
            ServiceCommand::Install(args) => {
                install_service(&cfg.service_name, &cfg_path, &incidents_path, args.force)?
            }
            ServiceCommand::Upgrade => upgrade_service(&cfg.service_name, &cfg_path, &incidents_path)?,
            ServiceCommand::Uninstall => uninstall_service(&cfg.service_name)?,
            ServiceCommand::Start => start_service(&cfg.service_name)?,
            ServiceCommand::Stop => stop_service(&cfg.service_name)?,
            ServiceCommand::Status => query_service_status(&cfg.service_name)?,
        };
        Ok(CliOutput::facet(report))
    }
}
