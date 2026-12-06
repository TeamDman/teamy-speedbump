use crate::cli::output::CliOutput;
use crate::speedbump::IncidentStoreV1;
use crate::speedbump::SpeedbumpConfigV1;
use crate::speedbump::install_service;
use crate::speedbump::query_service_status;
use crate::speedbump::start_service;
use crate::speedbump::stop_service;
use crate::speedbump::uninstall_service;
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
    /// Register the auto-starting Windows Service (requires Administrator).
    Install(ServiceInstallArgs),
    /// Remove the Windows Service registration (requires Administrator).
    Uninstall,
    /// Start the installed Windows Service.
    Start,
    /// Stop the running Windows Service.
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
        let report = match self.command {
            ServiceCommand::Install(args) => {
                install_service(&cfg.service_name, &cfg_path, &incidents_path, args.force)?
            }
            ServiceCommand::Uninstall => uninstall_service(&cfg.service_name)?,
            ServiceCommand::Start => start_service(&cfg.service_name)?,
            ServiceCommand::Stop => stop_service(&cfg.service_name)?,
            ServiceCommand::Status => query_service_status(&cfg.service_name)?,
        };
        Ok(CliOutput::facet(report))
    }
}
