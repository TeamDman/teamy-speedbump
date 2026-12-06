use crate::cli::output::CliOutput;
use crate::speedbump::IncidentStoreV1;
use crate::speedbump::SpeedbumpConfigV1;
use crate::speedbump::run_as_windows_service;
use crate::speedbump::run_etw_monitor;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use std::path::PathBuf;
use teamy_cancellation::CancellationScope;

/// Run the ETW kernel file tripwire daemon to intercept runaway deletes on configured ramps.
#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct WatchArgs {
    /// Run as the Windows Service entrypoint (invoked by Service Control Manager).
    #[facet(args::named, default)]
    pub service: bool,

    /// Explicit path to `config.json` (used by the Windows Service so `LocalSystem` shares user config).
    #[facet(args::named, default)]
    pub config: Option<String>,

    /// Explicit path to `incidents.json` (used by the Windows Service so `LocalSystem` shares incident logs).
    #[facet(args::named, default)]
    pub incidents: Option<String>,
}

impl WatchArgs {
    /// # Errors
    /// Returns an error if config loading or ETW monitoring fails.
    pub fn invoke(self, cancellation: &CancellationScope) -> eyre::Result<CliOutput> {
        let cfg_path = match self.config {
            Some(path) => PathBuf::from(path),
            None => SpeedbumpConfigV1::default_path()?,
        };
        let cfg = SpeedbumpConfigV1::load_or_default(&cfg_path)?;
        let incidents_path = match self.incidents {
            Some(path) => PathBuf::from(path),
            None => IncidentStoreV1::default_path()?,
        };
        if self.service {
            run_as_windows_service(cfg.service_name.clone(), cfg, incidents_path)?;
        } else {
            run_etw_monitor(&cfg, incidents_path, cancellation)?;
        }
        Ok(CliOutput::none())
    }
}
