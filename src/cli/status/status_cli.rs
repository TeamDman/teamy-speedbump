use crate::cli::output::CliOutput;
use crate::speedbump::IncidentStatus;
use crate::speedbump::IncidentStoreV1;
use crate::speedbump::RampEnsureRequest;
use crate::speedbump::RampIntegrityReport;
use crate::speedbump::ResponseAction;
use crate::speedbump::SpeedbumpConfigV1;
use crate::speedbump::WindowsServiceStatus;
use crate::speedbump::query_service_status;
use arbitrary::Arbitrary;
use facet::Facet;
use teamy_cancellation::CancellationScope;

/// Show read-only status of the Windows Service, active suspended incidents, and ramp integrity.
#[derive(Facet, Arbitrary, Debug, Default, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct StatusArgs {}

#[derive(Facet, Debug)]
struct SpeedbumpStatusReport {
    pub service_name: String,
    pub service_status: WindowsServiceStatus,
    pub response_action: ResponseAction,
    pub active_suspended_incidents: u64,
    pub total_incidents: u64,
    pub all_ramps_intact: bool,
    pub ramps: Vec<RampIntegrityReport>,
}

impl StatusArgs {
    /// # Errors
    /// Returns an error if config, incidents, service status, or ramp inspection fails.
    pub fn invoke(self, cancellation: &CancellationScope) -> eyre::Result<CliOutput> {
        let cfg_path = SpeedbumpConfigV1::default_path()?;
        let cfg = SpeedbumpConfigV1::load_or_default(&cfg_path)?;
        let service_status = query_service_status(&cfg.service_name)
            .map(|r| r.status)
            .unwrap_or(WindowsServiceStatus::Unknown);

        let incidents_path = IncidentStoreV1::default_path()?;
        let store = IncidentStoreV1::load_or_default(&incidents_path)?;
        let active_suspended_incidents = store
            .incidents
            .iter()
            .filter(|inc| inc.status == IncidentStatus::Suspended)
            .count() as u64;
        let total_incidents = store.incidents.len() as u64;

        let mut ramps = Vec::with_capacity(cfg.roots.len());
        for root in cfg.roots {
            let req = RampEnsureRequest {
                root,
                ramp_name: cfg.ramp_name.clone(),
                file_count: cfg.file_count,
            };
            ramps.push(req.check_integrity(cancellation)?);
        }
        let all_ramps_intact = !ramps.is_empty() && ramps.iter().all(|r| r.intact);

        Ok(CliOutput::facet(SpeedbumpStatusReport {
            service_name: cfg.service_name,
            service_status,
            response_action: cfg.response_action,
            active_suspended_incidents,
            total_incidents,
            all_ramps_intact,
            ramps,
        }))
    }
}
