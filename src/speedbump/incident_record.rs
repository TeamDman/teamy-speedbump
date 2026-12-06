use super::response_action::ResponseAction;
use super::speedbump_config_v1::write_json_atomic;
use super::speedbump_timestamp::SpeedbumpTimestamp;
use crate::paths::AppHome;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

pub const INCIDENT_STORE_V1: u32 = 1;

/// Current lifecycle status of a recorded speedbump incident.
#[derive(Facet, Clone, Copy, Debug, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum IncidentStatus {
    Suspended,
    Resumed,
    Killed,
    LoggedOnly,
}

/// Forensic record captured when a process triggers a destructive operation on a speedbump ramp.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct IncidentRecord {
    pub id: u64,
    pub timestamp: SpeedbumpTimestamp,
    pub pid: u32,
    pub affected_pids: Vec<u32>,
    pub parent_pid: Option<u32>,
    pub process_name: String,
    pub process_exe: Option<String>,
    pub triggered_path: String,
    pub operation: String,
    pub action_taken: ResponseAction,
    pub status: IncidentStatus,
}

/// Version 1 persisted incident log store.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct IncidentStoreV1 {
    pub version: u32,
    pub next_id: u64,
    pub incidents: Vec<IncidentRecord>,
}

impl Default for IncidentStoreV1 {
    fn default() -> Self {
        Self {
            version: INCIDENT_STORE_V1,
            next_id: 1,
            incidents: Vec::new(),
        }
    }
}

impl IncidentStoreV1 {
    /// Resolve the default incident store path under `TEAMY_SPEEDBUMP_HOME_DIR`.
    ///
    /// # Errors
    /// Returns an error if the application home directory cannot be resolved.
    pub fn default_path() -> Result<PathBuf> {
        Ok(AppHome::resolve()?.file_path("incidents.json"))
    }

    /// Load existing incidents from `path`, or initialize an empty store if absent.
    ///
    /// # Errors
    /// Returns an error if reading, parsing, or version validation fails.
    pub fn load_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read incident store '{}'", path.display()))?;
        let store: Self = facet_json::from_str(&raw)
            .with_context(|| format!("failed to parse incident store '{}'", path.display()))?;
        if store.version != INCIDENT_STORE_V1 {
            bail!(
                "unsupported incident store version {} (expected {})",
                store.version,
                INCIDENT_STORE_V1
            );
        }
        Ok(store)
    }

    /// Persist the incident store atomically.
    ///
    /// # Errors
    /// Returns an error if serialization or atomic replacement fails.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        write_json_atomic(path, self)
    }

    /// Append a new incident and assign its monotonically increasing ID.
    pub fn push(&mut self, mut record: IncidentRecord) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        record.id = id;
        self.incidents.push(record);
        id
    }
}
