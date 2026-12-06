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
    /// Resolve the default incidents directory under `TEAMY_SPEEDBUMP_HOME_DIR`.
    /// Each incident is persisted as its own atomic JSON file (`incident-000001.json`, ...).
    ///
    /// # Errors
    /// Returns an error if the application home directory cannot be resolved.
    pub fn default_path() -> Result<PathBuf> {
        Ok(AppHome::resolve()?.file_path("incidents"))
    }

    /// Load all incidents from a per-incident directory (or legacy single `incidents.json` file).
    ///
    /// # Errors
    /// Returns an error if reading or parsing fails.
    pub fn load_or_default(path: &Path) -> Result<Self> {
        if path.is_file() {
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
            return Ok(store);
        }

        let mut incidents = Vec::new();
        if path.is_dir() {
            for entry in fs::read_dir(path)
                .with_context(|| format!("failed to read incidents dir '{}'", path.display()))?
            {
                let Ok(entry) = entry else {
                    continue;
                };
                let item_path = entry.path();
                if item_path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(raw) = fs::read_to_string(&item_path)
                    && let Ok(record) = facet_json::from_str::<IncidentRecord>(&raw)
                {
                    incidents.push(record);
                }
            }
        }
        // Also merge any legacy `incidents.json` sibling if `path` is the new `incidents/` dir.
        if let Some(parent) = path.parent() {
            let legacy = parent.join("incidents.json");
            if legacy.is_file()
                && let Ok(raw) = fs::read_to_string(&legacy)
                && let Ok(legacy_store) = facet_json::from_str::<Self>(&raw)
            {
                for rec in legacy_store.incidents {
                    if !incidents.iter().any(|existing| existing.id == rec.id) {
                        incidents.push(rec);
                    }
                }
            }
        }

        incidents.sort_by_key(|rec| rec.id);
        let next_id = incidents
            .iter()
            .map(|rec| rec.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        Ok(Self {
            version: INCIDENT_STORE_V1,
            next_id,
            incidents,
        })
    }

    /// Persist a single incident record as its own atomic file (`incident-000001.json`)
    /// inside `dir_or_file`, preventing single-file corruption.
    ///
    /// # Errors
    /// Returns an error if creating the directory or atomically writing the file fails.
    pub fn save_single_incident(&self, dir_or_file: &Path, id: u64) -> Result<()> {
        if dir_or_file.extension().and_then(|e| e.to_str()) == Some("json") {
            return self.save_atomic(dir_or_file);
        }
        fs::create_dir_all(dir_or_file).with_context(|| {
            format!(
                "failed to create incidents directory '{}'",
                dir_or_file.display()
            )
        })?;
        let Some(rec) = self.incidents.iter().find(|r| r.id == id) else {
            return Ok(());
        };
        let file = dir_or_file.join(format!("incident-{id:06}.json"));
        write_json_atomic(&file, rec)
    }

    /// Persist all incidents (each as its own atomic file when `path` is a directory, or monolithic if `.json`).
    ///
    /// # Errors
    /// Returns an error if serialization or atomic replacement fails.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            return write_json_atomic(path, self);
        }
        fs::create_dir_all(path)
            .with_context(|| format!("failed to create incidents directory '{}'", path.display()))?;
        for rec in &self.incidents {
            let file = path.join(format!("incident-{:06}.json", rec.id));
            write_json_atomic(&file, rec)?;
        }
        Ok(())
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
