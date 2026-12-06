use super::protected_root_path::ProtectedRootPath;
use super::response_action::ResponseAction;
use crate::paths::AppHome;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::env;
use std::fs::File;
use std::fs::{self};
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::process;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

pub const SPEEDBUMP_CONFIG_V1: u32 = 1;
pub const DEFAULT_RAMP_NAME: &str = "!000-speedbump";
pub const DEFAULT_FILE_COUNT: u32 = 10_000;
pub const DEFAULT_SERVICE_NAME: &str = "TeamySpeedbump";

static ATOMIC_SEQ: AtomicU64 = AtomicU64::new(1);

/// Version 1 persisted configuration for `teamy-speedbump`.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct SpeedbumpConfigV1 {
    pub version: u32,
    pub ramp_name: String,
    pub file_count: u32,
    pub response_action: ResponseAction,
    pub service_name: String,
    pub roots: Vec<ProtectedRootPath>,
    pub allowlisted_processes: Vec<String>,
}

impl Default for SpeedbumpConfigV1 {
    fn default() -> Self {
        let mut roots = Vec::new();
        if let Ok(profile) = env::var("USERPROFILE")
            && !profile.trim().is_empty()
        {
            roots.push(ProtectedRootPath::new(profile));
        }
        Self {
            version: SPEEDBUMP_CONFIG_V1,
            ramp_name: DEFAULT_RAMP_NAME.to_string(),
            file_count: DEFAULT_FILE_COUNT,
            response_action: ResponseAction::Suspend,
            service_name: DEFAULT_SERVICE_NAME.to_string(),
            roots,
            allowlisted_processes: vec!["teamy-speedbump.exe".to_string()],
        }
    }
}

impl SpeedbumpConfigV1 {
    /// Resolve the default config file path under `TEAMY_SPEEDBUMP_HOME_DIR`.
    ///
    /// # Errors
    /// Returns an error if the application home directory cannot be resolved.
    pub fn default_path() -> Result<PathBuf> {
        Ok(AppHome::resolve()?.file_path("config.json"))
    }

    /// Load a v1 config from `path`, failing closed on unknown fields or unsupported versions.
    ///
    /// # Errors
    /// Returns an error if reading, parsing, or version validation fails.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read speedbump config '{}'", path.display()))?;
        let cfg: Self = facet_json::from_str(&raw)
            .with_context(|| format!("failed to parse speedbump config '{}'", path.display()))?;
        if cfg.version != SPEEDBUMP_CONFIG_V1 {
            bail!(
                "unsupported speedbump config version {} (expected {})",
                cfg.version,
                SPEEDBUMP_CONFIG_V1
            );
        }
        Ok(cfg)
    }

    /// Load an existing config from `path` or return `Default::default()` if absent.
    ///
    /// # Errors
    /// Returns an error if the file exists but cannot be read or parsed.
    pub fn load_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::load(path)
    }

    /// Persist this config atomically via sibling temp file + sync + rename.
    ///
    /// # Errors
    /// Returns an error if serialization or atomic replacement fails.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        write_json_atomic(path, self)
    }

    /// Returns `true` if `process_name` matches any allowlisted executable name (case-insensitive).
    #[must_use]
    pub fn is_allowlisted(&self, process_name: &str) -> bool {
        let needle = process_name.trim().to_ascii_lowercase();
        self.allowlisted_processes
            .iter()
            .any(|allowed| allowed.trim().to_ascii_lowercase() == needle)
    }
}

pub(crate) fn write_json_atomic<T>(path: &Path, value: &T) -> Result<()>
where
    T: Facet<'static>,
{
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| {
            format!("failed to create directory '{}'", parent.display())
        })?;
    }
    let json = facet_json::to_string_pretty(value).wrap_err("failed to serialize JSON")?;
    let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("speedbump.json");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp-{}-{seq}", process::id()));
    let mut tmp = File::create(&tmp_path)
        .with_context(|| format!("failed to create temp file '{}'", tmp_path.display()))?;
    tmp.write_all(json.as_bytes())
        .with_context(|| format!("failed to write temp file '{}'", tmp_path.display()))?;
    tmp.write_all(b"\n")
        .with_context(|| format!("failed to finalize temp file '{}'", tmp_path.display()))?;
    tmp.sync_all()
        .with_context(|| format!("failed to sync temp file '{}'", tmp_path.display()))?;
    drop(tmp);
    if path.exists() {
        fs::remove_file(path)
            .with_context(|| format!("failed to replace '{}'", path.display()))?;
    }
    fs::rename(&tmp_path, path).with_context(|| {
        format!(
            "failed to rename '{}' to '{}'",
            tmp_path.display(),
            path.display()
        )
    })?;
    Ok(())
}
