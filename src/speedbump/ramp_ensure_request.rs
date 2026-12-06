use super::protected_root_path::ProtectedRootPath;
use super::speedbump_ramp_path::SpeedbumpRampPath;
use eyre::Context;
use eyre::Result;
use facet::Facet;
use std::fs;
use std::path::Path;
use teamy_cancellation::CancellationScope;

const BUCKET_COUNT: u32 = 100;
const CANARY_PAYLOAD: &[u8] = b"teamy-speedbump sacrificial canary file - do not delete\n";

/// Serializable request to create or verify a sacrificial canary ramp under a protected root.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct RampEnsureRequest {
    pub root: ProtectedRootPath,
    pub ramp_name: String,
    pub file_count: u32,
}

/// Summary report emitted after ensuring a speedbump canary ramp.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
pub struct RampEnsureReport {
    pub root: ProtectedRootPath,
    pub ramp_path: SpeedbumpRampPath,
    pub target_file_count: u32,
    pub created_this_run: u32,
    pub already_present: u32,
}

/// Read-only integrity report for a single speedbump canary ramp.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
pub struct RampIntegrityReport {
    pub root: ProtectedRootPath,
    pub ramp_path: SpeedbumpRampPath,
    pub target_file_count: u32,
    pub present_file_count: u32,
    pub missing_file_count: u32,
    pub intact: bool,
}

impl RampEnsureRequest {
    /// Inspect ramp integrity read-only without creating or modifying any files.
    ///
    /// # Errors
    /// Returns an error if the root cannot be resolved or cancellation occurs.
    pub fn check_integrity(&self, cancellation: &CancellationScope) -> Result<RampIntegrityReport> {
        let root = self
            .root
            .canonicalize_existing()
            .unwrap_or_else(|_| self.root.clone());
        let ramp_path = root.ramp_dir(&self.ramp_name);
        let buckets = self.file_count.clamp(1, BUCKET_COUNT);
        let mut present_file_count: u32 = 0;

        for idx in 0..self.file_count {
            if idx % 256 == 0 {
                cancellation.bail_if_cancelled()?;
            }
            let bucket = idx % buckets;
            let file_path = ramp_path
                .as_path()
                .join(format!("b{bucket:02}"))
                .join(format!("c{idx:05}.tmp"));
            if file_path.exists() {
                present_file_count = present_file_count.saturating_add(1);
            }
        }

        let missing_file_count = self.file_count.saturating_sub(present_file_count);
        Ok(RampIntegrityReport {
            root,
            ramp_path,
            target_file_count: self.file_count,
            present_file_count,
            missing_file_count,
            intact: missing_file_count == 0,
        })
    }
    /// Ensure `<root>/<ramp_name>` exists, is marked hidden on Windows, and contains `file_count`
    /// tiny canary files distributed across 100 subfolders (`b00`..`b99`).
    ///
    /// # Errors
    /// Returns an error if the root is invalid, directory/file creation fails, or cancellation occurs.
    pub fn execute(&self, cancellation: &CancellationScope) -> Result<RampEnsureReport> {
        let root = self.root.canonicalize_existing()?;
        let ramp_path = root.ramp_dir(&self.ramp_name);
        fs::create_dir_all(ramp_path.as_path()).with_context(|| {
            format!(
                "failed to create speedbump ramp '{}'",
                ramp_path.as_path().display()
            )
        })?;
        mark_hidden_windows(ramp_path.as_path())?;

        // Write a human-readable README marker inside the ramp.
        let marker = ramp_path.as_path().join("README-SPEEDBUMP.txt");
        if !marker.exists() {
            fs::write(
                &marker,
                "This directory is a teamy-speedbump runaway-process tripwire.\r\n\
                 Any process attempting to delete files here will be suspended or terminated.\r\n",
            )
            .with_context(|| format!("failed to write marker '{}'", marker.display()))?;
        }

        let buckets = self.file_count.clamp(1, BUCKET_COUNT);
        for bucket in 0..buckets {
            cancellation.bail_if_cancelled()?;
            let bucket_dir = ramp_path.as_path().join(format!("b{bucket:02}"));
            if !bucket_dir.exists() {
                fs::create_dir_all(&bucket_dir).with_context(|| {
                    format!(
                        "failed to create speedbump bucket '{}'",
                        bucket_dir.display()
                    )
                })?;
            }
        }

        let mut created_this_run: u32 = 0;
        let mut already_present: u32 = 0;

        for idx in 0..self.file_count {
            if idx % 256 == 0 {
                cancellation.bail_if_cancelled()?;
            }
            let bucket = idx % buckets;
            let file_path = ramp_path
                .as_path()
                .join(format!("b{bucket:02}"))
                .join(format!("c{idx:05}.tmp"));
            if file_path.exists() {
                already_present = already_present.saturating_add(1);
            } else {
                fs::write(&file_path, CANARY_PAYLOAD).with_context(|| {
                    format!("failed to create canary file '{}'", file_path.display())
                })?;
                created_this_run = created_this_run.saturating_add(1);
            }
        }

        Ok(RampEnsureReport {
            root,
            ramp_path,
            target_file_count: self.file_count,
            created_this_run,
            already_present,
        })
    }
}

#[cfg(windows)]
fn mark_hidden_windows(path: &Path) -> Result<()> {
    use std::iter::once;
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_HIDDEN;
    use windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES;
    use windows::Win32::Storage::FileSystem::GetFileAttributesW;
    use windows::Win32::Storage::FileSystem::INVALID_FILE_ATTRIBUTES;
    use windows::Win32::Storage::FileSystem::SetFileAttributesW;
    use windows::core::PCWSTR;

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(once(0)).collect();
    // SAFETY: `wide` is a valid null-terminated UTF-16 path.
    let current = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if current == INVALID_FILE_ATTRIBUTES {
        return Ok(());
    }
    let updated = current | FILE_ATTRIBUTE_HIDDEN.0;
    if updated != current {
        // SAFETY: `wide` is a valid null-terminated UTF-16 path.
        unsafe { SetFileAttributesW(PCWSTR(wide.as_ptr()), FILE_FLAGS_AND_ATTRIBUTES(updated)) }
            .with_context(|| {
                format!(
                    "failed to set hidden attribute on speedbump ramp '{}'",
                    path.display()
                )
            })?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn mark_hidden_windows(_path: &Path) -> Result<()> {
    Ok(())
}
