use super::speedbump_ramp_path::SpeedbumpRampPath;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::ops::Deref;
use std::path::Path;
use std::path::PathBuf;

/// Validated directory root protected by a speedbump canary ramp (for example `%USERPROFILE%`).
#[derive(Facet, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[facet(proxy = String)]
pub struct ProtectedRootPath(PathBuf);

impl From<String> for ProtectedRootPath {
    fn from(value: String) -> Self {
        Self(PathBuf::from(value))
    }
}

impl From<&ProtectedRootPath> for String {
    fn from(value: &ProtectedRootPath) -> Self {
        value.0.to_string_lossy().into_owned()
    }
}

impl Deref for ProtectedRootPath {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for ProtectedRootPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl ProtectedRootPath {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }

    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        Self(path.to_path_buf())
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Canonicalize this root and strip the Windows `\\?\` extended-length prefix for clean matching.
    ///
    /// # Errors
    /// Returns an error if the directory does not exist, is not a directory, or cannot be canonicalized.
    pub fn canonicalize_existing(&self) -> Result<Self> {
        if !self.0.is_dir() {
            bail!(
                "protected root '{}' does not exist or is not a directory",
                self.0.display()
            );
        }
        let canon = self.0.canonicalize().with_context(|| {
            format!("failed to canonicalize protected root '{}'", self.0.display())
        })?;
        let raw = canon.to_string_lossy();
        let cleaned = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        Ok(Self(PathBuf::from(cleaned)))
    }

    /// Resolve the canary ramp directory beneath this protected root.
    #[must_use]
    pub fn ramp_dir(&self, ramp_name: &str) -> SpeedbumpRampPath {
        SpeedbumpRampPath::from_root_join(self.0.join(ramp_name))
    }
}
