use facet::Facet;
use std::ops::Deref;
use std::path::Path;
use std::path::PathBuf;

/// Directory path of an individual speedbump canary ramp (e.g. `C:\Users\Teamy\!000-speedbump`).
#[derive(Facet, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[facet(proxy = String)]
pub struct SpeedbumpRampPath(PathBuf);

impl From<String> for SpeedbumpRampPath {
    fn from(value: String) -> Self {
        Self(PathBuf::from(value))
    }
}

impl From<&SpeedbumpRampPath> for String {
    fn from(value: &SpeedbumpRampPath) -> Self {
        value.0.to_string_lossy().into_owned()
    }
}

impl Deref for SpeedbumpRampPath {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for SpeedbumpRampPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl SpeedbumpRampPath {
    pub(crate) fn from_root_join(path: PathBuf) -> Self {
        Self(path)
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Lowercase normalized DOS prefix with trailing backslash for fast ETW path matching.
    #[must_use]
    pub fn normalized_prefix_lower(&self) -> String {
        let raw = self.0.to_string_lossy();
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        let mut norm = stripped.replace('/', "\\").to_ascii_lowercase();
        if !norm.ends_with('\\') {
            norm.push('\\');
        }
        norm
    }
}
