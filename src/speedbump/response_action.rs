use arbitrary::Arbitrary;
use facet::Facet;

/// Action taken by the speedbump daemon when a non-allowlisted process attempts a destructive
/// filesystem operation inside a canary ramp.
#[derive(Arbitrary, Facet, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum ResponseAction {
    /// Immediately freeze the offending process tree (`NtSuspendProcess`) so it can be inspected,
    /// resumed (`incident resume`), or terminated (`incident kill`).
    #[default]
    Suspend,
    /// Immediately terminate the offending process tree (`TerminateProcess`).
    Kill,
    /// Record the incident and emit a warning without suspending or killing the process.
    LogOnly,
}
