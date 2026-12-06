use facet::Facet;
use jiff::Error as JiffError;
use jiff::Timestamp;
use std::ops::Deref;
use std::str::FromStr;

/// UTC timestamp domain wrapper backed by `jiff::Timestamp`, serialized as RFC 3339.
#[derive(Facet, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[facet(proxy = String)]
pub struct SpeedbumpTimestamp(#[facet(opaque)] Timestamp);

impl SpeedbumpTimestamp {
    #[must_use]
    pub fn now() -> Self {
        Self(Timestamp::now())
    }
}

impl Deref for SpeedbumpTimestamp {
    type Target = Timestamp;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl TryFrom<String> for SpeedbumpTimestamp {
    type Error = JiffError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Timestamp::from_str(&value).map(Self)
    }
}

impl From<&SpeedbumpTimestamp> for String {
    fn from(value: &SpeedbumpTimestamp) -> Self {
        value.0.to_string()
    }
}
