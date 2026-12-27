use crate::Layer;
use alloc::string::String;
use core::fmt;

/// A syntax or validation error and its position in the address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackAddrError {
    index: usize,
    kind: ErrorKind,
}

impl StackAddrError {
    pub(crate) fn new(index: usize, kind: ErrorKind) -> Self {
        Self { index, kind }
    }

    /// Zero-based segment index. A tag and its arguments count as one segment.
    /// A missing segment can point just past the last segment.
    pub const fn index(&self) -> usize {
        self.index
    }

    /// Machine-readable cause.
    pub const fn kind(&self) -> &ErrorKind {
        &self.kind
    }
}

/// Why a component or a stack was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A leading slash or another structural delimiter was missing.
    InvalidSyntax,
    /// An argument is missing.
    MissingPart(&'static str),
    /// An unrecognized tag. Use explicit path or extension segments for user data.
    UnknownProtocol(String),
    /// Invalid data for the named field.
    InvalidValue(&'static str),
    /// A percent escape or the decoded UTF-8 was malformed.
    InvalidEscape,
    /// A lower layer followed a higher layer.
    LayerOrder {
        /// Last layer seen.
        previous: Layer,
        /// Layer that violated the order.
        current: Layer,
    },
    /// A singleton component appeared twice.
    Duplicate(&'static str),
    /// The supplied components are incompatible.
    Incompatible(&'static str),
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSyntax => f.write_str("expected a slash followed by a segment tag"),
            Self::MissingPart(field) => write!(f, "missing {field}"),
            Self::UnknownProtocol(tag) => write!(f, "unknown protocol {tag:?}"),
            Self::InvalidValue(field) => write!(f, "invalid {field}"),
            Self::InvalidEscape => f.write_str("invalid percent encoding or UTF-8"),
            Self::LayerOrder { previous, current } => {
                write!(f, "{current} cannot follow {previous}")
            }
            Self::Duplicate(field) => write!(f, "duplicate {field}"),
            Self::Incompatible(reason) => f.write_str(reason),
        }
    }
}

impl fmt::Display for StackAddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "segment {}: {}", self.index, self.kind)
    }
}

impl core::error::Error for ErrorKind {}
impl core::error::Error for StackAddrError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.kind)
    }
}
