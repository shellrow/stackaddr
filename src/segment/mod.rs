mod identity;
mod protocol;

use crate::{Layer, codec::Escaped};
use alloc::string::String;
use core::fmt;
pub use identity::Identity;
pub use protocol::Protocol;

/// One component of an address. Annotations preserve insertion order.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Segment {
    /// A protocol or selector at a specific layer.
    Protocol(Protocol),
    /// An opaque, unverified identity.
    Identity(Identity),
    /// One resource path component, which may contain a literal slash.
    Path(String),
    /// A key and value. Repeated keys are allowed.
    Metadata(String, String),
}

impl Segment {
    /// The layer of a protocol or path. Identities and metadata are layer-neutral.
    pub const fn layer(&self) -> Option<Layer> {
        match self {
            Self::Protocol(p) => Some(p.layer()),
            Self::Path(_) => Some(Layer::Application),
            Self::Identity(_) | Self::Metadata(..) => None,
        }
    }

    /// Borrow the protocol if this is a protocol segment.
    pub const fn as_protocol(&self) -> Option<&Protocol> {
        match self {
            Self::Protocol(p) => Some(p),
            _ => None,
        }
    }
}

impl From<Protocol> for Segment {
    fn from(value: Protocol) -> Self {
        Self::Protocol(value)
    }
}

impl From<Identity> for Segment {
    fn from(value: Identity) -> Self {
        Self::Identity(value)
    }
}

impl fmt::Display for Segment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(p) => p.fmt(f),
            Self::Identity(i) => i.fmt(f),
            Self::Path(p) => write!(f, "/path/{}", Escaped(p)),
            Self::Metadata(k, v) => write!(f, "/meta/{}/{}", Escaped(k), Escaped(v)),
        }
    }
}
