use crate::{ErrorKind, Uuid, codec::Escaped};
use alloc::{string::String, vec::Vec};
use core::fmt;
use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};

/// Opaque identity data. No key verification or lookup is performed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Identity {
    /// A 32-byte node identifier.
    NodeId([u8; 32]),
    /// A 32-byte peer identifier.
    PeerId([u8; 32]),
    /// A UUID, displayed as 32 hexadecimal digits.
    Uuid(Uuid),
    /// A named identifier with arbitrary nonempty bytes.
    Custom {
        /// Nonempty identifier type.
        kind: String,
        /// Raw identifier bytes.
        id: Vec<u8>,
    },
}

impl Identity {
    /// Borrow the original identifier bytes.
    pub fn id_bytes(&self) -> &[u8] {
        match self {
            Self::NodeId(b) | Self::PeerId(b) => b,
            Self::Custom { id, .. } => id,
            Self::Uuid(u) => u.as_bytes(),
        }
    }

    /// Encode the identifier in uppercase base32 without padding.
    pub fn to_base32(&self) -> String {
        BASE32_NOPAD.encode(self.id_bytes())
    }

    /// Encode the identifier in URL-safe base64 without padding.
    pub fn to_base64url(&self) -> String {
        BASE64URL_NOPAD.encode(self.id_bytes())
    }

    /// Decode a 32-byte node identifier.
    ///
    /// # Errors
    ///
    /// Rejects malformed or padded base32 and decoded lengths other than 32 bytes.
    pub fn from_base32_node(encoded: &str) -> Result<Self, ErrorKind> {
        decode_fixed(encoded).map(Self::NodeId)
    }

    /// Decode a 32-byte peer identifier.
    ///
    /// # Errors
    ///
    /// Uses the same rules as [`Self::from_base32_node`].
    pub fn from_base32_peer(encoded: &str) -> Result<Self, ErrorKind> {
        decode_fixed(encoded).map(Self::PeerId)
    }

    /// Decode an unpadded base32 identifier with a user-defined kind.
    ///
    /// # Errors
    ///
    /// Rejects an empty kind or payload, malformed base32 and padding.
    pub fn from_base32_custom(kind: impl Into<String>, encoded: &str) -> Result<Self, ErrorKind> {
        let kind = kind.into();
        if kind.is_empty() || encoded.is_empty() {
            return Err(ErrorKind::InvalidValue("custom identity"));
        }
        let id = BASE32_NOPAD
            .decode(encoded.as_bytes())
            .map_err(|_| ErrorKind::InvalidValue("base32 identity"))?;
        Ok(Self::Custom { kind, id })
    }
}

fn decode_fixed(encoded: &str) -> Result<[u8; 32], ErrorKind> {
    let mut bytes = [0; 32];
    if encoded.len() != BASE32_NOPAD.encode_len(bytes.len())
        || BASE32_NOPAD
            .decode_mut(encoded.as_bytes(), &mut bytes)
            .is_err()
    {
        return Err(ErrorKind::InvalidValue("32-byte base32 identifier"));
    }
    Ok(bytes)
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NodeId(_) => f.write_str("/node/")?,
            Self::PeerId(_) => f.write_str("/peer/")?,
            Self::Uuid(uuid) => return write!(f, "/uuid/{}", uuid.simple()),
            Self::Custom { kind, .. } => write!(f, "/identity/{}/", Escaped(kind))?,
        }
        BASE32_NOPAD.encode_display(self.id_bytes()).fmt(f)
    }
}
