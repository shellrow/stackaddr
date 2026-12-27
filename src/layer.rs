use crate::ErrorKind;
use core::fmt;

/// The role of a component in a stack, ordered from link to application.
///
/// These are addressing conventions. For example, DNS selects a host at L3
/// and QUIC establishes a session above a UDP endpoint at L5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Layer {
    /// Link addresses and VLAN tags.
    Link = 2,
    /// Network addresses and host selectors.
    Network = 3,
    /// Transport endpoints.
    Transport = 4,
    /// Sessions established over a transport.
    Session = 5,
    /// Security and representation negotiation.
    Presentation = 6,
    /// Application protocols and resources.
    Application = 7,
}

impl Layer {
    /// All layers in ascending order.
    pub const ALL: [Self; 6] = [
        Self::Link,
        Self::Network,
        Self::Transport,
        Self::Session,
        Self::Presentation,
        Self::Application,
    ];

    /// Numeric layer designation, from 2 through 7.
    pub const fn number(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for Layer {
    type Error = ErrorKind;

    fn try_from(number: u8) -> Result<Self, Self::Error> {
        Self::ALL
            .into_iter()
            .find(|l| l.number() == number)
            .ok_or(ErrorKind::InvalidValue("layer"))
    }
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "L{}", self.number())
    }
}
