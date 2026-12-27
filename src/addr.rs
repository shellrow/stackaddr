use crate::{Identity, Layer, MacAddr, Protocol, Segment, StackAddrError, validate::Validator};
use alloc::{string::String, vec::Vec};
use core::{fmt, net::IpAddr, slice};

/// An ordered, validated address or stack fragment.
///
/// Construct with [`StackAddr::builder`], [`StackAddr::new`] or `str::parse`.
/// The empty address is represented by the empty string.
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StackAddr(pub(crate) Vec<Segment>);

impl StackAddr {
    /// Validate an owned sequence, retaining its allocation.
    ///
    /// # Errors
    ///
    /// Returns the first invalid segment, layer inversion or protocol conflict.
    pub fn new(segments: Vec<Segment>) -> Result<Self, StackAddrError> {
        Validator::check_all(&segments)?;
        Ok(Self(segments))
    }

    /// Validate a slice and copy it into an address.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::new`], before copying any data.
    pub fn from_parts(segments: &[Segment]) -> Result<Self, StackAddrError> {
        Validator::check_all(segments)?;
        Ok(Self(segments.to_vec()))
    }

    /// Start a new stack.
    pub fn builder() -> StackAddrBuilder {
        StackAddrBuilder::default()
    }

    /// Reuse this address's storage for editing. Call [`StackAddrBuilder::build`] to validate.
    pub fn into_builder(self) -> StackAddrBuilder {
        StackAddrBuilder(self.0)
    }

    /// Concatenate two fragments in order.
    ///
    /// # Errors
    ///
    /// Returns an error at the first conflict in the combined sequence.
    ///
    /// ```
    /// use stackaddr::{ErrorKind, StackAddr};
    ///
    /// let prefix: StackAddr = "/tcp/443".parse().unwrap();
    /// let suffix: StackAddr = "/quic".parse().unwrap();
    /// let err = prefix.join(suffix).unwrap_err();
    /// assert_eq!(err.index(), 1);
    /// assert!(matches!(err.kind(), ErrorKind::Incompatible(_)));
    /// ```
    pub fn join(mut self, suffix: Self) -> Result<Self, StackAddrError> {
        Validator::check_all(self.iter().chain(&suffix))?;
        self.0.extend(suffix.0);
        Ok(self)
    }

    /// Borrow all segments in wire order.
    pub fn segments(&self) -> &[Segment] {
        &self.0
    }

    /// Consume the address and return its components.
    pub fn into_segments(self) -> Vec<Segment> {
        self.0
    }

    /// Number of segments, including annotations.
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the address has no segments.
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether the address has an exact match for this segment.
    pub fn contains(&self, segment: &Segment) -> bool {
        self.0.contains(segment)
    }

    /// Iterate over all segments.
    pub fn iter(&self) -> slice::Iter<'_, Segment> {
        self.0.iter()
    }

    /// Iterate over protocols without allocating a temporary list.
    pub fn protocols(&self) -> impl DoubleEndedIterator<Item = &Protocol> {
        self.iter().filter_map(Segment::as_protocol)
    }

    /// Iterate over the distinct layers present, from lowest to highest.
    pub fn layers(&self) -> impl Iterator<Item = Layer> + '_ {
        let mut previous = None;
        self.iter()
            .filter_map(Segment::layer)
            .filter(move |&current| previous.replace(current) != Some(current))
    }

    /// Iterate over all components at a layer, including L7 paths.
    pub fn at_layer(&self, layer: Layer) -> impl DoubleEndedIterator<Item = &Segment> {
        self.iter().filter(move |s| s.layer() == Some(layer))
    }

    /// Iterate over all identities in insertion order.
    pub fn identities(&self) -> impl DoubleEndedIterator<Item = &Identity> {
        self.iter().filter_map(|s| match s {
            Segment::Identity(id) => Some(id),
            _ => None,
        })
    }

    /// Iterate over decoded path components, preserving empty components.
    pub fn paths(&self) -> impl DoubleEndedIterator<Item = &str> {
        self.iter().filter_map(|s| match s {
            Segment::Path(path) => Some(path.as_str()),
            _ => None,
        })
    }

    /// Iterate over metadata, preserving repeated keys.
    pub fn metadata(&self) -> impl DoubleEndedIterator<Item = (&str, &str)> {
        self.iter().filter_map(|s| match s {
            Segment::Metadata(k, v) => Some((k.as_str(), v.as_str())),
            _ => None,
        })
    }

    /// The EUI-48 link address, if present.
    pub fn mac(&self) -> Option<MacAddr> {
        self.protocols().find_map(|p| match p {
            Protocol::Mac(mac) => Some(*mac),
            _ => None,
        })
    }
}

impl TryFrom<Vec<Segment>> for StackAddr {
    type Error = StackAddrError;
    fn try_from(value: Vec<Segment>) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl IntoIterator for StackAddr {
    type Item = Segment;
    type IntoIter = alloc::vec::IntoIter<Segment>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a StackAddr {
    type Item = &'a Segment;
    type IntoIter = slice::Iter<'a, Segment>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl fmt::Display for StackAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for seg in self {
            seg.fmt(f)?;
        }
        Ok(())
    }
}

/// A stack under construction. The full sequence is checked once at [`Self::build`].
#[derive(Debug, Default, Clone)]
#[must_use = "call build() to validate the stack"]
pub struct StackAddrBuilder(Vec<Segment>);

impl StackAddrBuilder {
    /// Append a protocol, identity or segment.
    pub fn with(mut self, segment: impl Into<Segment>) -> Self {
        self.0.push(segment.into());
        self
    }

    /// Append a literal IP address.
    pub fn with_ip(self, ip: impl Into<IpAddr>) -> Self {
        self.with(Protocol::from(ip.into()))
    }

    /// Append an unrestricted-family DNS selector.
    pub fn with_dns(self, name: impl Into<String>) -> Self {
        self.with(Protocol::Dns(name.into()))
    }

    /// Append a TCP endpoint.
    pub fn with_tcp(self, port: u16) -> Self {
        self.with(Protocol::Tcp(port))
    }

    /// Append a UDP endpoint.
    pub fn with_udp(self, port: u16) -> Self {
        self.with(Protocol::Udp(port))
    }

    /// Append one decoded path component.
    pub fn with_path(self, path: impl Into<String>) -> Self {
        self.with(Segment::Path(path.into()))
    }

    /// Append a decoded key-value pair.
    pub fn with_meta(self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.with(Segment::Metadata(key.into(), value.into()))
    }

    /// Edit the pending segments using standard vector operations.
    pub fn segments_mut(&mut self) -> &mut Vec<Segment> {
        &mut self.0
    }

    /// Validate the sequence and produce an address.
    ///
    /// # Errors
    ///
    /// Returns the first invalid component or combination, as in [`StackAddr::new`].
    pub fn build(self) -> Result<StackAddr, StackAddrError> {
        StackAddr::new(self.0)
    }
}
