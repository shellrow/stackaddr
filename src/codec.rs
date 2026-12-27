use crate::{
    ErrorKind, Identity, MacAddr, MacAddr8, Protocol, Segment, StackAddr, StackAddrError, Uuid,
    validate::Validator,
};
use alloc::{string::String, vec::Vec};
use core::{
    fmt,
    str::{FromStr, Split},
};

pub(crate) struct Escaped<'a>(pub &'a str);

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Write contiguous ASCII runs directly. Each split is at a UTF-8 boundary.
        let mut start = 0;
        for (offset, ch) in self.0.char_indices() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~') {
                continue;
            }
            if start < offset {
                f.write_str(&self.0[start..offset])?;
            }
            start = offset + ch.len_utf8();
            for byte in self.0.as_bytes()[offset..start].iter() {
                write!(f, "%{byte:02X}")?;
            }
        }
        f.write_str(&self.0[start..])
    }
}

fn hex_digit(byte: Option<u8>) -> Result<u8, ErrorKind> {
    match byte {
        Some(b @ b'0'..=b'9') => Ok(b - b'0'),
        Some(b @ b'A'..=b'F') => Ok(b - b'A' + 10),
        Some(b @ b'a'..=b'f') => Ok(b - b'a' + 10),
        _ => Err(ErrorKind::InvalidEscape),
    }
}

fn decode(raw: &str) -> Result<String, ErrorKind> {
    if !raw.contains('%') {
        return Ok(raw.into());
    }
    let mut bytes = raw.bytes();
    let mut value = Vec::with_capacity(raw.len());
    while let Some(byte) = bytes.next() {
        value.push(if byte == b'%' {
            hex_digit(bytes.next())? << 4 | hex_digit(bytes.next())?
        } else {
            byte
        });
    }
    String::from_utf8(value).map_err(|_| ErrorKind::InvalidEscape)
}

pub(crate) struct Fields<'a>(Split<'a, char>);

impl<'a> Fields<'a> {
    fn new(text: &'a str) -> Result<Self, StackAddrError> {
        let body = text
            .strip_prefix('/')
            .ok_or_else(|| StackAddrError::new(0, ErrorKind::InvalidSyntax))?;
        Ok(Self(body.split('/')))
    }

    fn raw(&mut self, field: &'static str) -> Result<&'a str, ErrorKind> {
        self.0.next().ok_or(ErrorKind::MissingPart(field))
    }

    pub(crate) fn text(&mut self, field: &'static str) -> Result<String, ErrorKind> {
        decode(self.raw(field)?)
    }

    pub(crate) fn parsed<T: FromStr>(&mut self, field: &'static str) -> Result<T, ErrorKind> {
        self.raw(field)?
            .parse()
            .map_err(|_| ErrorKind::InvalidValue(field))
    }

    pub(crate) fn number<T: FromStr>(&mut self, field: &'static str) -> Result<T, ErrorKind> {
        let raw = self.raw(field)?;
        if !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ErrorKind::InvalidValue(field));
        }
        raw.parse().map_err(|_| ErrorKind::InvalidValue(field))
    }

    pub(crate) fn mac(&mut self, field: &'static str) -> Result<MacAddr, ErrorKind> {
        MacAddr::try_from_hex_format(self.raw(field)?).map_err(|_| ErrorKind::InvalidValue(field))
    }

    pub(crate) fn mac8(&mut self, field: &'static str) -> Result<MacAddr8, ErrorKind> {
        MacAddr8::try_from_hex_format(self.raw(field)?).map_err(|_| ErrorKind::InvalidValue(field))
    }

    fn segment(&mut self, tag: &str) -> Result<Segment, ErrorKind> {
        Ok(match tag {
            "" => return Err(ErrorKind::InvalidSyntax),
            "meta" => Segment::Metadata(self.text("metadata key")?, self.text("metadata value")?),
            "path" => Segment::Path(self.text("path")?),
            "node" => Identity::from_base32_node(self.raw("node id")?)?.into(),
            "peer" => Identity::from_base32_peer(self.raw("peer id")?)?.into(),
            "identity" => Identity::from_base32_custom(
                self.text("identity kind")?,
                self.raw("identity data")?,
            )?
            .into(),
            "uuid" => Identity::Uuid(self.parsed::<Uuid>("uuid")?).into(),
            _ => Protocol::parse_fields(tag, self)?.into(),
        })
    }
}

impl FromStr for StackAddr {
    type Err = StackAddrError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.is_empty() {
            return Ok(Self::default());
        }
        let mut fields = Fields::new(text)?;
        let mut validator = Validator::default();
        let mut segments = Vec::new();
        while let Some(tag) = fields.0.next() {
            let index = segments.len();
            let segment = fields
                .segment(tag)
                .map_err(|kind| StackAddrError::new(index, kind))?;
            validator
                .check(&segment)
                .map_err(|kind| StackAddrError::new(index, kind))?;
            segments.push(segment);
        }
        Ok(Self(segments))
    }
}

impl FromStr for Segment {
    type Err = StackAddrError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut fields = Fields::new(text)?;
        let tag = fields.0.next().unwrap_or_default();
        let segment = fields
            .segment(tag)
            .map_err(|kind| StackAddrError::new(0, kind))?;
        segment
            .validate()
            .map_err(|kind| StackAddrError::new(0, kind))?;
        if fields.0.next().is_some() {
            return Err(StackAddrError::new(
                1,
                ErrorKind::InvalidValue("extra segment"),
            ));
        }
        Ok(segment)
    }
}

impl FromStr for Protocol {
    type Err = StackAddrError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.parse()? {
            Segment::Protocol(p) => Ok(p),
            _ => Err(StackAddrError::new(0, ErrorKind::InvalidValue("protocol"))),
        }
    }
}

impl FromStr for Identity {
    type Err = StackAddrError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.parse()? {
            Segment::Identity(id) => Ok(id),
            _ => Err(StackAddrError::new(0, ErrorKind::InvalidValue("identity"))),
        }
    }
}
