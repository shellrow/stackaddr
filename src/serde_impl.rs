use crate::{Identity, Protocol, Segment, StackAddr};
use core::{fmt, marker::PhantomData, str::FromStr};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};

// Parse directly from the deserializer's buffer when available.
struct Text<T>(PhantomData<T>);

impl<T: FromStr<Err: fmt::Display>> de::Visitor<'_> for Text<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a stackaddr string")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<T, E> {
        value.parse().map_err(E::custom)
    }
}

// Standalone components can also be constructed as unchecked enum values.
macro_rules! text_serde {
    ($ty:ty $(, $check:path)?) => {
        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                $( $check(self).map_err(ser::Error::custom)?; )?
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                deserializer.deserialize_str(Text(PhantomData))
            }
        }
    };
}

text_serde!(StackAddr);
text_serde!(Segment, Segment::validate);
text_serde!(Protocol, Protocol::validate);
text_serde!(Identity, Identity::validate);
