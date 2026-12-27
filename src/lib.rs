#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![doc = include_str!("../README.md")]

extern crate alloc;

mod addr;
mod codec;
mod endpoint;
mod error;
mod layer;
mod segment;
#[cfg(feature = "serde")]
mod serde_impl;
mod validate;

pub use addr::{StackAddr, StackAddrBuilder};
pub use endpoint::{DnsFamily, Host, Transport};
pub use error::{ErrorKind, StackAddrError};
pub use layer::Layer;
pub use mac_addr::{MacAddr, MacAddr8};
pub use segment::{Identity, Protocol, Segment};
pub use uuid::Uuid;
