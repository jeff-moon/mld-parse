//! Zero-copy **MLD** (Multicast Listener Discovery) parsing, serialization, and
//! [`etherparse::PacketBuilder`] support for MLDv1 (RFC 2710) and MLDv2
//! (RFC 3810), structured in the exact same style as [`etherparse::igmp`] /
//! [`etherparse::IgmpSlice`] / [`etherparse::IgmpHeader`].

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod mld;
mod mld_header;
mod mld_slice;
mod mld_type;

pub use mld_header::*;
pub use mld_slice::*;
pub use mld_type::*;

pub mod packet_builder;
pub use packet_builder::*;

#[cfg(all(doctest, feature = "std"))]
#[doc = include_str!("../README.md")]
mod readme_doctests {}

/// Helper function for reading a big-endian `u16` from a raw pointer.
///
/// # Safety
///
/// Caller must ensure `ptr` is valid for reads of 2 bytes.
#[inline]
pub(crate) unsafe fn get_unchecked_be_u16(ptr: *const u8) -> u16 {
    u16::from_be_bytes([*ptr, *ptr.add(1)])
}
