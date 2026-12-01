//! Extensions for [`etherparse::PacketBuilder`] adding `.mld(...)` and
//! `.mld_header(...)` builder steps.
//!
//! # Example
//!
//! ```
//! use etherparse::PacketBuilder;
//! use mld_parse::{mld, MldType, PacketBuilderIpExt};
//!
//! let builder = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [0x33, 0x33, 0, 0, 0, 1])
//!     .ipv6(
//!         [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
//!         [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
//!         1,
//!     )
//!     .mld(MldType::ListenerQuery(mld::ListenerQueryType {
//!         max_response_delay: 10_000,
//!         multicast_address: [0; 16].into(),
//!     }));
//!
//! let mut result = Vec::with_capacity(builder.size(0));
//! builder.write(&mut result, &[]).unwrap();
//! ```

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use arrayvec::ArrayVec;
#[cfg(feature = "alloc")]
use etherparse::err::packet::BuildVecWriteError;
#[cfg(feature = "std")]
use etherparse::err::packet::BuildWriteError;
use etherparse::{err::packet::BuildSliceWriteError, Icmpv6Header, IpHeaders, PacketBuilderStep};

use crate::{MldHeader, MldType};

#[cfg(not(feature = "alloc"))]
const NO_STD_STACK_BUF_LEN: usize = 1500;

/// Extension methods on [`etherparse::PacketBuilderStep<IpHeaders>`] for
/// building MLD packets.
pub trait PacketBuilderIpExt {
    /// Adds an MLD header (checksum is calculated automatically during serialization).
    fn mld(self, mld_type: MldType) -> MldPacketBuilder;

    /// Adds an MLD header (the `checksum` field is ignored and recalculated
    /// automatically during serialization).
    fn mld_header(self, mld_header: MldHeader) -> MldPacketBuilder;
}

impl PacketBuilderIpExt for PacketBuilderStep<IpHeaders> {
    fn mld(self, mld_type: MldType) -> MldPacketBuilder {
        self.mld_header(MldHeader::new(mld_type))
    }

    fn mld_header(self, mut mld_header: MldHeader) -> MldPacketBuilder {
        mld_header.checksum = 0;
        let bytes = mld_header.to_bytes();
        let type_u8 = bytes[0];
        let code_u8 = bytes[1];
        let bytes4to7 = [bytes[4], bytes[5], bytes[6], bytes[7]];

        let mut extra_header = ArrayVec::new();
        if bytes.len() > 8 {
            let _ = extra_header.try_extend_from_slice(&bytes[8..]);
        }

        MldPacketBuilder {
            inner: self.icmpv6_raw(type_u8, code_u8, bytes4to7),
            extra_header,
        }
    }
}

/// Packet builder step for serializing an MLD packet with automatic IPv6
/// length and ICMPv6 checksum calculation.
pub struct MldPacketBuilder {
    inner: PacketBuilderStep<Icmpv6Header>,
    /// Bytes `8..header_len` of the MLD header (up to 20 bytes for MLDv2 Query).
    extra_header: ArrayVec<u8, 20>,
}

impl MldPacketBuilder {
    /// Returns the total serialized size of the packet in bytes given the
    /// length of the MLD payload (e.g. MLDv2 source addresses or multicast
    /// address records).
    #[inline]
    pub fn size(&self, payload_size: usize) -> usize {
        self.inner.size(self.extra_header.len() + payload_size)
    }

    /// Writes all headers (link, IPv6, MLD) and the MLD payload to `writer`.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    pub fn write<T: std::io::Write + Sized>(
        self,
        writer: &mut T,
        payload: &[u8],
    ) -> Result<(), BuildWriteError> {
        if self.extra_header.is_empty() {
            self.inner.write(writer, payload)
        } else if payload.is_empty() {
            self.inner.write(writer, self.extra_header.as_slice())
        } else {
            let mut combined = Vec::with_capacity(self.extra_header.len() + payload.len());
            combined.extend_from_slice(self.extra_header.as_slice());
            combined.extend_from_slice(payload);
            self.inner.write(writer, &combined)
        }
    }

    /// Writes all headers and the MLD payload to a [`Vec<u8>`].
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn write_to_vec(
        self,
        buffer: &mut Vec<u8>,
        payload: &[u8],
    ) -> Result<(), BuildVecWriteError> {
        if self.extra_header.is_empty() {
            self.inner.write_to_vec(buffer, payload)
        } else if payload.is_empty() {
            self.inner
                .write_to_vec(buffer, self.extra_header.as_slice())
        } else {
            let mut combined = Vec::with_capacity(self.extra_header.len() + payload.len());
            combined.extend_from_slice(self.extra_header.as_slice());
            combined.extend_from_slice(payload);
            self.inner.write_to_vec(buffer, &combined)
        }
    }

    /// Writes all headers and the MLD payload into `buffer`, returning the
    /// number of bytes written.
    ///
    /// Note: When compiled without the `alloc` feature and both the MLD header
    /// extension (> 8 bytes, e.g. MLDv2 Query) and `payload` are non-empty,
    /// `extra_header.len() + payload.len()` is limited to 1500 bytes.
    pub fn write_to_slice(
        self,
        buffer: &mut [u8],
        payload: &[u8],
    ) -> Result<usize, BuildSliceWriteError> {
        if self.extra_header.is_empty() {
            self.inner.write_to_slice(buffer, payload)
        } else if payload.is_empty() {
            self.inner
                .write_to_slice(buffer, self.extra_header.as_slice())
        } else {
            #[cfg(feature = "alloc")]
            {
                let mut combined = Vec::with_capacity(self.extra_header.len() + payload.len());
                combined.extend_from_slice(self.extra_header.as_slice());
                combined.extend_from_slice(payload);
                self.inner.write_to_slice(buffer, &combined)
            }
            #[cfg(not(feature = "alloc"))]
            {
                let total = self.extra_header.len() + payload.len();
                if total > NO_STD_STACK_BUF_LEN {
                    return Err(BuildSliceWriteError::PayloadLen(
                        etherparse::err::ValueTooBigError {
                            actual: total,
                            max_allowed: NO_STD_STACK_BUF_LEN,
                            value_type: etherparse::err::ValueType::Icmpv6PayloadLength,
                        },
                    ));
                }
                let mut combined = [0u8; NO_STD_STACK_BUF_LEN];
                combined[..self.extra_header.len()].copy_from_slice(self.extra_header.as_slice());
                combined[self.extra_header.len()..total].copy_from_slice(payload);
                self.inner.write_to_slice(buffer, &combined[..total])
            }
        }
    }
}
