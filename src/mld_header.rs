use arrayvec::ArrayVec;
use etherparse::{
    checksum,
    err::{Layer, LenError, ValueTooBigError, ValueType},
    IpNumber, LenSource,
};

use crate::{mld, MldType};

/// A header of an MLD (Multicast Listener Discovery) packet (MLDv1 RFC 2710 / MLDv2 RFC 3810).
///
/// Mirrors [`etherparse::IgmpHeader`] in structure and API conventions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MldHeader {
    /// MLD message type and type-specific header fields.
    pub mld_type: MldType,
    /// ICMPv6 checksum in the MLD header.
    pub checksum: u16,
}

impl MldHeader {
    /// Minimum number of bytes/octets an [`MldHeader`] takes up in serialized form
    /// (8 bytes for MLDv2 Report and Unknown).
    pub const MIN_LEN: usize = 8;

    /// Maximum number of bytes/octets an [`MldHeader`] takes up in serialized form
    /// (28 bytes for MLDv2 Listener Query).
    pub const MAX_LEN: usize = 28;

    /// Constructs an [`MldHeader`] with checksum set to 0.
    #[inline]
    pub fn new(mld_type: MldType) -> MldHeader {
        MldHeader {
            mld_type,
            checksum: 0,
        }
    }

    /// Creates an [`MldHeader`] with an ICMPv6 checksum calculated based on
    /// the IPv6 source/destination addresses, the MLD header, and the payload.
    #[inline]
    pub fn with_checksum(
        mld_type: MldType,
        source_ip: [u8; 16],
        destination_ip: [u8; 16],
        payload: &[u8],
    ) -> Result<MldHeader, ValueTooBigError<usize>> {
        let mut result = MldHeader::new(mld_type);
        result.checksum = result.calc_checksum(source_ip, destination_ip, payload)?;
        Ok(result)
    }

    /// Updates the checksum of the header using the IPv6 pseudo-header and payload.
    #[inline]
    pub fn update_checksum(
        &mut self,
        source_ip: [u8; 16],
        destination_ip: [u8; 16],
        payload: &[u8],
    ) -> Result<(), ValueTooBigError<usize>> {
        self.checksum = self.calc_checksum(source_ip, destination_ip, payload)?;
        Ok(())
    }

    /// Reads an MLD header from a slice and returns a tuple containing the
    /// resulting header and the unused part of the slice.
    ///
    /// For type `130` (Multicast Listener Query), RFC 3810 §8.1 distinguishes
    /// MLDv1 vs MLDv2 by message length:
    ///
    /// * MLDv1 Query: length == 24 octets
    /// * MLDv2 Query: length >= 28 octets
    /// * Any other length (< 24 or 25..=27) returns [`LenError`].
    pub fn from_slice(slice: &[u8]) -> Result<(MldHeader, &[u8]), LenError> {
        if slice.len() < Self::MIN_LEN {
            return Err(LenError {
                required_len: Self::MIN_LEN,
                len: slice.len(),
                len_source: LenSource::Slice,
                layer: Layer::Icmpv6,
                layer_start_offset: 0,
            });
        }

        let type_u8 = slice[0];
        let code_u8 = slice[1];
        let checksum = u16::from_be_bytes([slice[2], slice[3]]);

        match type_u8 {
            mld::MLD_TYPE_LISTENER_QUERY => {
                if slice.len() == mld::ListenerQueryType::LEN {
                    let max_response_delay = u16::from_be_bytes([slice[4], slice[5]]);
                    let mut addr = [0u8; 16];
                    addr.copy_from_slice(&slice[8..24]);
                    Ok((
                        MldHeader {
                            mld_type: MldType::ListenerQuery(mld::ListenerQueryType {
                                max_response_delay,
                                multicast_address: addr.into(),
                            }),
                            checksum,
                        },
                        &slice[mld::ListenerQueryType::LEN..],
                    ))
                } else if slice.len() >= mld::ListenerQueryWithSourcesHeader::LEN {
                    let max_response_code = u16::from_be_bytes([slice[4], slice[5]]);
                    let mut addr = [0u8; 16];
                    addr.copy_from_slice(&slice[8..24]);
                    let raw_byte_24 = slice[24];
                    let qqic = slice[25];
                    let num_of_sources = u16::from_be_bytes([slice[26], slice[27]]);
                    Ok((
                        MldHeader {
                            mld_type: MldType::ListenerQueryWithSources(
                                mld::ListenerQueryWithSourcesHeader {
                                    max_response_code: mld::MaxResponseCode(max_response_code),
                                    multicast_address: addr.into(),
                                    raw_byte_24,
                                    qqic,
                                    num_of_sources,
                                },
                            ),
                            checksum,
                        },
                        &slice[mld::ListenerQueryWithSourcesHeader::LEN..],
                    ))
                } else {
                    let required_len = if slice.len() < mld::ListenerQueryType::LEN {
                        mld::ListenerQueryType::LEN
                    } else {
                        mld::ListenerQueryWithSourcesHeader::LEN
                    };
                    Err(LenError {
                        required_len,
                        len: slice.len(),
                        len_source: LenSource::Slice,
                        layer: Layer::Icmpv6,
                        layer_start_offset: 0,
                    })
                }
            }
            mld::MLDV1_TYPE_LISTENER_REPORT => {
                if slice.len() < mld::ListenerReportV1Type::LEN {
                    return Err(LenError {
                        required_len: mld::ListenerReportV1Type::LEN,
                        len: slice.len(),
                        len_source: LenSource::Slice,
                        layer: Layer::Icmpv6,
                        layer_start_offset: 0,
                    });
                }
                let mut addr = [0u8; 16];
                addr.copy_from_slice(&slice[8..24]);
                Ok((
                    MldHeader {
                        mld_type: MldType::ListenerReportV1(mld::ListenerReportV1Type {
                            multicast_address: addr.into(),
                        }),
                        checksum,
                    },
                    &slice[mld::ListenerReportV1Type::LEN..],
                ))
            }
            mld::MLDV1_TYPE_LISTENER_DONE => {
                if slice.len() < mld::ListenerDoneType::LEN {
                    return Err(LenError {
                        required_len: mld::ListenerDoneType::LEN,
                        len: slice.len(),
                        len_source: LenSource::Slice,
                        layer: Layer::Icmpv6,
                        layer_start_offset: 0,
                    });
                }
                let mut addr = [0u8; 16];
                addr.copy_from_slice(&slice[8..24]);
                Ok((
                    MldHeader {
                        mld_type: MldType::ListenerDone(mld::ListenerDoneType {
                            multicast_address: addr.into(),
                        }),
                        checksum,
                    },
                    &slice[mld::ListenerDoneType::LEN..],
                ))
            }
            mld::MLDV2_TYPE_LISTENER_REPORT => {
                let reserved = [slice[4], slice[5]];
                let num_of_records = u16::from_be_bytes([slice[6], slice[7]]);
                Ok((
                    MldHeader {
                        mld_type: MldType::ListenerReportV2(mld::ListenerReportV2Header {
                            reserved,
                            num_of_records,
                        }),
                        checksum,
                    },
                    &slice[mld::ListenerReportV2Header::LEN..],
                ))
            }
            _ => Ok((
                MldHeader {
                    mld_type: MldType::Unknown(mld::UnknownHeader {
                        mld_type: type_u8,
                        code: code_u8,
                        raw_bytes_4_7: [slice[4], slice[5], slice[6], slice[7]],
                    }),
                    checksum,
                },
                &slice[mld::UnknownHeader::LEN..],
            )),
        }
    }

    /// Calculates the ICMPv6 checksum for this MLD message (including the IPv6 pseudo-header).
    pub fn calc_checksum(
        &self,
        source_ip: [u8; 16],
        destination_ip: [u8; 16],
        payload: &[u8],
    ) -> Result<u16, ValueTooBigError<usize>> {
        let header_len = self.header_len();
        let max_payload = (u32::MAX as usize) - header_len;
        if payload.len() > max_payload {
            return Err(ValueTooBigError {
                actual: payload.len(),
                max_allowed: max_payload,
                value_type: ValueType::Icmpv6PayloadLength,
            });
        }

        let total_len = (header_len + payload.len()) as u32;
        let mut header_zero_cs = self.to_bytes();
        header_zero_cs[2] = 0;
        header_zero_cs[3] = 0;

        let checksum = checksum::Sum16BitWords::new()
            .add_16bytes(source_ip)
            .add_16bytes(destination_ip)
            .add_2bytes([0, IpNumber::IPV6_ICMP.0])
            .add_4bytes(total_len.to_be_bytes())
            .add_slice(header_zero_cs.as_slice())
            .add_slice(payload)
            .ones_complement()
            .to_be();
        Ok(checksum)
    }

    /// Length in bytes/octets of this header type.
    #[inline]
    pub const fn header_len(&self) -> usize {
        use MldType::*;
        match self.mld_type {
            ListenerQuery(_) => mld::ListenerQueryType::LEN,
            ListenerQueryWithSources(_) => mld::ListenerQueryWithSourcesHeader::LEN,
            ListenerReportV1(_) => mld::ListenerReportV1Type::LEN,
            ListenerDone(_) => mld::ListenerDoneType::LEN,
            ListenerReportV2(_) => mld::ListenerReportV2Header::LEN,
            Unknown(_) => mld::UnknownHeader::LEN,
        }
    }

    /// Write the MLD header to the given writer.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    pub fn write<T: std::io::Write + Sized>(&self, writer: &mut T) -> Result<(), std::io::Error> {
        writer.write_all(self.to_bytes().as_slice())
    }

    /// Converts the header to on-the-wire bytes.
    pub fn to_bytes(&self) -> ArrayVec<u8, { Self::MAX_LEN }> {
        use MldType::*;
        let c = self.checksum.to_be_bytes();
        let mut bytes = ArrayVec::new();
        match &self.mld_type {
            ListenerQuery(t) => {
                let mrd = t.max_response_delay.to_be_bytes();
                let _ = bytes.try_extend_from_slice(&[
                    mld::MLD_TYPE_LISTENER_QUERY,
                    0,
                    c[0],
                    c[1],
                    mrd[0],
                    mrd[1],
                    0,
                    0,
                ]);
                let _ = bytes.try_extend_from_slice(&t.multicast_address.octets);
            }
            ListenerQueryWithSources(t) => {
                let mrc = t.max_response_code.0.to_be_bytes();
                let n = t.num_of_sources.to_be_bytes();
                let _ = bytes.try_extend_from_slice(&[
                    mld::MLD_TYPE_LISTENER_QUERY,
                    0,
                    c[0],
                    c[1],
                    mrc[0],
                    mrc[1],
                    0,
                    0,
                ]);
                let _ = bytes.try_extend_from_slice(&t.multicast_address.octets);
                let _ = bytes.try_extend_from_slice(&[t.raw_byte_24, t.qqic, n[0], n[1]]);
            }
            ListenerReportV1(t) => {
                let _ = bytes.try_extend_from_slice(&[
                    mld::MLDV1_TYPE_LISTENER_REPORT,
                    0,
                    c[0],
                    c[1],
                    0,
                    0,
                    0,
                    0,
                ]);
                let _ = bytes.try_extend_from_slice(&t.multicast_address.octets);
            }
            ListenerDone(t) => {
                let _ = bytes.try_extend_from_slice(&[
                    mld::MLDV1_TYPE_LISTENER_DONE,
                    0,
                    c[0],
                    c[1],
                    0,
                    0,
                    0,
                    0,
                ]);
                let _ = bytes.try_extend_from_slice(&t.multicast_address.octets);
            }
            ListenerReportV2(t) => {
                let n = t.num_of_records.to_be_bytes();
                let _ = bytes.try_extend_from_slice(&[
                    mld::MLDV2_TYPE_LISTENER_REPORT,
                    0,
                    c[0],
                    c[1],
                    t.reserved[0],
                    t.reserved[1],
                    n[0],
                    n[1],
                ]);
            }
            Unknown(t) => {
                let _ = bytes.try_extend_from_slice(&[
                    t.mld_type,
                    t.code,
                    c[0],
                    c[1],
                    t.raw_bytes_4_7[0],
                    t.raw_bytes_4_7[1],
                    t.raw_bytes_4_7[2],
                    t.raw_bytes_4_7[3],
                ]);
            }
        }
        bytes
    }
}
