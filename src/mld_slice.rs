use etherparse::{
    checksum,
    err::{Layer, LenError},
    Icmpv6Slice, IpNumber, LenSource,
};

use crate::{get_unchecked_be_u16, mld::*, MldHeader, MldType};

/// A zero-copy slice of an MLD (Multicast Listener Discovery) packet,
/// decoded into one variant per message type.
///
/// Mirrors [`etherparse::IgmpSlice`] in structure and API conventions.
///
/// # Important: Caller must trim to ICMPv6 / MLD message length
///
/// For type `130` "Multicast Listener Query" messages, the MLD version is
/// determined by message length per RFC 3810 §8.1:
///
/// * MLDv1 Query: length == 24 octets
/// * MLDv2 Query: length >= 28 octets
///
/// The caller **must** trim the input slice to the exact ICMPv6 payload
/// boundary (e.g. from [`etherparse::Icmpv6Slice::slice`]) before calling
/// [`MldSlice::from_slice`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MldSlice<'a> {
    /// Multicast Listener Query message (MLDv1, type `130`, 24 octets).
    ListenerQuery(ListenerQuerySlice<'a>),

    /// Multicast Listener Query message (MLDv2, type `130`, >= 28 octets) with sources.
    ListenerQueryWithSources(ListenerQueryWithSourcesSlice<'a>),

    /// Multicast Listener Report message (MLDv1, type `131`, >= 24 octets).
    ListenerReportV1(ListenerReportV1Slice<'a>),

    /// Multicast Listener Done message (MLDv1, type `132`, >= 24 octets).
    ListenerDone(ListenerDoneSlice<'a>),

    /// Multicast Listener Report message (MLDv2, type `143`, >= 8 octets) with records.
    ListenerReportV2(ListenerReportV2Slice<'a>),

    /// Unknown type of MLD / ICMPv6 message.
    Unknown(MldUnknownSlice<'a>),
}

impl<'a> MldSlice<'a> {
    /// Creates an [`MldSlice`] from an [`etherparse::Icmpv6Slice`].
    #[inline]
    pub fn from_icmpv6_slice(icmpv6: &Icmpv6Slice<'a>) -> Result<MldSlice<'a>, LenError> {
        Self::from_slice(icmpv6.slice())
    }

    /// Creates a slice containing an MLD packet.
    ///
    /// # Errors
    ///
    /// Returns [`LenError`] if the slice is too short for the detected MLD
    /// message type, has an invalid length of 25-27 bytes for a type `130`
    /// Query, or has fewer bytes than required for the declared source
    /// addresses in an MLDv2 Query.
    #[inline]
    pub fn from_slice(slice: &'a [u8]) -> Result<MldSlice<'a>, LenError> {
        if slice.len() < MldHeader::MIN_LEN {
            return Err(LenError {
                required_len: MldHeader::MIN_LEN,
                len: slice.len(),
                len_source: LenSource::Slice,
                layer: Layer::Icmpv6,
                layer_start_offset: 0,
            });
        }

        // SAFETY: length checked above to be >= MldHeader::MIN_LEN (8).
        let type_u8 = unsafe { *slice.get_unchecked(0) };
        Ok(match type_u8 {
            MLD_TYPE_LISTENER_QUERY => {
                if slice.len() == ListenerQueryType::LEN {
                    // SAFETY: length is exactly 24.
                    MldSlice::ListenerQuery(unsafe {
                        ListenerQuerySlice::from_slice_unchecked(slice)
                    })
                } else if slice.len() >= ListenerQueryWithSourcesHeader::LEN {
                    // SAFETY: length >= 28, so bytes 26..28 exist.
                    let num_of_sources =
                        usize::from(unsafe { get_unchecked_be_u16(slice.as_ptr().add(26)) });
                    let required_len = ListenerQueryWithSourcesHeader::LEN + num_of_sources * 16;
                    if slice.len() < required_len {
                        return Err(LenError {
                            required_len,
                            len: slice.len(),
                            len_source: LenSource::Slice,
                            layer: Layer::Icmpv6,
                            layer_start_offset: 0,
                        });
                    }
                    // SAFETY: length >= 28 + num_of_sources * 16.
                    MldSlice::ListenerQueryWithSources(unsafe {
                        ListenerQueryWithSourcesSlice::from_slice_unchecked(slice)
                    })
                } else {
                    let required_len = if slice.len() < ListenerQueryType::LEN {
                        ListenerQueryType::LEN
                    } else {
                        ListenerQueryWithSourcesHeader::LEN
                    };
                    return Err(LenError {
                        required_len,
                        len: slice.len(),
                        len_source: LenSource::Slice,
                        layer: Layer::Icmpv6,
                        layer_start_offset: 0,
                    });
                }
            }
            MLDV1_TYPE_LISTENER_REPORT => {
                if slice.len() < ListenerReportV1Type::LEN {
                    return Err(LenError {
                        required_len: ListenerReportV1Type::LEN,
                        len: slice.len(),
                        len_source: LenSource::Slice,
                        layer: Layer::Icmpv6,
                        layer_start_offset: 0,
                    });
                }
                // SAFETY: length >= 24.
                MldSlice::ListenerReportV1(unsafe {
                    ListenerReportV1Slice::from_slice_unchecked(slice)
                })
            }
            MLDV1_TYPE_LISTENER_DONE => {
                if slice.len() < ListenerDoneType::LEN {
                    return Err(LenError {
                        required_len: ListenerDoneType::LEN,
                        len: slice.len(),
                        len_source: LenSource::Slice,
                        layer: Layer::Icmpv6,
                        layer_start_offset: 0,
                    });
                }
                // SAFETY: length >= 24.
                MldSlice::ListenerDone(unsafe { ListenerDoneSlice::from_slice_unchecked(slice) })
            }
            // MLDv2 Multicast Address Records are variable-length and validated
            // lazily by `ListenerReportV2Slice::multicast_address_records`.
            // SAFETY: length >= 8.
            MLDV2_TYPE_LISTENER_REPORT => MldSlice::ListenerReportV2(unsafe {
                ListenerReportV2Slice::from_slice_unchecked(slice)
            }),
            // SAFETY: length >= 8.
            _ => MldSlice::Unknown(unsafe { MldUnknownSlice::from_slice_unchecked(slice) }),
        })
    }

    /// Decode the header values into an [`MldHeader`] struct.
    #[inline]
    pub fn header(&self) -> MldHeader {
        let (header, _) = MldHeader::from_slice(self.slice()).unwrap();
        header
    }

    /// Number of bytes/octets covered by [`MldSlice::header`].
    #[inline]
    pub fn header_len(&self) -> usize {
        match self {
            MldSlice::ListenerQuery(_) => ListenerQueryType::LEN,
            MldSlice::ListenerQueryWithSources(_) => ListenerQueryWithSourcesHeader::LEN,
            MldSlice::ListenerReportV1(_) => ListenerReportV1Type::LEN,
            MldSlice::ListenerDone(_) => ListenerDoneType::LEN,
            MldSlice::ListenerReportV2(_) => ListenerReportV2Header::LEN,
            MldSlice::Unknown(_) => UnknownHeader::LEN,
        }
    }

    /// Decode the header values (excluding the checksum) into an [`MldType`] enum.
    #[inline]
    pub fn mld_type(&self) -> MldType {
        self.header().mld_type
    }

    /// Returns the ICMPv6 "type" byte (byte 0) in the MLD header.
    #[inline]
    pub fn type_u8(&self) -> u8 {
        // SAFETY: from_slice guarantees at least 8 bytes.
        unsafe { *self.slice().get_unchecked(0) }
    }

    /// Returns the ICMPv6 "code" / reserved byte (byte 1) in the MLD header.
    #[inline]
    pub fn code_u8(&self) -> u8 {
        // SAFETY: from_slice guarantees at least 8 bytes.
        unsafe { *self.slice().get_unchecked(1) }
    }

    /// Returns the "checksum" value in the MLD header.
    #[inline]
    pub fn checksum(&self) -> u16 {
        // SAFETY: from_slice guarantees at least 8 bytes.
        unsafe { get_unchecked_be_u16(self.slice().as_ptr().add(2)) }
    }

    /// Returns bytes 4 through 7 in the MLD header.
    #[inline]
    pub fn bytes4to7(&self) -> [u8; 4] {
        let slice = self.slice();
        // SAFETY: from_slice guarantees at least 8 bytes.
        unsafe {
            [
                *slice.get_unchecked(4),
                *slice.get_unchecked(5),
                *slice.get_unchecked(6),
                *slice.get_unchecked(7),
            ]
        }
    }

    /// Returns a slice to the bytes not covered by `.header()`.
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        match self {
            MldSlice::ListenerQuery(s) => &s.slice()[ListenerQueryType::LEN..],
            MldSlice::ListenerQueryWithSources(s) => s.payload(),
            MldSlice::ListenerReportV1(s) => s.payload(),
            MldSlice::ListenerDone(s) => s.payload(),
            MldSlice::ListenerReportV2(s) => s.payload(),
            MldSlice::Unknown(s) => s.payload(),
        }
    }

    /// Returns the slice containing the entire MLD packet.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        match self {
            MldSlice::ListenerQuery(s) => s.slice(),
            MldSlice::ListenerQueryWithSources(s) => s.slice(),
            MldSlice::ListenerReportV1(s) => s.slice(),
            MldSlice::ListenerDone(s) => s.slice(),
            MldSlice::ListenerReportV2(s) => s.slice(),
            MldSlice::Unknown(s) => s.slice(),
        }
    }

    /// Verifies the ICMPv6 checksum of the MLD message using the IPv6
    /// source and destination addresses from the enclosing IPv6 header.
    pub fn is_checksum_valid(&self, source_ip: [u8; 16], destination_ip: [u8; 16]) -> bool {
        let slice = self.slice();
        if slice.len() > u32::MAX as usize {
            return false;
        }
        checksum::Sum16BitWords::new()
            .add_16bytes(source_ip)
            .add_16bytes(destination_ip)
            .add_2bytes([0, IpNumber::IPV6_ICMP.0])
            .add_4bytes((slice.len() as u32).to_be_bytes())
            .add_slice(slice)
            .ones_complement()
            == 0
    }
}
