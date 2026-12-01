use crate::mld::MulticastAddressRecordType;
use etherparse::{
    err::{Layer, LenError},
    LenSource,
};

/// Header part of an MLDv2 "Multicast Address Record" (RFC 3810 §5.2.12, 20 bytes).
///
/// ```text
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  -
/// |  Record Type  |  Aux Data Len |     Number of Sources (N)     |  |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  | part of header
/// |                                                               |  | and this type
/// *                       Multicast Address                       *  |
/// |                         (16 octets)                           |  ↓
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  -
/// |                       Source Address [1]                      |
/// *                        (16 octets each)                       *
/// |                       Source Address [N]                      |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                         Auxiliary Data                        |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MulticastAddressRecordV2Header {
    /// Identifies the type of record.
    pub record_type: MulticastAddressRecordType,

    /// Length of the Auxiliary Data field in units of 32-bit words.
    pub aux_data_len: u8,

    /// Number of IPv6 source addresses present in this record.
    pub num_of_sources: u16,

    /// The IPv6 multicast address to which this record pertains.
    pub multicast_address: [u8; 16],
}

impl MulticastAddressRecordV2Header {
    /// Number of bytes/octets a [`MulticastAddressRecordV2Header`] takes up in serialized form.
    pub const LEN: usize = 20;

    /// Reads a [`MulticastAddressRecordV2Header`] from a slice and returns a
    /// tuple containing the resulting header and the unused part of the slice.
    pub fn from_slice(slice: &[u8]) -> Result<(MulticastAddressRecordV2Header, &[u8]), LenError> {
        if slice.len() < Self::LEN {
            return Err(LenError {
                required_len: Self::LEN,
                len: slice.len(),
                len_source: LenSource::Slice,
                layer: Layer::Icmpv6,
                layer_start_offset: 0,
            });
        }

        let mut multicast_address = [0u8; 16];
        multicast_address.copy_from_slice(&slice[4..20]);

        let header = MulticastAddressRecordV2Header {
            record_type: MulticastAddressRecordType(slice[0]),
            aux_data_len: slice[1],
            num_of_sources: u16::from_be_bytes([slice[2], slice[3]]),
            multicast_address,
        };

        Ok((header, &slice[Self::LEN..]))
    }

    /// Converts the header to its on-the-wire byte representation.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let n = self.num_of_sources.to_be_bytes();
        let mut out = [0u8; Self::LEN];
        out[0] = self.record_type.0;
        out[1] = self.aux_data_len;
        out[2] = n[0];
        out[3] = n[1];
        out[4..20].copy_from_slice(&self.multicast_address);
        out
    }

    /// Write the record header to the given writer.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    pub fn write<T: std::io::Write + Sized>(&self, writer: &mut T) -> Result<(), std::io::Error> {
        writer.write_all(&self.to_bytes())
    }
}
