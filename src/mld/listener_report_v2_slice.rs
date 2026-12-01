use crate::mld::*;

/// Zero-copy slice of an MLDv2 "Multicast Listener Report" (type `143`)
/// including the list of multicast address records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenerReportV2Slice<'a> {
    slice: &'a [u8],
}

impl<'a> ListenerReportV2Slice<'a> {
    /// Creates a slice from bytes already validated to be at least
    /// [`ListenerReportV2Header::LEN`] (8) bytes long.
    #[inline]
    pub(crate) fn new(slice: &'a [u8]) -> ListenerReportV2Slice<'a> {
        debug_assert!(slice.len() >= ListenerReportV2Header::LEN);
        ListenerReportV2Slice { slice }
    }

    /// Returns the "checksum" value stored in the MLD header.
    #[inline]
    pub fn checksum(&self) -> u16 {
        u16::from_be_bytes([self.slice[2], self.slice[3]])
    }

    /// Reserved bytes 4-5 of the header.
    #[inline]
    pub fn reserved(&self) -> [u8; 2] {
        [self.slice[4], self.slice[5]]
    }

    /// Number of multicast address records declared in the report header.
    #[inline]
    pub fn num_of_records(&self) -> u16 {
        u16::from_be_bytes([self.slice[6], self.slice[7]])
    }

    /// Decodes the fixed fields into an owned [`ListenerReportV2Header`].
    #[inline]
    pub fn to_header(&self) -> ListenerReportV2Header {
        ListenerReportV2Header {
            reserved: self.reserved(),
            num_of_records: self.num_of_records(),
        }
    }

    /// Returns an iterator over the multicast address records.
    ///
    /// The iterator yields at most [`ListenerReportV2Slice::num_of_records`]
    /// items and stops early with an [`etherparse::err::LenError`] if the
    /// payload is shorter than the records claim.
    #[inline]
    pub fn multicast_address_records(&self) -> MulticastAddressRecordV2SliceIter<'a> {
        MulticastAddressRecordV2SliceIter::new(self.payload(), self.num_of_records())
    }

    /// Returns the bytes after the 8-byte header (the multicast address records).
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        &self.slice[ListenerReportV2Header::LEN..]
    }

    /// Returns the slice containing the entire MLD message.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}
