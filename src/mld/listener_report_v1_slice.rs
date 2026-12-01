use crate::{get_unchecked_be_u16, mld::*};

/// Zero-copy slice of an MLDv1 "Multicast Listener Report" (type `131`,
/// at least 24 octets long).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenerReportV1Slice<'a> {
    slice: &'a [u8],
}

impl<'a> ListenerReportV1Slice<'a> {
    /// Creates a slice from bytes without checking the length.
    ///
    /// # Safety
    ///
    /// The caller must guarantee that `slice` is at least
    /// [`ListenerReportV1Type::LEN`] (24) bytes long.
    #[inline]
    pub(crate) unsafe fn from_slice_unchecked(slice: &'a [u8]) -> ListenerReportV1Slice<'a> {
        debug_assert!(slice.len() >= ListenerReportV1Type::LEN);
        ListenerReportV1Slice { slice }
    }

    /// Returns the "checksum" value stored in the MLD header.
    #[inline]
    pub fn checksum(&self) -> u16 {
        // SAFETY: from_slice_unchecked guarantees at least 24 bytes.
        unsafe { get_unchecked_be_u16(self.slice.as_ptr().add(2)) }
    }

    /// The multicast address being reported.
    #[inline]
    pub fn multicast_address(&self) -> MulticastAddress {
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&self.slice[8..24]);
        MulticastAddress::new(addr)
    }

    /// Decodes the fixed fields into an owned [`ListenerReportV1Type`].
    #[inline]
    pub fn to_header(&self) -> ListenerReportV1Type {
        ListenerReportV1Type {
            multicast_address: self.multicast_address(),
        }
    }

    /// Returns any trailing bytes after the 24-byte MLDv1 report.
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        // SAFETY: from_slice_unchecked guarantees at least 24 bytes.
        unsafe {
            core::slice::from_raw_parts(
                self.slice.as_ptr().add(ListenerReportV1Type::LEN),
                self.slice.len() - ListenerReportV1Type::LEN,
            )
        }
    }

    /// Returns the slice containing the entire MLD message.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}
