use crate::{get_unchecked_be_u16, mld::UnknownHeader};

/// Zero-copy slice of an unknown MLD message (at least 8 octets long).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MldUnknownSlice<'a> {
    slice: &'a [u8],
}

impl<'a> MldUnknownSlice<'a> {
    /// Creates a slice from bytes without checking the length.
    ///
    /// # Safety
    ///
    /// The caller must guarantee that `slice` is at least
    /// [`UnknownHeader::LEN`] (8) bytes long.
    #[inline]
    pub(crate) unsafe fn from_slice_unchecked(slice: &'a [u8]) -> MldUnknownSlice<'a> {
        debug_assert!(slice.len() >= UnknownHeader::LEN);
        MldUnknownSlice { slice }
    }

    /// Returns the "type" byte value in the header.
    #[inline]
    pub fn type_u8(&self) -> u8 {
        // SAFETY: from_slice_unchecked guarantees at least 8 bytes.
        unsafe { *self.slice.get_unchecked(0) }
    }

    /// Returns the "code" byte (byte 1) of the header.
    #[inline]
    pub fn code_u8(&self) -> u8 {
        // SAFETY: from_slice_unchecked guarantees at least 8 bytes.
        unsafe { *self.slice.get_unchecked(1) }
    }

    /// Returns the "checksum" value stored in the header.
    #[inline]
    pub fn checksum(&self) -> u16 {
        // SAFETY: from_slice_unchecked guarantees at least 8 bytes.
        unsafe { get_unchecked_be_u16(self.slice.as_ptr().add(2)) }
    }

    /// Returns bytes 4 through 7 of the header.
    #[inline]
    pub fn raw_bytes_4_7(&self) -> [u8; 4] {
        // SAFETY: from_slice_unchecked guarantees at least 8 bytes.
        unsafe {
            [
                *self.slice.get_unchecked(4),
                *self.slice.get_unchecked(5),
                *self.slice.get_unchecked(6),
                *self.slice.get_unchecked(7),
            ]
        }
    }

    /// Decodes the fixed fields into an owned [`UnknownHeader`].
    #[inline]
    pub fn to_header(&self) -> UnknownHeader {
        UnknownHeader {
            mld_type: self.type_u8(),
            code: self.code_u8(),
            raw_bytes_4_7: self.raw_bytes_4_7(),
        }
    }

    /// Returns the bytes after the 8-byte header.
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        // SAFETY: from_slice_unchecked guarantees at least 8 bytes.
        unsafe {
            core::slice::from_raw_parts(
                self.slice.as_ptr().add(UnknownHeader::LEN),
                self.slice.len() - UnknownHeader::LEN,
            )
        }
    }

    /// Returns the slice containing the entire message.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}
