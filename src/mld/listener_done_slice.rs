use crate::{get_unchecked_be_u16, mld::*};

/// Zero-copy slice of an MLDv1 "Multicast Listener Done" (type `132`,
/// at least 24 octets long).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenerDoneSlice<'a> {
    slice: &'a [u8],
}

impl<'a> ListenerDoneSlice<'a> {
    /// Creates a slice from bytes without checking the length.
    ///
    /// # Safety
    ///
    /// The caller must guarantee that `slice` is at least
    /// [`ListenerDoneType::LEN`] (24) bytes long.
    #[inline]
    pub(crate) unsafe fn from_slice_unchecked(slice: &'a [u8]) -> ListenerDoneSlice<'a> {
        debug_assert!(slice.len() >= ListenerDoneType::LEN);
        ListenerDoneSlice { slice }
    }

    /// Returns the "checksum" value stored in the MLD header.
    #[inline]
    pub fn checksum(&self) -> u16 {
        // SAFETY: from_slice_unchecked guarantees at least 24 bytes.
        unsafe { get_unchecked_be_u16(self.slice.as_ptr().add(2)) }
    }

    /// The multicast address being left.
    #[inline]
    pub fn multicast_address(&self) -> MulticastAddress {
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&self.slice[8..24]);
        MulticastAddress::new(addr)
    }

    /// Decodes the fixed fields into an owned [`ListenerDoneType`].
    #[inline]
    pub fn to_header(&self) -> ListenerDoneType {
        ListenerDoneType {
            multicast_address: self.multicast_address(),
        }
    }

    /// Returns any trailing bytes after the 24-byte MLDv1 done message.
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        // SAFETY: from_slice_unchecked guarantees at least 24 bytes.
        unsafe {
            core::slice::from_raw_parts(
                self.slice.as_ptr().add(ListenerDoneType::LEN),
                self.slice.len() - ListenerDoneType::LEN,
            )
        }
    }

    /// Returns the slice containing the entire MLD message.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}
