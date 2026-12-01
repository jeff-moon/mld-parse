use crate::{get_unchecked_be_u16, mld::*};

/// Zero-copy slice of an MLDv2 "Multicast Listener Query" (type `130`, at
/// least 28 octets long) including the IPv6 source address list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenerQueryWithSourcesSlice<'a> {
    slice: &'a [u8],
}

impl<'a> ListenerQueryWithSourcesSlice<'a> {
    /// Creates a slice from bytes without checking that they contain a
    /// valid MLDv2 query.
    ///
    /// # Safety
    ///
    /// The caller must guarantee that `slice` contains at least
    /// `ListenerQueryWithSourcesHeader::LEN + num_of_sources * 16` bytes,
    /// where `num_of_sources` is the big-endian `u16` at bytes `26..28`.
    #[inline]
    pub(crate) unsafe fn from_slice_unchecked(
        slice: &'a [u8],
    ) -> ListenerQueryWithSourcesSlice<'a> {
        debug_assert!(slice.len() >= ListenerQueryWithSourcesHeader::LEN);
        debug_assert!(
            slice.len()
                >= ListenerQueryWithSourcesHeader::LEN
                    + usize::from(u16::from_be_bytes([slice[26], slice[27]])) * 16
        );
        ListenerQueryWithSourcesSlice { slice }
    }

    /// Returns the "checksum" value stored in the MLD header.
    #[inline]
    pub fn checksum(&self) -> u16 {
        // SAFETY: from_slice_unchecked guarantees at least 28 bytes.
        unsafe { get_unchecked_be_u16(self.slice.as_ptr().add(2)) }
    }

    /// The Maximum Response Code field.
    #[inline]
    pub fn max_response_code(&self) -> MaxResponseCode {
        // SAFETY: from_slice_unchecked guarantees at least 28 bytes.
        MaxResponseCode(unsafe { get_unchecked_be_u16(self.slice.as_ptr().add(4)) })
    }

    /// The multicast address being queried.
    #[inline]
    pub fn multicast_address(&self) -> MulticastAddress {
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&self.slice[8..24]);
        MulticastAddress::new(addr)
    }

    /// Raw byte 24 containing "Resv" (flags), "S" & "QRV".
    #[inline]
    pub fn raw_byte_24(&self) -> u8 {
        // SAFETY: from_slice_unchecked guarantees at least 28 bytes.
        unsafe { *self.slice.get_unchecked(24) }
    }

    /// Extracts the upper 4 reserved/flag bits from `raw_byte_24`.
    #[inline]
    pub fn flags(&self) -> u8 {
        (self.raw_byte_24() & ListenerQueryWithSourcesHeader::RAW_BYTE_24_MASK_FLAGS)
            >> ListenerQueryWithSourcesHeader::RAW_BYTE_24_OFFSET_FLAGS
    }

    /// Extracts the S flag (Suppress Router-Side Processing).
    #[inline]
    pub fn s_flag(&self) -> bool {
        0 != (self.raw_byte_24() & ListenerQueryWithSourcesHeader::RAW_BYTE_24_MASK_S_FLAG)
    }

    /// Extracts the QRV (Querier's Robustness Variable).
    #[inline]
    pub fn qrv(&self) -> Qrv {
        // SAFETY: Masked to 3 bits (0..=7).
        unsafe {
            Qrv::new_unchecked(
                self.raw_byte_24() & ListenerQueryWithSourcesHeader::RAW_BYTE_24_MASK_QRV,
            )
        }
    }

    /// QQIC (Querier's Query Interval Code).
    #[inline]
    pub fn qqic(&self) -> u8 {
        // SAFETY: from_slice_unchecked guarantees at least 28 bytes.
        unsafe { *self.slice.get_unchecked(25) }
    }

    /// Number of source addresses declared in the query header.
    #[inline]
    pub fn num_of_sources(&self) -> u16 {
        // SAFETY: from_slice_unchecked guarantees at least 28 bytes.
        unsafe { get_unchecked_be_u16(self.slice.as_ptr().add(26)) }
    }

    /// Decodes the fixed fields into an owned [`ListenerQueryWithSourcesHeader`].
    #[inline]
    pub fn to_header(&self) -> ListenerQueryWithSourcesHeader {
        ListenerQueryWithSourcesHeader {
            max_response_code: self.max_response_code(),
            multicast_address: self.multicast_address(),
            raw_byte_24: self.raw_byte_24(),
            qqic: self.qqic(),
            num_of_sources: self.num_of_sources(),
        }
    }

    /// Returns the raw source address bytes (`num_of_sources * 16` bytes).
    #[inline]
    pub fn source_addrs_bytes(&self) -> &'a [u8] {
        let payload = self.payload();
        let len = usize::from(self.num_of_sources()) * 16;
        // SAFETY: `MldSlice::from_slice` guarantees the payload contains
        // all declared source addresses (num_of_sources * 16 bytes).
        unsafe { core::slice::from_raw_parts(payload.as_ptr(), len) }
    }

    /// Returns an iterator over the IPv6 source addresses as `[u8; 16]` arrays.
    #[inline]
    pub fn source_addresses(&self) -> impl ExactSizeIterator<Item = [u8; 16]> + 'a {
        self.source_addrs_bytes().chunks_exact(16).map(|c| {
            let mut addr = [0u8; 16];
            addr.copy_from_slice(c);
            addr
        })
    }

    /// Returns the bytes after the 28-byte header (the source address list).
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        // SAFETY: from_slice_unchecked guarantees at least 28 bytes.
        unsafe {
            core::slice::from_raw_parts(
                self.slice.as_ptr().add(ListenerQueryWithSourcesHeader::LEN),
                self.slice.len() - ListenerQueryWithSourcesHeader::LEN,
            )
        }
    }

    /// Returns the slice containing the entire MLD message.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}
