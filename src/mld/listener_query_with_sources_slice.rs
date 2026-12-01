use crate::mld::*;

/// Zero-copy slice of an MLDv2 "Multicast Listener Query" (type `130`, at
/// least 28 octets long) including the IPv6 source address list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenerQueryWithSourcesSlice<'a> {
    slice: &'a [u8],
}

impl<'a> ListenerQueryWithSourcesSlice<'a> {
    /// Creates a slice from bytes already validated to contain at least
    /// `ListenerQueryWithSourcesHeader::LEN + num_of_sources * 16` bytes.
    #[inline]
    pub(crate) fn new(slice: &'a [u8]) -> ListenerQueryWithSourcesSlice<'a> {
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
        u16::from_be_bytes([self.slice[2], self.slice[3]])
    }

    /// The Maximum Response Code field.
    #[inline]
    pub fn max_response_code(&self) -> MaxResponseCode {
        MaxResponseCode(u16::from_be_bytes([self.slice[4], self.slice[5]]))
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
        self.slice[24]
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
        match Qrv::try_new(
            self.raw_byte_24() & ListenerQueryWithSourcesHeader::RAW_BYTE_24_MASK_QRV,
        ) {
            Ok(v) => v,
            Err(_) => unreachable!(),
        }
    }

    /// QQIC (Querier's Query Interval Code).
    #[inline]
    pub fn qqic(&self) -> u8 {
        self.slice[25]
    }

    /// Number of source addresses declared in the query header.
    #[inline]
    pub fn num_of_sources(&self) -> u16 {
        u16::from_be_bytes([self.slice[26], self.slice[27]])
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
        let len = usize::from(self.num_of_sources()) * 16;
        &self.payload()[..len]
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
        &self.slice[ListenerQueryWithSourcesHeader::LEN..]
    }

    /// Returns the slice containing the entire MLD message.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}
