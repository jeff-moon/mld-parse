use crate::mld::{MaxResponseCode, MulticastAddress, Qrv};

/// An MLDv2 "Multicast Listener Query" header (RFC 3810 §5.1, type = 130, 28 bytes).
///
/// ```text
/// 0                   1                   2                   3
/// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  -
/// |   Type = 130  |   Code = 0    |           Checksum            |  |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  |
/// |     Maximum Response Code     |           Reserved            |  |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  | part of header
/// |                                                               |  | and this type
/// *                       Multicast Address                       *  |
/// |                         (16 octets)                           |  |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  |
/// | Resv  |S| QRV |     QQIC      |     Number of Sources (N)     |  ↓
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  -
/// |                      Source Address [1]                       |  |
/// *                        (16 octets each)                       *  | part of payload
/// |                      Source Address [N]                       |  ↓
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  -
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ListenerQueryWithSourcesHeader {
    /// Maximum Response Code (RFC 3810 §5.1.3).
    pub max_response_code: MaxResponseCode,

    /// The IPv6 multicast address being queried (`::` for General Queries).
    pub multicast_address: MulticastAddress,

    /// Raw byte 24 containing "Resv" (4 bits), "S" flag (1 bit), and "QRV" (3 bits).
    pub raw_byte_24: u8,

    /// QQIC (Querier's Query Interval Code, RFC 3810 §5.1.9).
    pub qqic: u8,

    /// Number of IPv6 source addresses present in the query payload.
    pub num_of_sources: u16,
}

impl ListenerQueryWithSourcesHeader {
    /// Number of bytes/octets a [`ListenerQueryWithSourcesHeader`] takes up in serialized form.
    pub const LEN: usize = 28;

    /// Bitmask identifying the "Resv" (flags) part of [`Self::raw_byte_24`].
    pub const RAW_BYTE_24_MASK_FLAGS: u8 = 0b1111_0000;

    /// Bitshift needed to get to the "Resv" (flags) part of [`Self::raw_byte_24`].
    pub const RAW_BYTE_24_OFFSET_FLAGS: u8 = 4;

    /// Bitmask identifying the "S flag" part of [`Self::raw_byte_24`].
    pub const RAW_BYTE_24_MASK_S_FLAG: u8 = 0b0000_1000;

    /// Bitmask identifying the "QRV" part of [`Self::raw_byte_24`].
    pub const RAW_BYTE_24_MASK_QRV: u8 = 0b0000_0111;

    /// Extracts the upper 4 reserved/flag bits from `raw_byte_24`.
    #[inline]
    pub const fn flags(&self) -> u8 {
        (self.raw_byte_24 & Self::RAW_BYTE_24_MASK_FLAGS) >> Self::RAW_BYTE_24_OFFSET_FLAGS
    }

    /// Sets the upper 4 reserved/flag bits in `raw_byte_24`.
    #[inline]
    pub fn set_flags(&mut self, value: u8) {
        self.raw_byte_24 = (self.raw_byte_24 & !Self::RAW_BYTE_24_MASK_FLAGS)
            | ((value << Self::RAW_BYTE_24_OFFSET_FLAGS) & Self::RAW_BYTE_24_MASK_FLAGS);
    }

    /// Extracts the S flag (Suppress Router-Side Processing) from `raw_byte_24`.
    #[inline]
    pub const fn s_flag(&self) -> bool {
        0 != (self.raw_byte_24 & Self::RAW_BYTE_24_MASK_S_FLAG)
    }

    /// Sets the S flag (Suppress Router-Side Processing) in `raw_byte_24`.
    #[inline]
    pub fn set_s_flag(&mut self, value: bool) {
        if value {
            self.raw_byte_24 |= Self::RAW_BYTE_24_MASK_S_FLAG;
        } else {
            self.raw_byte_24 &= !Self::RAW_BYTE_24_MASK_S_FLAG;
        }
    }

    /// Extracts the QRV (Querier's Robustness Variable) from `raw_byte_24`.
    #[inline]
    pub const fn qrv(&self) -> Qrv {
        // SAFETY: Masked to 3 bits (0..=7), which is always <= Qrv::MAX_U8.
        unsafe { Qrv::new_unchecked(self.raw_byte_24 & Self::RAW_BYTE_24_MASK_QRV) }
    }

    /// Sets the QRV (Querier's Robustness Variable) in `raw_byte_24`.
    #[inline]
    pub fn set_qrv(&mut self, value: Qrv) {
        self.raw_byte_24 = (self.raw_byte_24 & !Self::RAW_BYTE_24_MASK_QRV)
            | (value.value() & Self::RAW_BYTE_24_MASK_QRV);
    }
}
