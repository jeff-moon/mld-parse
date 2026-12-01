use crate::mld::*;

/// Zero-copy slice of an MLDv1 "Multicast Listener Query" (type `130`,
/// exactly 24 octets long).
///
/// ```text
/// 0                   1                   2                   3
/// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |   Type = 130  |   Code = 0    |           Checksum            |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |     Maximum Response Delay    |           Reserved            |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                                                               |
/// +                                                               +
/// |                                                               |
/// +                       Multicast Address                       +
/// |                                                               |
/// +                                                               +
/// |                                                               |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenerQuerySlice<'a> {
    slice: &'a [u8],
}

impl<'a> ListenerQuerySlice<'a> {
    /// Creates a slice from bytes already validated to be at least
    /// [`ListenerQueryType::LEN`] (24) bytes long.
    #[inline]
    pub(crate) fn new(slice: &'a [u8]) -> ListenerQuerySlice<'a> {
        debug_assert!(slice.len() >= ListenerQueryType::LEN);
        ListenerQuerySlice { slice }
    }

    /// Returns the "checksum" value stored in the MLD header.
    #[inline]
    pub fn checksum(&self) -> u16 {
        u16::from_be_bytes([self.slice[2], self.slice[3]])
    }

    /// The maximum response delay in milliseconds.
    #[inline]
    pub fn max_response_delay(&self) -> u16 {
        u16::from_be_bytes([self.slice[4], self.slice[5]])
    }

    /// The multicast address being queried.
    #[inline]
    pub fn multicast_address(&self) -> MulticastAddress {
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&self.slice[8..24]);
        MulticastAddress::new(addr)
    }

    /// Decodes the fixed fields into an owned [`ListenerQueryType`].
    #[inline]
    pub fn to_header(&self) -> ListenerQueryType {
        ListenerQueryType {
            max_response_delay: self.max_response_delay(),
            multicast_address: self.multicast_address(),
        }
    }

    /// Returns the slice containing the entire MLD message.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}
