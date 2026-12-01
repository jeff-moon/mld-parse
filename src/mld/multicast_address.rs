/// A multicast address in an MLD packet (128-bit IPv6 address).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MulticastAddress {
    /// The 16 octets of the IPv6 multicast address in network byte order.
    pub octets: [u8; 16],
}

impl MulticastAddress {
    /// Creates a new [`MulticastAddress`] from 16 octets.
    #[inline]
    pub const fn new(address: [u8; 16]) -> Self {
        Self { octets: address }
    }

    /// Returns `true` if all 16 octets are zero (unspecified address `::`,
    /// used in General Queries).
    #[inline]
    pub const fn is_zero(&self) -> bool {
        u128::from_be_bytes(self.octets) == 0
    }
}

impl From<MulticastAddress> for [u8; 16] {
    #[inline]
    fn from(value: MulticastAddress) -> Self {
        value.octets
    }
}

impl From<[u8; 16]> for MulticastAddress {
    #[inline]
    fn from(value: [u8; 16]) -> Self {
        MulticastAddress { octets: value }
    }
}

impl From<core::net::Ipv6Addr> for MulticastAddress {
    #[inline]
    fn from(value: core::net::Ipv6Addr) -> Self {
        MulticastAddress {
            octets: value.octets(),
        }
    }
}

impl From<MulticastAddress> for core::net::Ipv6Addr {
    #[inline]
    fn from(value: MulticastAddress) -> Self {
        core::net::Ipv6Addr::from(value.octets)
    }
}
