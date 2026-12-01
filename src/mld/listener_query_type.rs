use crate::mld::MulticastAddress;

/// MLDv1 "Multicast Listener Query" message type (RFC 2710 §3, type = 130, 24 bytes).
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
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ListenerQueryType {
    /// Maximum time allowed before sending a responding report, in milliseconds.
    pub max_response_delay: u16,

    /// The IPv6 multicast address being queried (set to `::` for General Queries).
    pub multicast_address: MulticastAddress,
}

impl ListenerQueryType {
    /// Number of bytes/octets a [`ListenerQueryType`] message takes up in serialized form.
    pub const LEN: usize = 24;
}
