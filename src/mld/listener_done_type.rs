use crate::mld::MulticastAddress;

/// MLDv1 "Multicast Listener Done" message type (RFC 2710 §3, type = 132, 24 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ListenerDoneType {
    /// The IPv6 multicast address the node is ceasing to listen to.
    pub multicast_address: MulticastAddress,
}

impl ListenerDoneType {
    /// Number of bytes/octets a [`ListenerDoneType`] message takes up in serialized form.
    pub const LEN: usize = 24;
}
