use crate::mld::MulticastAddress;

/// MLDv1 "Multicast Listener Report" message type (RFC 2710 §3, type = 131, 24 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ListenerReportV1Type {
    /// The IPv6 multicast address being reported.
    pub multicast_address: MulticastAddress,
}

impl ListenerReportV1Type {
    /// Number of bytes/octets a [`ListenerReportV1Type`] message takes up in serialized form.
    pub const LEN: usize = 24;
}
