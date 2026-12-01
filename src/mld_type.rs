use crate::mld;

/// MLD message type specific data (excluding checksum).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MldType {
    /// Multicast Listener Query message type (MLDv1, type = 130, 24 bytes).
    ListenerQuery(mld::ListenerQueryType),

    /// Multicast Listener Query message type (MLDv2, type = 130, >= 28 bytes) with sources.
    ListenerQueryWithSources(mld::ListenerQueryWithSourcesHeader),

    /// Multicast Listener Report message type (MLDv1, type = 131, 24 bytes).
    ListenerReportV1(mld::ListenerReportV1Type),

    /// Multicast Listener Done message type (MLDv1, type = 132, 24 bytes).
    ListenerDone(mld::ListenerDoneType),

    /// Multicast Listener Report message type (MLDv2, type = 143, 8-byte header + records).
    ListenerReportV2(mld::ListenerReportV2Header),

    /// Unknown type of MLD / ICMPv6 message.
    Unknown(mld::UnknownHeader),
}
