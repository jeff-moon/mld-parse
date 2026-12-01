/// MLDv2 "Multicast Listener Report" header (RFC 3810 §5.2, type = 143, 8 bytes).
///
/// ```text
/// 0                   1                   2                   3
/// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  -
/// |   Type = 143  |   Reserved    |           Checksum            |  | part of header
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  | and this type
/// |           Reserved            |Nr of Mcast Address Records (M)|  ↓
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  -
/// |                                                               |  |
/// .                  Multicast Address Record [1]                 .  | part of payload
/// |                                                               |  ↓
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  -
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ListenerReportV2Header {
    /// Reserved bytes 4-5 (should be 0 when transmitting).
    pub reserved: [u8; 2],

    /// Number of Multicast Address Records present in the report payload.
    pub num_of_records: u16,
}

impl ListenerReportV2Header {
    /// Number of bytes/octets a [`ListenerReportV2Header`] takes up in serialized form.
    pub const LEN: usize = 8;
}
