/// Unknown MLD / ICMPv6 message header (8 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UnknownHeader {
    /// The unrecognized ICMPv6 / MLD type byte (byte 0).
    pub mld_type: u8,
    /// The code byte (byte 1).
    pub code: u8,
    /// Bytes 4 through 7 of the header.
    pub raw_bytes_4_7: [u8; 4],
}

impl UnknownHeader {
    /// Number of bytes/octets an [`UnknownHeader`] takes up in serialized form.
    pub const LEN: usize = 8;
}
