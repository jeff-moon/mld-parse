/// Record Type value within an [`crate::mld::MulticastAddressRecordV2Header`]
/// (RFC 3810 §5.2.12).
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct MulticastAddressRecordType(pub u8);

impl MulticastAddressRecordType {
    /// Indicates that the interface has a filter mode of INCLUDE for
    /// the specified multicast address.
    pub const MODE_IS_INCLUDE: MulticastAddressRecordType = MulticastAddressRecordType(1);

    /// Indicates that the interface has a filter mode of EXCLUDE for
    /// the specified multicast address.
    pub const MODE_IS_EXCLUDE: MulticastAddressRecordType = MulticastAddressRecordType(2);

    /// Indicates that the interface has changed to INCLUDE filter mode
    /// for the specified multicast address.
    pub const CHANGE_TO_INCLUDE_MODE: MulticastAddressRecordType = MulticastAddressRecordType(3);

    /// Indicates that the interface has changed to EXCLUDE filter mode
    /// for the specified multicast address.
    pub const CHANGE_TO_EXCLUDE_MODE: MulticastAddressRecordType = MulticastAddressRecordType(4);

    /// Indicates that the Source Address fields in this Multicast Address
    /// Record contain a list of the additional sources that the node
    /// wishes to listen to, for packets sent to the specified multicast
    /// address.
    pub const ALLOW_NEW_SOURCES: MulticastAddressRecordType = MulticastAddressRecordType(5);

    /// Indicates that the Source Address fields in this Multicast Address
    /// Record contain a list of the sources that the node no longer
    /// wishes to listen to, for packets sent to the specified multicast
    /// address.
    pub const BLOCK_OLD_SOURCES: MulticastAddressRecordType = MulticastAddressRecordType(6);
}
