//! MLD (Multicast Listener Discovery) protocol types for MLDv1 (RFC 2710)
//! and MLDv2 (RFC 3810), structured in the same style as [`etherparse::igmp`].

mod listener_done_slice;
pub use listener_done_slice::*;

mod listener_done_type;
pub use listener_done_type::*;

mod listener_query_slice;
pub use listener_query_slice::*;

mod listener_query_type;
pub use listener_query_type::*;

mod listener_query_with_sources_header;
pub use listener_query_with_sources_header::*;

mod listener_query_with_sources_slice;
pub use listener_query_with_sources_slice::*;

mod listener_report_v1_slice;
pub use listener_report_v1_slice::*;

mod listener_report_v1_type;
pub use listener_report_v1_type::*;

mod listener_report_v2_header;
pub use listener_report_v2_header::*;

mod listener_report_v2_slice;
pub use listener_report_v2_slice::*;

mod max_response_code;
pub use max_response_code::*;

mod mld_unknown_slice;
pub use mld_unknown_slice::*;

mod multicast_address;
pub use multicast_address::*;

mod multicast_address_record_type;
pub use multicast_address_record_type::*;

mod multicast_address_record_v2_header;
pub use multicast_address_record_v2_header::*;

mod multicast_address_record_v2_slice;
pub use multicast_address_record_v2_slice::*;

mod unknown_header;
pub use unknown_header::*;

/// Re-export of [`etherparse::igmp::Qrv`] (3-bit Querier's Robustness Variable,
/// identical between IGMPv3 and MLDv2).
pub use etherparse::igmp::Qrv;

/// ICMPv6 type for "Multicast Listener Query" (same in MLDv1 and MLDv2).
pub const MLD_TYPE_LISTENER_QUERY: u8 = 130;

/// ICMPv6 type for MLDv1 "Multicast Listener Report" (RFC 2710).
pub const MLDV1_TYPE_LISTENER_REPORT: u8 = 131;

/// ICMPv6 type for MLDv1 "Multicast Listener Done" (RFC 2710).
pub const MLDV1_TYPE_LISTENER_DONE: u8 = 132;

/// ICMPv6 type for MLDv2 "Multicast Listener Report" (RFC 3810).
pub const MLDV2_TYPE_LISTENER_REPORT: u8 = 143;

/// Link-local All Nodes multicast address (`ff02::1`), destination for MLD General Queries.
pub const ALL_NODES_MULTICAST_ADDR: [u8; 16] =
    [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];

/// Link-local All Routers multicast address (`ff02::2`), destination for MLDv1 Done messages.
pub const ALL_ROUTERS_MULTICAST_ADDR: [u8; 16] =
    [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02];

/// Link-local All MLDv2-capable Routers multicast address (`ff02::16`),
/// destination for MLDv2 Listener Reports (RFC 3810 §5.2.14).
pub const MLDV2_ROUTERS_MULTICAST_ADDR: [u8; 16] =
    [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x16];
