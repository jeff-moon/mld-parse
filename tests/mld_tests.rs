use core::net::Ipv6Addr;
use etherparse::{
    err::{Layer, LenError},
    Icmpv6Slice, LenSource,
};
use mld_parse::{mld::*, MldHeader, MldSlice, MldType};

const SRC_IP: [u8; 16] = [
    0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x00, 0x01,
];
const ALL_NODES_IP: [u8; 16] = [
    0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];
const MLDV2_ROUTERS_IP: [u8; 16] = [
    0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x16,
];
const GROUP_IP: [u8; 16] = [
    0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfb,
];

#[test]
fn mldv1_query_roundtrip_and_checksum() {
    let header = MldHeader::with_checksum(
        MldType::ListenerQuery(ListenerQueryType {
            max_response_delay: 10_000,
            multicast_address: MulticastAddress::from(Ipv6Addr::UNSPECIFIED),
        }),
        SRC_IP,
        ALL_NODES_IP,
        &[],
    )
    .unwrap();

    let bytes = header.to_bytes();
    assert_eq!(bytes.len(), 24);
    assert_eq!(bytes[0], MLD_TYPE_LISTENER_QUERY);

    // Cross-check checksum with etherparse::Icmpv6Slice!
    let icmpv6 = Icmpv6Slice::from_slice(&bytes).unwrap();
    assert!(icmpv6.is_checksum_valid(SRC_IP, ALL_NODES_IP));

    let slice = MldSlice::from_icmpv6_slice(&icmpv6).unwrap();
    assert!(slice.is_checksum_valid(SRC_IP, ALL_NODES_IP));
    assert_eq!(slice.header(), header);
    assert_eq!(slice.header_len(), 24);
    assert_eq!(slice.payload(), &[]);

    match slice {
        MldSlice::ListenerQuery(q) => {
            assert_eq!(q.max_response_delay(), 10_000);
            assert!(q.multicast_address().is_zero());
            assert_eq!(q.checksum(), header.checksum);
        }
        other => panic!("expected ListenerQuery, got {:?}", other),
    }

    // Flipping a bit invalidates checksum
    let mut corrupted = bytes.to_vec();
    corrupted[10] ^= 0x01;
    let bad_slice = MldSlice::from_slice(&corrupted).unwrap();
    assert!(!bad_slice.is_checksum_valid(SRC_IP, ALL_NODES_IP));
}

#[test]
fn mldv1_report_and_done() {
    let report_hdr = MldHeader::with_checksum(
        MldType::ListenerReportV1(ListenerReportV1Type {
            multicast_address: GROUP_IP.into(),
        }),
        SRC_IP,
        GROUP_IP,
        &[],
    )
    .unwrap();
    let report_bytes = report_hdr.to_bytes();
    assert_eq!(report_bytes.len(), 24);
    let report_slice = MldSlice::from_slice(&report_bytes).unwrap();
    assert!(report_slice.is_checksum_valid(SRC_IP, GROUP_IP));
    match report_slice {
        MldSlice::ListenerReportV1(r) => {
            assert_eq!(r.multicast_address().octets, GROUP_IP);
            assert_eq!(r.payload(), &[]);
        }
        other => panic!("expected ListenerReportV1, got {:?}", other),
    }

    let done_hdr = MldHeader::with_checksum(
        MldType::ListenerDone(ListenerDoneType {
            multicast_address: GROUP_IP.into(),
        }),
        SRC_IP,
        ALL_NODES_IP,
        &[],
    )
    .unwrap();
    let done_bytes = done_hdr.to_bytes();
    let done_slice = MldSlice::from_slice(&done_bytes).unwrap();
    assert!(done_slice.is_checksum_valid(SRC_IP, ALL_NODES_IP));
    match done_slice {
        MldSlice::ListenerDone(d) => {
            assert_eq!(d.multicast_address().octets, GROUP_IP);
        }
        other => panic!("expected ListenerDone, got {:?}", other),
    }
}

#[test]
fn mldv2_query_with_sources() {
    let mut query_hdr = ListenerQueryWithSourcesHeader {
        max_response_code: MaxResponseCode(0x8000 | (2 << 12) | 0x0100),
        multicast_address: GROUP_IP.into(),
        raw_byte_24: 0,
        qqic: 125,
        num_of_sources: 2,
    };
    query_hdr.set_flags(0b0101);
    query_hdr.set_s_flag(true);
    query_hdr.set_qrv(Qrv::try_new(2).unwrap());

    assert_eq!(query_hdr.flags(), 0b0101);
    assert!(query_hdr.s_flag());
    assert_eq!(query_hdr.qrv().value(), 2);

    let src1: [u8; 16] = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
    let src2: [u8; 16] = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets();
    let mut payload = Vec::new();
    payload.extend_from_slice(&src1);
    payload.extend_from_slice(&src2);

    let hdr = MldHeader::with_checksum(
        MldType::ListenerQueryWithSources(query_hdr.clone()),
        SRC_IP,
        ALL_NODES_IP,
        &payload,
    )
    .unwrap();

    let mut wire = Vec::new();
    hdr.write(&mut wire).unwrap();
    wire.extend_from_slice(&payload);
    assert_eq!(wire.len(), 28 + 32);

    let slice = MldSlice::from_slice(&wire).unwrap();
    assert!(slice.is_checksum_valid(SRC_IP, ALL_NODES_IP));
    assert_eq!(slice.header(), hdr);
    assert_eq!(slice.header_len(), 28);

    match slice {
        MldSlice::ListenerQueryWithSources(q) => {
            assert_eq!(q.to_header(), query_hdr);
            assert_eq!(q.num_of_sources(), 2);
            let sources: Vec<[u8; 16]> = q.source_addresses().collect();
            assert_eq!(sources, vec![src1, src2]);
        }
        other => panic!("expected ListenerQueryWithSources, got {:?}", other),
    }

    // Truncated source list must fail in from_slice
    let err = MldSlice::from_slice(&wire[..28 + 16]).unwrap_err();
    assert_eq!(
        err,
        LenError {
            required_len: 28 + 32,
            len: 28 + 16,
            len_source: LenSource::Slice,
            layer: Layer::Icmpv6,
            layer_start_offset: 0,
        }
    );
}

#[test]
fn mldv2_report_with_records() {
    let rec1_hdr = MulticastAddressRecordV2Header {
        record_type: MulticastAddressRecordType::CHANGE_TO_EXCLUDE_MODE,
        aux_data_len: 0,
        num_of_sources: 0,
        multicast_address: GROUP_IP,
    };

    let src1: [u8; 16] = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 10).octets();
    let rec2_hdr = MulticastAddressRecordV2Header {
        record_type: MulticastAddressRecordType::ALLOW_NEW_SOURCES,
        aux_data_len: 1, // 4 bytes aux data
        num_of_sources: 1,
        multicast_address: ALL_NODES_IP,
    };

    let mut payload = Vec::new();
    rec1_hdr.write(&mut payload).unwrap();
    rec2_hdr.write(&mut payload).unwrap();
    payload.extend_from_slice(&src1);
    payload.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    let hdr = MldHeader::with_checksum(
        MldType::ListenerReportV2(ListenerReportV2Header {
            reserved: [0, 0],
            num_of_records: 2,
        }),
        SRC_IP,
        MLDV2_ROUTERS_IP,
        &payload,
    )
    .unwrap();

    let mut wire = hdr.to_bytes().to_vec();
    wire.extend_from_slice(&payload);

    let slice = MldSlice::from_slice(&wire).unwrap();
    assert!(slice.is_checksum_valid(SRC_IP, MLDV2_ROUTERS_IP));
    assert_eq!(slice.header(), hdr);
    assert_eq!(slice.header_len(), 8);

    let report = match slice {
        MldSlice::ListenerReportV2(r) => r,
        other => panic!("expected ListenerReportV2, got {:?}", other),
    };
    let records: Vec<_> = report
        .multicast_address_records()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(records.len(), 2);

    assert_eq!(
        records[0].record_type(),
        MulticastAddressRecordType::CHANGE_TO_EXCLUDE_MODE
    );
    assert_eq!(records[0].multicast_address(), GROUP_IP);
    assert_eq!(records[0].num_of_sources(), 0);
    assert_eq!(records[0].aux_data(), &[]);

    assert_eq!(
        records[1].record_type(),
        MulticastAddressRecordType::ALLOW_NEW_SOURCES
    );
    assert_eq!(records[1].multicast_address(), ALL_NODES_IP);
    assert_eq!(
        records[1].source_addresses().collect::<Vec<_>>(),
        vec![src1]
    );
    assert_eq!(records[1].aux_data(), &[0xDE, 0xAD, 0xBE, 0xEF]);
}

#[test]
fn mld_max_response_code_decoding() {
    // Linear range (< 32768)
    assert_eq!(MaxResponseCode(0).as_millis(), 0);
    assert_eq!(MaxResponseCode(10_000).as_millis(), 10_000);
    assert_eq!(MaxResponseCode(32_767).as_millis(), 32_767);

    // Exponential range (>= 32768): (mant | 0x1000) << (exp + 3)
    // exp = 0, mant = 0 -> 0x1000 << 3 = 32768
    assert_eq!(MaxResponseCode(0x8000).as_millis(), 32_768);
    // exp = 7, mant = 0x0FFF -> 0x1FFF << 10 = 8_387_584
    assert_eq!(MaxResponseCode(0xFFFF).as_millis(), 0x1FFF << 10);
}

#[test]
fn mld_error_cases_and_unknown() {
    // Too short (< 8)
    for len in 0..8 {
        assert!(MldSlice::from_slice(&[0u8; 8][..len]).is_err());
    }

    // Query with invalid lengths (8..24 and 25..28)
    for bad_len in (8..24).chain(25..28) {
        let mut buf = vec![0u8; bad_len];
        buf[0] = MLD_TYPE_LISTENER_QUERY;
        assert!(MldSlice::from_slice(&buf).is_err());
        assert!(MldHeader::from_slice(&buf).is_err());
    }

    // MLDv1 Report / Done shorter than 24 bytes
    for ty in [MLDV1_TYPE_LISTENER_REPORT, MLDV1_TYPE_LISTENER_DONE] {
        let mut buf = [0u8; 23];
        buf[0] = ty;
        assert!(MldSlice::from_slice(&buf).is_err());
    }

    // Unknown type
    let raw = [0x99, 0x01, 0x12, 0x34, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
    let slice = MldSlice::from_slice(&raw).unwrap();
    match slice {
        MldSlice::Unknown(u) => {
            assert_eq!(u.type_u8(), 0x99);
            assert_eq!(u.code_u8(), 0x01);
            assert_eq!(u.checksum(), 0x1234);
            assert_eq!(u.raw_bytes_4_7(), [0xAA, 0xBB, 0xCC, 0xDD]);
            assert_eq!(u.payload(), &[0xEE]);
        }
        other => panic!("expected Unknown, got {:?}", other),
    }
}
