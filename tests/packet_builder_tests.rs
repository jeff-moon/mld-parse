use core::net::Ipv6Addr;
use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
use mld_parse::{mld, MldSlice, MldType, PacketBuilderIpExt};

const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const DST_MAC: [u8; 6] = [0x33, 0x33, 0x00, 0x00, 0x00, 0x01];
const SRC_IPV6: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const DST_IPV6: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

#[test]
fn packet_builder_mldv1_query_roundtrip() {
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv6(SRC_IPV6, DST_IPV6, 1)
        .mld(MldType::ListenerQuery(mld::ListenerQueryType {
            max_response_delay: 10_000,
            multicast_address: [0; 16].into(),
        }));

    let expected_size = builder.size(0);
    let mut packet = Vec::with_capacity(expected_size);
    builder.write(&mut packet, &[]).unwrap();
    assert_eq!(packet.len(), expected_size);

    let sliced = SlicedPacket::from_ethernet(&packet).unwrap();
    let icmpv6 = match sliced.transport.unwrap() {
        TransportSlice::Icmpv6(s) => s,
        other => panic!("expected Icmpv6, got {:?}", other),
    };
    assert!(icmpv6.is_checksum_valid(SRC_IPV6, DST_IPV6));

    let mld_slice = MldSlice::from_icmpv6_slice(&icmpv6).unwrap();
    assert!(mld_slice.is_checksum_valid(SRC_IPV6, DST_IPV6));
    match mld_slice {
        MldSlice::ListenerQuery(q) => {
            assert_eq!(q.max_response_delay(), 10_000);
            assert!(q.multicast_address().is_zero());
        }
        other => panic!("expected ListenerQuery, got {:?}", other),
    }
}

#[test]
fn packet_builder_mldv2_query_with_sources_write_to_slice() {
    let src1 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
    let mut q_hdr = mld::ListenerQueryWithSourcesHeader {
        max_response_code: mld::MaxResponseCode(5000),
        multicast_address: DST_IPV6.into(),
        raw_byte_24: 0,
        qqic: 125,
        num_of_sources: 1,
    };
    q_hdr.set_qrv(mld::Qrv::try_new(2).unwrap());

    let builder = PacketBuilder::ipv6(SRC_IPV6, DST_IPV6, 1)
        .mld(MldType::ListenerQueryWithSources(q_hdr.clone()));

    let mut buf = [0u8; 256];
    let written = builder.write_to_slice(&mut buf, &src1).unwrap();
    assert_eq!(written, 40 + 28 + 16);

    let sliced = SlicedPacket::from_ip(&buf[..written]).unwrap();
    let icmpv6 = match sliced.transport.unwrap() {
        TransportSlice::Icmpv6(s) => s,
        other => panic!("expected Icmpv6, got {:?}", other),
    };
    let mld_slice = MldSlice::from_icmpv6_slice(&icmpv6).unwrap();
    assert!(mld_slice.is_checksum_valid(SRC_IPV6, DST_IPV6));
    match mld_slice {
        MldSlice::ListenerQueryWithSources(q) => {
            assert_eq!(q.to_header(), q_hdr);
            assert_eq!(q.source_addresses().collect::<Vec<_>>(), vec![src1]);
        }
        other => panic!("expected ListenerQueryWithSources, got {:?}", other),
    }
}

#[test]
fn packet_builder_mldv2_report_write_to_vec() {
    let rec = mld::MulticastAddressRecordV2Header {
        record_type: mld::MulticastAddressRecordType::CHANGE_TO_EXCLUDE_MODE,
        aux_data_len: 0,
        num_of_sources: 0,
        multicast_address: DST_IPV6,
    };
    let payload = rec.to_bytes();

    let builder = PacketBuilder::ipv6(SRC_IPV6, DST_IPV6, 1).mld(MldType::ListenerReportV2(
        mld::ListenerReportV2Header {
            reserved: [0, 0],
            num_of_records: 1,
        },
    ));

    let mut packet = Vec::new();
    builder.write_to_vec(&mut packet, &payload).unwrap();

    let sliced = SlicedPacket::from_ip(&packet).unwrap();
    let icmpv6 = match sliced.transport.unwrap() {
        TransportSlice::Icmpv6(s) => s,
        other => panic!("expected Icmpv6, got {:?}", other),
    };
    let mld_slice = MldSlice::from_icmpv6_slice(&icmpv6).unwrap();
    assert!(mld_slice.is_checksum_valid(SRC_IPV6, DST_IPV6));
    match mld_slice {
        MldSlice::ListenerReportV2(r) => {
            let records: Vec<_> = r
                .multicast_address_records()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].header(), rec);
        }
        other => panic!("expected ListenerReportV2, got {:?}", other),
    }
}
