# mld-parse

Zero-copy **MLD** (Multicast Listener Discovery) parsing, owned header types, serialization, and [`etherparse`](https://crates.io/crates/etherparse) `PacketBuilder` support for:

- **MLDv1** (RFC 2710): Multicast Listener Query, Multicast Listener Report, Multicast Listener Done.
- **MLDv2** (RFC 3810): Multicast Listener Query (with sources, QRV, QQIC, Max Response Code), Multicast Listener Report (with variable-length Multicast Address Records).

Structured in the exact same style as `etherparse::igmp` / `IgmpSlice` / `IgmpHeader`.

## Features

| Feature | Default | Description |
| --- | --- | --- |
| `std` | Yes | Enables `std::io::Write` methods and `alloc`. |
| `alloc` | Via `std` | Enables `write_to_vec` and unbounded `PacketBuilder` slice buffers. |
| *(none)* | — | Full `#![no_std]` without allocator support. |

```toml
[dependencies]
etherparse = "0.21"
mld-parse = "0.1"
```

## Example

### Building & Parsing MLD (MLDv1 / MLDv2)

```rust
use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
use mld_parse::{mld, MldSlice, MldType, PacketBuilderIpExt};

let src_ip = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
let dst_ip = mld::ALL_NODES_MULTICAST_ADDR;

// Build an Ethernet II + IPv6 + MLDv1 General Query with automatic ICMPv6 checksum
let builder = PacketBuilder::ethernet2([0x02, 0, 0, 0, 0, 1], [0x33, 0x33, 0, 0, 0, 1])
    .ipv6(src_ip, dst_ip, 1)
    .mld(MldType::ListenerQuery(mld::ListenerQueryType {
        max_response_delay: 10_000,
        multicast_address: [0; 16].into(),
    }));

let mut packet = Vec::with_capacity(builder.size(0));
builder.write(&mut packet, &[]).unwrap();

// Parse back via etherparse::SlicedPacket + MldSlice::from_icmpv6_slice
let sliced = SlicedPacket::from_ethernet(&packet).unwrap();
if let Some(TransportSlice::Icmpv6(icmpv6)) = sliced.transport {
    let mld_slice = MldSlice::from_icmpv6_slice(&icmpv6).unwrap();
    assert!(mld_slice.is_checksum_valid(src_ip, dst_ip));
}
```

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
