//! Tests for BIP155 serialization/deserialization

#[cfg(test)]
mod tests {
    use crate::network::{AddrV2Message, AddressType, NetworkAddressV2};
    use crate::wire::{deserialize_addrv2, serialize_addrv2};

    #[test]
    fn test_serialize_deserialize_addrv2_ipv4() {
        let ipv4_addr = vec![192, 168, 1, 1];
        let addr = NetworkAddressV2::new(1234567890, 1, AddressType::IPv4, ipv4_addr.clone(), 8333)
            .unwrap();
        let addrv2 = AddrV2Message {
            addresses: vec![addr],
        };

        let serialized = serialize_addrv2(&addrv2).unwrap();
        let deserialized = deserialize_addrv2(&serialized).unwrap();

        assert_eq!(addrv2.addresses.len(), deserialized.addresses.len());
        assert_eq!(addrv2.addresses[0].time, deserialized.addresses[0].time);
        assert_eq!(
            addrv2.addresses[0].services,
            deserialized.addresses[0].services
        );
        assert_eq!(
            addrv2.addresses[0].address_type,
            deserialized.addresses[0].address_type
        );
        assert_eq!(
            addrv2.addresses[0].address,
            deserialized.addresses[0].address
        );
        assert_eq!(addrv2.addresses[0].port, deserialized.addresses[0].port);
    }

    #[test]
    fn test_serialize_deserialize_addrv2_ipv6() {
        let ipv6_addr = vec![
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01,
        ];
        let addr = NetworkAddressV2::new(1234567890, 1, AddressType::IPv6, ipv6_addr.clone(), 8333)
            .unwrap();
        let addrv2 = AddrV2Message {
            addresses: vec![addr],
        };

        let serialized = serialize_addrv2(&addrv2).unwrap();
        let deserialized = deserialize_addrv2(&serialized).unwrap();

        assert_eq!(
            addrv2.addresses[0].address_type,
            deserialized.addresses[0].address_type
        );
        assert_eq!(
            addrv2.addresses[0].address,
            deserialized.addresses[0].address
        );
    }

    #[test]
    fn test_serialize_deserialize_addrv2_tor_v3() {
        let mut tor_addr = vec![0u8; 32];
        for i in 0..32 {
            tor_addr[i] = i as u8;
        }
        let addr = NetworkAddressV2::new(1234567890, 1, AddressType::TorV3, tor_addr.clone(), 8333)
            .unwrap();
        let addrv2 = AddrV2Message {
            addresses: vec![addr],
        };

        let serialized = serialize_addrv2(&addrv2).unwrap();
        let deserialized = deserialize_addrv2(&serialized).unwrap();

        assert_eq!(
            addrv2.addresses[0].address_type,
            deserialized.addresses[0].address_type
        );
        assert_eq!(
            addrv2.addresses[0].address,
            deserialized.addresses[0].address
        );
    }

    #[test]
    fn test_serialize_deserialize_addrv2_multiple() {
        let mut addresses = Vec::new();

        // IPv4
        let ipv4_addr = vec![192, 168, 1, 1];
        addresses.push(
            NetworkAddressV2::new(1234567890, 1, AddressType::IPv4, ipv4_addr, 8333).unwrap(),
        );

        // IPv6
        let ipv6_addr = vec![
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01,
        ];
        addresses.push(
            NetworkAddressV2::new(1234567890, 1, AddressType::IPv6, ipv6_addr, 8333).unwrap(),
        );

        // Tor v3
        let mut tor_addr = vec![0u8; 32];
        for i in 0..32 {
            tor_addr[i] = i as u8;
        }
        addresses.push(
            NetworkAddressV2::new(1234567890, 1, AddressType::TorV3, tor_addr, 8333).unwrap(),
        );

        let addrv2 = AddrV2Message { addresses };

        let serialized = serialize_addrv2(&addrv2).unwrap();
        let deserialized = deserialize_addrv2(&serialized).unwrap();

        assert_eq!(addrv2.addresses.len(), deserialized.addresses.len());
        for i in 0..addrv2.addresses.len() {
            assert_eq!(
                addrv2.addresses[i].address_type,
                deserialized.addresses[i].address_type
            );
            assert_eq!(
                addrv2.addresses[i].address,
                deserialized.addresses[i].address
            );
        }
    }

    #[test]
    fn test_deserialize_addrv2_skips_unknown_network_id() {
        let ipv4 = NetworkAddressV2::new(
            1_700_000_000,
            9,
            AddressType::IPv4,
            vec![192, 0, 2, 1],
            8333,
        )
        .unwrap();
        let torv3 =
            NetworkAddressV2::new(1_700_000_001, 1, AddressType::TorV3, vec![0x5a; 32], 9050)
                .unwrap();

        // Build BIP155 wire message with 3 entries: IPv4, unknown networkID 0x42 (12 bytes), TorV3.
        let mut raw = Vec::new();
        raw.push(3); // count = 3
        let first = serialize_addrv2(&AddrV2Message {
            addresses: vec![ipv4.clone()],
        })
        .unwrap();
        raw.extend_from_slice(&first[1..]); // skip leading count=1
        // Unknown networkID entry: time(4) + services(varint 1) + networkID(0x42) + len(12) + addr(12) + port(2)
        raw.extend_from_slice(&1_700_000_002u32.to_le_bytes());
        raw.push(1); // services = 1
        raw.push(0x42); // unknown networkID
        raw.push(12); // addr_len = 12 (<= 512)
        raw.extend_from_slice(&[0xee; 12]);
        raw.extend_from_slice(&8333u16.to_be_bytes());
        let third = serialize_addrv2(&AddrV2Message {
            addresses: vec![torv3.clone()],
        })
        .unwrap();
        raw.extend_from_slice(&third[1..]);

        let decoded = deserialize_addrv2(&raw).unwrap();
        assert_eq!(decoded.addresses.len(), 2);
        assert_eq!(decoded.addresses[0], ipv4);
        assert_eq!(decoded.addresses[1], torv3);
    }

    #[test]
    fn test_deserialize_addrv2_rejects_oversized_unknown_network_id() {
        let mut raw = Vec::new();
        raw.push(1); // count = 1
        raw.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        raw.push(1); // services
        raw.push(0x42); // unknown networkID
        // CompactSize(513): 0xfd 0x01 0x02
        raw.push(0xfd);
        raw.extend_from_slice(&513u16.to_le_bytes());
        raw.extend_from_slice(&vec![0u8; 513]);
        raw.extend_from_slice(&8333u16.to_be_bytes());

        assert!(deserialize_addrv2(&raw).is_err());
    }
}
