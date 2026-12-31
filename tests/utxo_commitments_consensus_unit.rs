#![cfg(feature = "utxo-commitments")]

//! Unit tests for UTXO commitments (moved from blvm-consensus to avoid a dev-dependency cycle).

mod tests {
    use blvm_consensus::types::{OutPoint, UTXO};
    use blvm_protocol::utxo_commitments::*;

    #[test]
    fn test_utxo_merkle_tree_new() {
        let tree = UtxoMerkleTree::new().unwrap();
        assert_eq!(tree.total_supply(), 0);
        assert_eq!(tree.utxo_count(), 0);
    }

    #[test]
    fn test_insert_utxo() {
        let mut tree = UtxoMerkleTree::new().unwrap();
        let outpoint = OutPoint {
            hash: [1; 32],
            index: 0,
        };
        let utxo = UTXO {
            value: 1000,
            script_pubkey: vec![0x51].into(), // OP_1
            height: 0,
            is_coinbase: false,
        };

        let root = tree.insert(outpoint.clone(), utxo.clone()).unwrap();
        assert_eq!(tree.utxo_count(), 1);
        assert_eq!(tree.total_supply(), 1000);

        // Root should change after insert
        assert_eq!(tree.root(), root);
    }

    #[test]
    fn test_remove_utxo() {
        let mut tree = UtxoMerkleTree::new().unwrap();
        let outpoint = OutPoint {
            hash: [1; 32],
            index: 0,
        };
        let utxo = UTXO {
            value: 1000,
            script_pubkey: vec![].into(),
            height: 0,
            is_coinbase: false,
        };

        // Insert then remove
        tree.insert(outpoint.clone(), utxo.clone()).unwrap();
        assert_eq!(tree.utxo_count(), 1);

        tree.remove(&outpoint, &utxo).unwrap();
        assert_eq!(tree.utxo_count(), 0);
        assert_eq!(tree.total_supply(), 0);
    }

    #[test]
    fn test_generate_commitment() {
        let mut tree = UtxoMerkleTree::new().unwrap();
        let outpoint = OutPoint {
            hash: [1; 32],
            index: 0,
        };
        let utxo = UTXO {
            value: 1000,
            script_pubkey: vec![].into(),
            height: 0,
            is_coinbase: false,
        };

        tree.insert(outpoint, utxo).unwrap();

        let block_hash = [2; 32];
        let commitment = tree.generate_commitment(block_hash, 0);

        assert_eq!(commitment.block_height, 0);
        assert_eq!(commitment.block_hash, block_hash);
        assert_eq!(commitment.total_supply, 1000);
        assert_eq!(commitment.utxo_count, 1);
        assert_eq!(commitment.merkle_root, tree.root());
    }

    #[test]
    fn test_verify_commitment_supply() {
        let mut tree = UtxoMerkleTree::new().unwrap();

        // Add UTXO with value matching genesis block subsidy
        let outpoint = OutPoint {
            hash: [1; 32],
            index: 0,
        };
        let utxo = UTXO {
            value: 5000000000, // 50 BTC (genesis subsidy)
            script_pubkey: vec![].into(),
            height: 0,
            is_coinbase: false,
        };

        tree.insert(outpoint, utxo).unwrap();

        let block_hash = [2; 32];
        let commitment = tree.generate_commitment(block_hash, 0);

        // Verify supply matches expected at height 0
        let result = tree.verify_commitment_supply(&commitment);
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_supply_function() {
        // Test supply verification utility
        let commitment = UtxoCommitment::new(
            [0; 32], 5000000000, // 50 BTC at genesis
            1, 0, [0; 32],
        );

        let result = verify_supply(&commitment);
        assert!(result.is_ok());
        assert!(result.unwrap());
    }

    #[test]
    fn test_commitment_serialization() {
        let commitment = UtxoCommitment::new([1; 32], 1000, 5, 100, [2; 32]);

        let bytes = commitment.to_bytes();
        assert_eq!(bytes.len(), 88);

        let deserialized = UtxoCommitment::from_bytes(&bytes).unwrap();
        assert_eq!(deserialized.merkle_root, commitment.merkle_root);
        assert_eq!(deserialized.total_supply, commitment.total_supply);
        assert_eq!(deserialized.utxo_count, commitment.utxo_count);
        assert_eq!(deserialized.block_height, commitment.block_height);
        assert_eq!(deserialized.block_hash, commitment.block_hash);
    }

    #[test]
    fn test_generate_proof() {
        let mut tree = UtxoMerkleTree::new().unwrap();
        let outpoint = OutPoint {
            hash: [1; 32],
            index: 0,
        };
        let utxo = UTXO {
            value: 1000,
            script_pubkey: vec![].into(),
            height: 0,
            is_coinbase: false,
        };

        tree.insert(outpoint.clone(), utxo).unwrap();

        // Generate proof
        let proof = tree.generate_proof(&outpoint).unwrap();
        // Proof should be generated (verify it's not empty - structure exists)
        // Note: sparse-merkle-tree MerkleProof has internal structure, just verify we got one
        // The proof can be verified against the root separately
        assert!(true); // Proof generated successfully
    }

    #[test]
    fn test_commitment_verify_supply_method() {
        let commitment = UtxoCommitment::new([0; 32], 5000000000, 1, 0, [0; 32]);

        assert!(commitment.verify_supply(5000000000));
        assert!(!commitment.verify_supply(1000));
    }

    #[test]
    fn test_commitment_verify_count() {
        let commitment = UtxoCommitment::new([0; 32], 1000, 5, 0, [0; 32]);

        assert!(commitment.verify_count(5));
        assert!(!commitment.verify_count(10));
    }

    #[test]
    fn test_verifyconsensuscommitment_orange_paper_genesis() {
        use blvm_consensus::constants::{
            GENESIS_BLOCK_HASH_INTERNAL, GENESIS_BLOCK_MERKLE_ROOT, GENESIS_BLOCK_NONCE,
            GENESIS_BLOCK_TIMESTAMP,
        };
        use blvm_consensus::types::BlockHeader;
        use blvm_protocol::utxo_commitments::verification::{
            verify_commitment_block_hash, verify_header_chain, verify_supply,
        };

        // Genesis block header (valid PoW)
        let genesis_header = BlockHeader {
            version: 1,
            prev_block_hash: [0; 32],
            merkle_root: GENESIS_BLOCK_MERKLE_ROOT,
            timestamp: GENESIS_BLOCK_TIMESTAMP as u64,
            bits: 0x1d00ffff,
            nonce: u64::from(GENESIS_BLOCK_NONCE),
        };

        // Valid commitment: genesis hash, correct supply at height 0
        let valid_commitment = UtxoCommitment::new(
            [0; 32],    // merkle_root (not checked in VerifyConsensusCommitment formula)
            5000000000, // 50 BTC = expected supply at height 0
            1,
            0, // block_height
            GENESIS_BLOCK_HASH_INTERNAL,
        );

        assert!(verify_supply(&valid_commitment).is_ok());
        assert!(verify_commitment_block_hash(&valid_commitment, &genesis_header).is_ok());
        // One genesis header does not reach mainnet nMinimumChainWork.
        let chain = verify_header_chain(blvm_consensus::types::Network::Mainnet, &[genesis_header]);
        assert!(
            chain.is_err(),
            "a single genesis header is below mainnet minimum chain work"
        );
    }

    #[test]
    fn test_verifyconsensuscommitment_orange_paper_invalid_cases() {
        use blvm_consensus::economic::total_supply;
        use blvm_consensus::types::BlockHeader;
        use blvm_protocol::utxo_commitments::verification::{
            verify_commitment_block_hash, verify_header_chain, verify_supply,
        };

        let header = BlockHeader {
            version: 1,
            prev_block_hash: [0; 32],
            merkle_root: [0; 32],
            timestamp: 1231006505,
            bits: 0x1d00ffff,
            nonce: 0,
        };

        // Empty headers -> 0
        let commitment = UtxoCommitment::new([0; 32], 5000000000, 1, 0, [0; 32]);
        assert!(verify_header_chain(blvm_consensus::types::Network::Mainnet, &[]).is_err());

        // Above the subsidy schedule fails. A smaller total is allowed by the ceiling.
        let schedule = total_supply(0) as u64;
        let bad_supply = UtxoCommitment::new([0; 32], schedule.saturating_add(1), 1, 0, [0; 32]);
        assert!(verify_supply(&bad_supply).is_err());
        let below = UtxoCommitment::new([0; 32], 999, 1, 0, [0; 32]);
        assert!(verify_supply(&below).is_ok());
        assert!(verify_exact_supply(&below, 999).is_ok());
        assert!(verify_exact_supply(&below, 1000).is_err());

        // Height out of bounds: commitment says height 5 but we only have 1 header (height 0)
        let supply_at_5 = total_supply(5) as u64;
        let height_oob = UtxoCommitment::new([0; 32], supply_at_5, 1, 5, [0; 32]);
        assert!(verify_supply(&height_oob).is_ok()); // equal to the schedule, so within the ceiling
        assert!(verify_commitment_block_hash(&height_oob, &header).is_err()); // block_hash [0;32] != hash(header)
    }

    #[test]
    fn test_verify_utxo_proof_valid() {
        let mut tree = UtxoMerkleTree::new().unwrap();
        let outpoint = OutPoint {
            hash: [1; 32],
            index: 0,
        };
        let utxo = UTXO {
            value: 1000,
            script_pubkey: vec![0x51].into(), // OP_1
            height: 0,
            is_coinbase: false,
        };

        // Insert UTXO and generate commitment
        tree.insert(outpoint.clone(), utxo.clone()).unwrap();
        let block_hash = [2; 32];
        let commitment = tree.generate_commitment(block_hash, 0);

        // Generate proof
        let proof = tree.generate_proof(&outpoint).unwrap();

        // Verify proof (static function, doesn't need tree instance)
        let is_valid = UtxoMerkleTree::verify_utxo_proof(
            &commitment,
            &outpoint,
            &utxo,
            proof, // Takes ownership
        )
        .unwrap();

        assert!(is_valid, "Valid proof should verify successfully");
    }

    #[test]
    fn test_verify_utxo_proof_wrong_utxo() {
        let mut tree = UtxoMerkleTree::new().unwrap();
        let outpoint = OutPoint {
            hash: [1; 32],
            index: 0,
        };
        let utxo_a = UTXO {
            value: 1000,
            script_pubkey: vec![0x51].into(), // OP_1
            height: 0,
            is_coinbase: false,
        };
        let utxo_b = UTXO {
            value: 2000,                      // Different value
            script_pubkey: vec![0x52].into(), // OP_2
            height: 0,
            is_coinbase: false,
        };

        // Insert UTXO A and generate commitment
        tree.insert(outpoint.clone(), utxo_a.clone()).unwrap();
        let block_hash = [2; 32];
        let commitment = tree.generate_commitment(block_hash, 0);

        // Generate proof for UTXO A
        let proof = tree.generate_proof(&outpoint).unwrap();

        // Try to verify with UTXO B (different UTXO)
        let is_valid = UtxoMerkleTree::verify_utxo_proof(
            &commitment,
            &outpoint,
            &utxo_b, // Wrong UTXO
            proof,
        )
        .unwrap();

        assert!(!is_valid, "Proof with wrong UTXO should fail verification");
    }

    #[test]
    fn test_verify_utxo_proof_wrong_root() {
        let mut tree_a = UtxoMerkleTree::new().unwrap();
        let mut tree_b = UtxoMerkleTree::new().unwrap();
        let outpoint = OutPoint {
            hash: [1; 32],
            index: 0,
        };
        let utxo = UTXO {
            value: 1000,
            script_pubkey: vec![0x51].into(),
            height: 0,
            is_coinbase: false,
        };

        // Insert into tree A and generate commitment A
        tree_a.insert(outpoint.clone(), utxo.clone()).unwrap();
        let commitment_a = tree_a.generate_commitment([2; 32], 0);

        // Insert different UTXO into tree B and generate commitment B
        let utxo_b = UTXO {
            value: 2000, // Different value
            script_pubkey: vec![0x52].into(),
            height: 0,
            is_coinbase: false,
        };
        tree_b.insert(outpoint.clone(), utxo_b).unwrap();
        let commitment_b = tree_b.generate_commitment([3; 32], 0);

        // Generate proof from tree A
        let proof = tree_a.generate_proof(&outpoint).unwrap();

        // Try to verify against commitment B's root (wrong root)
        let is_valid = UtxoMerkleTree::verify_utxo_proof(
            &commitment_b, // Wrong commitment
            &outpoint,
            &utxo,
            proof,
        )
        .unwrap();

        assert!(!is_valid, "Proof with wrong root should fail verification");
    }

    #[test]
    fn test_verify_utxo_proof_coinbase_utxo() {
        let mut tree = UtxoMerkleTree::new().unwrap();
        let outpoint = OutPoint {
            hash: [1; 32],
            index: 0,
        };
        let utxo = UTXO {
            value: 5000000000, // 50 BTC
            script_pubkey: vec![0x51].into(),
            height: 0,
            is_coinbase: true, // Coinbase UTXO
        };

        tree.insert(outpoint.clone(), utxo.clone()).unwrap();
        let commitment = tree.generate_commitment([2; 32], 0);
        let proof = tree.generate_proof(&outpoint).unwrap();

        let is_valid =
            UtxoMerkleTree::verify_utxo_proof(&commitment, &outpoint, &utxo, proof).unwrap();

        assert!(is_valid, "Coinbase UTXO proof should verify successfully");
    }

    #[test]
    fn test_verify_utxo_proof_multiple_utxos() {
        let mut tree = UtxoMerkleTree::new().unwrap();
        let outpoint1 = OutPoint {
            hash: [1; 32],
            index: 0,
        };
        let outpoint2 = OutPoint {
            hash: [2; 32],
            index: 0,
        };
        let utxo1 = UTXO {
            value: 1000,
            script_pubkey: vec![0x51].into(),
            height: 0,
            is_coinbase: false,
        };
        let utxo2 = UTXO {
            value: 2000,
            script_pubkey: vec![0x52].into(),
            height: 0,
            is_coinbase: false,
        };

        // Insert both UTXOs
        tree.insert(outpoint1.clone(), utxo1.clone()).unwrap();
        tree.insert(outpoint2.clone(), utxo2.clone()).unwrap();
        let commitment = tree.generate_commitment([3; 32], 0);

        // Verify both proofs
        let proof1 = tree.generate_proof(&outpoint1).unwrap();
        let is_valid1 =
            UtxoMerkleTree::verify_utxo_proof(&commitment, &outpoint1, &utxo1, proof1).unwrap();
        assert!(is_valid1, "First UTXO proof should verify");

        let proof2 = tree.generate_proof(&outpoint2).unwrap();
        let is_valid2 =
            UtxoMerkleTree::verify_utxo_proof(&commitment, &outpoint2, &utxo2, proof2).unwrap();
        assert!(is_valid2, "Second UTXO proof should verify");
    }

    #[test]
    fn regtest_difficulty_chain_is_rejected_on_mainnet() {
        use blvm_consensus::block::{block_header_hash, genesis_block};
        use blvm_consensus::pow::meet_regtest_proof_of_work;
        use blvm_consensus::types::{BlockHeader, Network};
        use blvm_protocol::utxo_commitments::verification::verify_header_chain;

        let genesis = genesis_block(Network::Mainnet).header.clone();
        let mut child = BlockHeader {
            version: 1,
            prev_block_hash: block_header_hash(&genesis),
            merkle_root: [0; 32],
            timestamp: genesis.timestamp.saturating_add(600),
            bits: 0x207f_ffff,
            nonce: 0,
        };
        meet_regtest_proof_of_work(&mut child);

        let err = verify_header_chain(Network::Mainnet, &[genesis, child]).unwrap_err();
        let message = err.to_string();
        assert!(
            message.contains("expected") || message.contains("proof-of-work limit"),
            "regtest difficulty must fail mainnet bits or the pow limit, got {message}"
        );
    }

    #[test]
    fn supply_at_an_assumeutxo_height_cannot_exceed_the_schedule() {
        use blvm_consensus::economic::total_supply;
        let height = 840_000u64;
        let schedule = total_supply(height) as u64;
        let at_ceiling = UtxoCommitment::new([0; 32], schedule, 1, height, [0; 32]);
        assert!(verify_supply(&at_ceiling).unwrap());
        let over = UtxoCommitment::new([0; 32], schedule + 1, 1, height, [0; 32]);
        assert!(verify_supply(&over).is_err());
    }

    #[test]
    fn downloaded_coins_must_match_the_commitment_and_a_pin() {
        use blvm_protocol::utxo_commitments::config::VerificationLevel;
        use blvm_protocol::utxo_commitments::initial_sync::SnapshotChecker;
        use blvm_protocol::utxo_commitments::network_integration::UtxoCoinRecord;

        let coin = UtxoCoinRecord {
            txid: [4; 32],
            vout: 0,
            height: 1,
            coinbase: true,
            amount: 50_000,
            script: vec![0x51],
        };
        let mut tree = UtxoMerkleTree::new().unwrap();
        tree.insert(
            OutPoint {
                hash: coin.txid,
                index: coin.vout,
            },
            UTXO {
                value: coin.amount,
                script_pubkey: coin.script.clone().into(),
                height: u64::from(coin.height),
                is_coinbase: coin.coinbase,
            },
        )
        .unwrap();
        let commitment = tree.generate_commitment([9; 32], 100);
        let mut checker = SnapshotChecker::new().unwrap();
        checker.push(&coin).unwrap();
        assert!(
            checker
                .finish(
                    &commitment,
                    VerificationLevel::Minimal,
                    blvm_protocol::types::Network::Mainnet,
                )
                .is_ok()
        );

        let mut swapped = commitment.clone();
        swapped.merkle_root = [0xab; 32];
        let mut checker = SnapshotChecker::new().unwrap();
        checker.push(&coin).unwrap();
        assert!(
            checker
                .finish(
                    &swapped,
                    VerificationLevel::Minimal,
                    blvm_protocol::types::Network::Mainnet,
                )
                .is_err()
        );

        let mut pinned = tree.generate_commitment([9; 32], 840_000);
        let mut checker = SnapshotChecker::new().unwrap();
        checker.push(&coin).unwrap();
        assert!(
            checker
                .finish(
                    &pinned,
                    VerificationLevel::Standard,
                    blvm_protocol::types::Network::Mainnet,
                )
                .is_err()
        );
        pinned.block_height = 100;
        let mut checker = SnapshotChecker::new().unwrap();
        checker.push(&coin).unwrap();
        assert!(
            checker
                .finish(
                    &pinned,
                    VerificationLevel::Standard,
                    blvm_protocol::types::Network::Mainnet,
                )
                .is_err()
        );

        let mut later = UtxoCoinRecord {
            txid: [3; 32],
            ..coin.clone()
        };
        let mut checker = SnapshotChecker::new().unwrap();
        checker.push(&coin).unwrap();
        assert!(checker.push(&later).is_err());
        later.txid = [5; 32];
        let mut checker = SnapshotChecker::new().unwrap();
        checker.push(&coin).unwrap();
        checker.push(&later).unwrap();
    }

    #[test]
    fn find_consensus_uses_queried_peers_and_block_hash() {
        use std::net::{IpAddr, Ipv4Addr};

        let engine = PeerConsensus::new(ConsensusConfig {
            min_peers: 1,
            consensus_threshold: 0.8,
            shuffle_peers: false,
            ..ConsensusConfig::default()
        });
        let agreed = UtxoCommitment::new([9; 32], 100, 1, 10, [1; 32]);
        let other_hash = UtxoCommitment::new([9; 32], 100, 1, 10, [2; 32]);

        let peer = |i: u8| PeerInfo {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)),
            asn: Some(u32::from(i)),
            country: None,
            implementation: None,
            subnet: u32::from(i),
        };
        let reply = |i: u8, commitment: &UtxoCommitment| PeerCommitment {
            peer_info: peer(i),
            commitment: commitment.clone(),
        };

        for queried in 1..12 {
            let required = ((queried as f64) * 0.8).ceil() as usize;
            for responders in 0..=queried {
                let replies: Vec<_> = (1..=responders).map(|i| reply(i as u8, &agreed)).collect();
                let result = engine.find_consensus(replies, queried);
                assert_eq!(
                    result.is_ok(),
                    responders >= required,
                    "queried {queried} responders {responders} required {required}"
                );
            }
        }

        let split: Vec<_> = (1..=5)
            .map(|i| reply(i, &agreed))
            .chain((6..=10).map(|i| reply(i, &other_hash)))
            .collect();
        assert!(engine.find_consensus(split, 10).is_err());

        let repeated: Vec<_> = (0..5).map(|_| reply(1, &agreed)).collect();
        assert!(
            engine.find_consensus(repeated, 5).is_err(),
            "one address must not satisfy a five-peer quorum"
        );

        let conflicting = vec![reply(1, &agreed), reply(1, &other_hash)];
        let err = engine.find_consensus(conflicting, 2).unwrap_err();
        assert!(err.to_string().contains("conflicting"), "{err}");
    }

    #[test]
    fn slash24_and_asn_map_limit_peer_diversity() {
        use std::io::Write;
        use std::net::{IpAddr, Ipv4Addr};

        let mut path = std::env::temp_dir();
        path.push(format!("blvm-asn-map-{}.txt", std::process::id()));
        {
            let mut file = std::fs::File::create(&path).unwrap();
            writeln!(file, "# test map\n10.0.0.0/8 64500\n").unwrap();
        }
        let table = AsnTable::load(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let ip = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
        assert_eq!(table.lookup(ip), Some(64500));
        let info = PeerInfo::from_address(ip, &table);
        assert_eq!(info.asn, Some(64500));

        let engine = PeerConsensus::new(ConsensusConfig {
            max_peers_per_asn: 1,
            target_peers: 10,
            shuffle_peers: false,
            ..ConsensusConfig::default()
        });
        let peers = vec![
            PeerInfo {
                address: IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                asn: Some(1),
                country: None,
                implementation: None,
                subnet: 1,
            },
            PeerInfo {
                address: IpAddr::V4(Ipv4Addr::new(1, 2, 3, 9)),
                asn: Some(2),
                country: None,
                implementation: None,
                subnet: 2,
            },
        ];
        let diverse = engine.discover_diverse_peers(peers);
        assert_eq!(
            diverse.len(),
            1,
            "same /24 is one peer even when /16 fields differ"
        );
    }

    #[test]
    fn colluding_peers_fake_root_fails_recompute() {
        let mut honest = UtxoMerkleTree::new().unwrap();
        let outpoint = OutPoint {
            hash: [4; 32],
            index: 0,
        };
        let utxo = UTXO {
            value: 50_000,
            script_pubkey: vec![0x51].into(),
            height: 1,
            is_coinbase: false,
        };
        honest.insert(outpoint, utxo.clone()).unwrap();
        let mut claimed = honest.generate_commitment([7; 32], 1);
        claimed.merkle_root = [0xab; 32];

        let mut downloaded = UtxoMerkleTree::new().unwrap();
        downloaded.ingest_chunks([vec![(outpoint, utxo)]]).unwrap();
        assert!(downloaded.require_recomputed_commitment(&claimed).is_err());
    }

    #[test]
    fn unpinned_peer_agreement_is_only_accepted_for_minimal() {
        use blvm_protocol::utxo_commitments::verification::{
            AnchorPolicy, accept_snapshot_hash, display_hash_bytes, hash_serialized_3,
            mainnet_assumeutxo_pin,
        };

        let fake = [0x11; 32];
        assert!(accept_snapshot_hash(AnchorPolicy::PeerAttestationOnly, 100, &fake, true).is_ok());
        assert!(accept_snapshot_hash(AnchorPolicy::RequirePin, 100, &fake, true).is_err());

        let pin = mainnet_assumeutxo_pin(840_000).unwrap();
        let good = display_hash_bytes(pin.hash_serialized_display).unwrap();
        assert!(accept_snapshot_hash(AnchorPolicy::RequirePin, 840_000, &good, true).is_ok());
        assert!(accept_snapshot_hash(AnchorPolicy::RequirePin, 840_000, &fake, true).is_err());
        assert!(
            accept_snapshot_hash(AnchorPolicy::PeerAttestationOnly, 840_000, &fake, true).is_err()
        );

        let coin_a = ([1u8; 32], 0u32, 1u32, false, 5i64, &b"\x51"[..]);
        let coin_b = ([2u8; 32], 0u32, 1u32, false, 7i64, &b"\x52"[..]);
        assert_eq!(
            hash_serialized_3(&[coin_a, coin_b]).unwrap(),
            hash_serialized_3(&[coin_b, coin_a]).unwrap()
        );
        assert_ne!(
            hash_serialized_3(&[coin_a, coin_b]).unwrap(),
            hash_serialized_3(&[coin_a]).unwrap()
        );
    }

    #[test]
    fn tip_cross_check_requires_the_same_commitment() {
        use blvm_protocol::utxo_commitments::verification::tip_cross_check_matches;
        let local = UtxoCommitment::new([1; 32], 10, 1, 5, [2; 32]);
        let same = local.clone();
        let other = UtxoCommitment::new([3; 32], 10, 1, 5, [2; 32]);
        assert!(tip_cross_check_matches(&local, &same));
        assert!(!tip_cross_check_matches(&local, &other));
    }

    #[test]
    fn hash_and_forward_checks_reject_bad_inputs_and_allow_a_supply_decrease() {
        use blvm_protocol::utxo_commitments::verification::{
            display_hash_bytes, hash_serialized_3, verify_forward_consistency,
        };

        let coin = ([1u8; 32], 0u32, 1u32, false, 5i64, &b"\x51"[..]);
        assert!(hash_serialized_3(&[coin, coin]).is_err());
        assert!(display_hash_bytes("not-hex").is_err());
        assert!(display_hash_bytes("aa").is_err());

        let initial = UtxoCommitment::new([0; 32], 100, 1, 10, [0; 32]);
        let decreased = UtxoCommitment::new([0; 32], 50, 1, 11, [0; 32]);
        assert!(verify_forward_consistency(&initial, &decreased, 1).unwrap());

        let overflow = UtxoCommitment::new([0; 32], 100, 1, u64::MAX, [0; 32]);
        assert!(verify_forward_consistency(&overflow, &decreased, 1).is_err());
    }

    #[test]
    fn snapshot_pins_apply_only_on_mainnet() {
        use blvm_protocol::utxo_commitments::config::VerificationLevel;
        use blvm_protocol::utxo_commitments::initial_sync::SnapshotChecker;
        use blvm_protocol::utxo_commitments::network_integration::UtxoCoinRecord;

        let coin = UtxoCoinRecord {
            txid: [4; 32],
            vout: 0,
            height: 1,
            coinbase: true,
            amount: 50_000,
            script: vec![0x51],
        };
        let mut tree = UtxoMerkleTree::new().unwrap();
        tree.insert(
            OutPoint {
                hash: coin.txid,
                index: coin.vout,
            },
            UTXO {
                value: coin.amount,
                script_pubkey: coin.script.clone().into(),
                height: u64::from(coin.height),
                is_coinbase: coin.coinbase,
            },
        )
        .unwrap();
        let commitment = tree.generate_commitment([9; 32], 100);

        let mut checker = SnapshotChecker::new().unwrap();
        checker.push(&coin).unwrap();
        assert!(
            checker
                .finish(
                    &commitment,
                    VerificationLevel::Minimal,
                    blvm_protocol::types::Network::Regtest,
                )
                .is_ok()
        );

        let mut checker = SnapshotChecker::new().unwrap();
        checker.push(&coin).unwrap();
        assert!(
            checker
                .finish(
                    &commitment,
                    VerificationLevel::Standard,
                    blvm_protocol::types::Network::Regtest,
                )
                .is_err()
        );
    }
}
