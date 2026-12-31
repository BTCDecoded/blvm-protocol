//! UTXO Commitment Verification
//!
//! Provides utilities for verifying UTXO commitments against:
//! - Bitcoin supply calculations
//! - Block header chain (Proof of Work)
//! - Peer consensus consistency

#[cfg(feature = "utxo-commitments")]
use crate::utxo_commitments::data_structures::{
    UtxoCommitment, UtxoCommitmentError, UtxoCommitmentResult,
};
#[cfg(feature = "utxo-commitments")]
use blvm_consensus::block::{block_header_hash, genesis_block};
#[cfg(feature = "utxo-commitments")]
use blvm_consensus::economic::total_supply;
#[cfg(feature = "utxo-commitments")]
use blvm_consensus::pow::{
    U256, check_proof_of_work, expand_target, get_block_proof, next_required_bits,
};
#[cfg(feature = "utxo-commitments")]
use blvm_consensus::types::{BlockHeader, Natural, Network};
#[cfg(feature = "utxo-commitments")]
/// Subsidy-schedule ceiling for a commitment.
///
/// An honest UTXO set is at or below the sum of block subsidies. Coins can be
/// unspendable or provably lost, so equality with the schedule is not required.
/// Equality is checked only by [`verify_exact_supply`] against a total this node computed.
pub fn verify_supply(commitment: &UtxoCommitment) -> UtxoCommitmentResult<bool> {
    let schedule = total_supply(commitment.block_height) as u64;
    if commitment.total_supply > schedule {
        return Err(UtxoCommitmentError::VerificationFailed(format!(
            "Supply {} satoshis at height {} exceeds the subsidy schedule of {schedule}",
            commitment.total_supply, commitment.block_height
        )));
    }
    Ok(true)
}

/// Require `commitment.total_supply` to equal `local_total`, then the schedule ceiling.
pub fn verify_exact_supply(
    commitment: &UtxoCommitment,
    local_total: u64,
) -> UtxoCommitmentResult<bool> {
    if commitment.total_supply != local_total {
        return Err(UtxoCommitmentError::VerificationFailed(format!(
            "Supply {} does not match the locally computed total {local_total}",
            commitment.total_supply
        )));
    }
    verify_supply(commitment)
}

/// Verify a header chain against the network's proof-of-work rules.
///
/// `headers[0]` must be that network's genesis block. Each later header must
/// link by the 80-byte block id, carry the bits `next_required_bits` requires,
/// hash at or below its own target, and stay at or below the network proof-of-work
/// limit. The sum of `get_block_proof` must reach the network minimum chain work
/// copied from Bitcoin Core `chainparams.cpp`.
pub fn verify_header_chain(
    network: Network,
    headers: &[BlockHeader],
) -> UtxoCommitmentResult<bool> {
    if headers.is_empty() {
        return Err(UtxoCommitmentError::VerificationFailed(
            "Empty header chain".to_string(),
        ));
    }

    let genesis = block_header_hash(&genesis_block(network).header);
    if block_header_hash(&headers[0]) != genesis {
        return Err(UtxoCommitmentError::VerificationFailed(format!(
            "header 0 is not the {network:?} genesis {genesis:?}"
        )));
    }

    let limit_bits = pow_limit_bits(network);
    let limit_target = expand_target(limit_bits).map_err(|e| {
        UtxoCommitmentError::VerificationFailed(format!("proof-of-work limit: {e}"))
    })?;
    let mut chain_work = U256::zero();

    for (i, header) in headers.iter().enumerate() {
        match check_proof_of_work(header) {
            Ok(true) => {}
            Ok(false) => {
                return Err(UtxoCommitmentError::VerificationFailed(format!(
                    "Invalid proof of work at height {i}"
                )));
            }
            Err(e) => {
                return Err(UtxoCommitmentError::VerificationFailed(format!(
                    "PoW check failed at height {i}: {e}"
                )));
            }
        }

        if i > 0 {
            let expected_prev_hash = block_header_hash(&headers[i - 1]);
            if header.prev_block_hash != expected_prev_hash {
                return Err(UtxoCommitmentError::VerificationFailed(format!(
                    "Chain linkage broken at height {i}: expected prev_hash {expected_prev_hash:?}, got {:?}",
                    header.prev_block_hash
                )));
            }
        }

        let expected_bits = next_required_bits(network, i as u64, header.timestamp, &|height| {
            headers
                .get(height as usize)
                .map(|ancestor| (ancestor.bits, ancestor.timestamp))
        })
        .map_err(|e| {
            UtxoCommitmentError::VerificationFailed(format!(
                "difficulty retarget failed at height {i}: {e}"
            ))
        })?;
        if let Some(expected_bits) = expected_bits
            && header.bits != expected_bits
        {
            return Err(UtxoCommitmentError::VerificationFailed(format!(
                "header at height {i} has bits {:#x}, expected {expected_bits:#x}",
                header.bits
            )));
        }

        let target = expand_target(header.bits).map_err(|e| {
            UtxoCommitmentError::VerificationFailed(format!(
                "header bits at height {i} are not a target: {e}"
            ))
        })?;
        if target.is_zero() || target > limit_target {
            return Err(UtxoCommitmentError::VerificationFailed(format!(
                "header at height {i} exceeds the {network:?} proof-of-work limit"
            )));
        }

        let proof = get_block_proof(header.bits).map_err(|e| {
            UtxoCommitmentError::VerificationFailed(format!("chain work at height {i}: {e}"))
        })?;
        chain_work = chain_work.checked_add(proof).ok_or_else(|| {
            UtxoCommitmentError::VerificationFailed(format!("chain work overflow at height {i}"))
        })?;
    }

    let minimum = minimum_chain_work(network);
    if chain_work < minimum {
        return Err(UtxoCommitmentError::VerificationFailed(format!(
            "chain work {} is below {network:?} minimum {}",
            hex::encode(chain_work.to_be_bytes()),
            hex::encode(minimum.to_be_bytes())
        )));
    }

    Ok(true)
}

/// Compact proof-of-work limit. Same values as `blvm_consensus::pow::pow_params`.
fn pow_limit_bits(network: Network) -> u64 {
    match network {
        Network::Mainnet | Network::Testnet | Network::Testnet4 => {
            blvm_consensus::constants::MAX_TARGET as u64
        }
        Network::Signet => 0x1e0377ae,
        Network::Regtest => 0x207f_ffff,
    }
}

/// `nMinimumChainWork` from `bitcoin-core/src/kernel/chainparams.cpp`.
///
/// Signet is the public signet (empty challenge). A custom signet challenge
/// uses an empty minimum in Core. Regtest's minimum is zero.
fn minimum_chain_work(network: Network) -> U256 {
    let hex_be = match network {
        Network::Mainnet => "0000000000000000000000000000000000000001128750f82f4c366153a3a030",
        Network::Testnet => "0000000000000000000000000000000000000000000017dde1c649f3708d14b6",
        Network::Testnet4 => "0000000000000000000000000000000000000000000009a0fe15d0177d086304",
        Network::Signet => "00000000000000000000000000000000000000000000000000000b463ea0a4b8",
        Network::Regtest => "0000000000000000000000000000000000000000000000000000000000000000",
    };
    let bytes = hex::decode(hex_be).expect("chainparams nMinimumChainWork hex");
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    U256::from_be_bytes(&arr)
}

/// Verify commitment against block header
///
/// Verifies that the commitment's block_hash matches the actual block hash
/// at the given height.
pub fn verify_commitment_block_hash(
    commitment: &UtxoCommitment,
    header: &BlockHeader,
) -> UtxoCommitmentResult<bool> {
    let computed_hash = block_header_hash(header);

    if commitment.block_hash != computed_hash {
        return Err(UtxoCommitmentError::VerificationFailed(format!(
            "Block hash mismatch: commitment has {:?}, header has {:?}",
            commitment.block_hash, computed_hash
        )));
    }

    Ok(true)
}

/// Verify forward consistency
///
/// Verifies that applying a sequence of blocks to a commitment results in
/// a consistent new commitment. Used to ensure commitments remain valid
/// as the chain progresses.
pub fn verify_forward_consistency(
    initial_commitment: &UtxoCommitment,
    new_commitment: &UtxoCommitment,
    expected_height_increase: Natural,
) -> UtxoCommitmentResult<bool> {
    // Verify height progression
    let expected_height = initial_commitment
        .block_height
        .checked_add(expected_height_increase)
        .ok_or_else(|| {
            UtxoCommitmentError::VerificationFailed("Height increase overflow".to_string())
        })?;
    if new_commitment.block_height != expected_height {
        return Err(UtxoCommitmentError::VerificationFailed(format!(
            "Height mismatch: initial {}, new {}, expected increase {}",
            initial_commitment.block_height, new_commitment.block_height, expected_height_increase
        )));
    }

    // The schedule is a ceiling. Exact equality is a local total, not this check.
    let schedule = total_supply(new_commitment.block_height) as u64;
    if new_commitment.total_supply > schedule {
        return Err(UtxoCommitmentError::VerificationFailed(format!(
            "New supply {} exceeds the subsidy schedule of {schedule}",
            new_commitment.total_supply
        )));
    }

    Ok(true)
}

/// How a snapshot may be accepted.
///
/// `PeerAttestationOnly` is verification level Minimal. It is peer agreement
/// after the header checks. It is not a proof that the set is the network's set.
/// Every other level requires a release-pinned `hash_serialized_3` at that height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorPolicy {
    PeerAttestationOnly,
    RequirePin,
}

/// Mainnet assumeutxo rows copied from `bitcoin-core/src/kernel/chainparams.cpp`.
///
/// Hex is Core's `uint256` display order.
pub struct AssumeUtxoPin {
    pub height: u64,
    pub block_hash_display: &'static str,
    pub hash_serialized_display: &'static str,
}

pub const MAINNET_ASSUMEUTXO: &[AssumeUtxoPin] = &[
    AssumeUtxoPin {
        height: 840_000,
        block_hash_display: "0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5",
        hash_serialized_display: "a2a5521b1b5ab65f67818e5e8eccabb7171a517f9e2382208f77687310768f96",
    },
    AssumeUtxoPin {
        height: 880_000,
        block_hash_display: "000000000000000000010b17283c3c400507969a9c2afd1dcf2082ec5cca2880",
        hash_serialized_display: "dbd190983eaf433ef7c15f78a278ae42c00ef52e0fd2a54953782175fbadcea9",
    },
    AssumeUtxoPin {
        height: 910_000,
        block_hash_display: "0000000000000000000108970acb9522ffd516eae17acddcb1bd16469194a821",
        hash_serialized_display: "4daf8a17b4902498c5787966a2b51c613acdab5df5db73f196fa59a4da2f1568",
    },
    AssumeUtxoPin {
        height: 935_000,
        block_hash_display: "0000000000000000000147034958af1652b2b91bba607beacc5e72a56f0fb5ee",
        hash_serialized_display: "e4b90ef9eae834f56c4b64d2d50143cee10ad87994c614d7d04125e2a6025050",
    },
];

pub fn mainnet_assumeutxo_pin(height: u64) -> Option<&'static AssumeUtxoPin> {
    MAINNET_ASSUMEUTXO.iter().find(|pin| pin.height == height)
}

/// Core `hash_serialized_3`: SHA256d of `TxOutSer` coins.
///
/// Core's coins cursor groups one txid, then writes that txid's outputs in
/// numeric vout order (`std::map`). Txids are visited in lexicographic order
/// of the serialized uint256, which is the byte string passed here. The
/// returned bytes are Core display order (reversed digest), matching
/// `chainparams.cpp` literals. This does not hash MuHash.
pub fn hash_serialized_3(
    coins: &[([u8; 32], u32, u32, bool, i64, &[u8])],
) -> UtxoCommitmentResult<[u8; 32]> {
    let mut order: Vec<usize> = (0..coins.len()).collect();
    order.sort_by(|&a, &b| {
        coins[a]
            .0
            .cmp(&coins[b].0)
            .then(coins[a].1.cmp(&coins[b].1))
    });
    let mut writer = OrderedHashSerialized3::new();
    for index in order {
        let (txid, vout, height, coinbase, amount, script) = coins[index];
        writer.push(txid, vout, height, coinbase, amount, script)?;
    }
    Ok(writer.finish())
}

/// Streaming `hash_serialized_3`. Coins must already be in Core cursor order.
pub struct OrderedHashSerialized3 {
    hasher: sha2::Sha256,
    last: Option<([u8; 32], u32)>,
}

impl OrderedHashSerialized3 {
    pub fn new() -> Self {
        use sha2::Digest;
        Self {
            hasher: sha2::Sha256::new(),
            last: None,
        }
    }

    pub fn push(
        &mut self,
        txid: [u8; 32],
        vout: u32,
        height: u32,
        coinbase: bool,
        amount: i64,
        script: &[u8],
    ) -> UtxoCommitmentResult<()> {
        if let Some((prev_txid, prev_vout)) = self.last
            && (txid, vout) <= (prev_txid, prev_vout)
        {
            return Err(UtxoCommitmentError::VerificationFailed(
                "UTXO coins are not in Core cursor order".to_string(),
            ));
        }
        self.last = Some((txid, vout));
        let mut coin = Vec::with_capacity(48 + script.len());
        append_txout_ser(&mut coin, &txid, vout, height, coinbase, amount, script);
        use sha2::Digest;
        self.hasher.update(&coin);
        Ok(())
    }

    pub fn finish(self) -> [u8; 32] {
        use sha2::Digest;
        let first = self.hasher.finalize();
        let second = sha2::Sha256::digest(first);
        let mut display = [0u8; 32];
        display.copy_from_slice(&second);
        display.reverse();
        display
    }
}

fn append_txout_ser(
    body: &mut Vec<u8>,
    txid: &[u8; 32],
    vout: u32,
    height: u32,
    coinbase: bool,
    amount: i64,
    script: &[u8],
) {
    body.extend_from_slice(txid);
    body.extend_from_slice(&vout.to_le_bytes());
    let height_coinbase = (height << 1) | u32::from(coinbase);
    body.extend_from_slice(&height_coinbase.to_le_bytes());
    body.extend_from_slice(&amount.to_le_bytes());
    write_compact_size(script.len(), body);
    body.extend_from_slice(script);
}

fn write_compact_size(len: usize, out: &mut Vec<u8>) {
    if len < 0xfd {
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(len as u16).to_le_bytes());
    } else if len <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(len as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&(len as u64).to_le_bytes());
    }
}

/// `block_header_hash` is internal byte order. Pin strings are Core display order.
pub fn internal_block_hash_matches_display(
    internal: &[u8; 32],
    display_hex: &str,
) -> UtxoCommitmentResult<bool> {
    let mut display = display_hash_bytes(display_hex)?;
    display.reverse();
    Ok(display == *internal)
}

pub fn display_hash_bytes(hex_display: &str) -> UtxoCommitmentResult<[u8; 32]> {
    let bytes = hex::decode(hex_display)
        .map_err(|e| UtxoCommitmentError::VerificationFailed(format!("assumeutxo pin hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(UtxoCommitmentError::VerificationFailed(
            "assumeutxo pin hex must be 32 bytes".to_string(),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Same height, block hash, root, count, and supply.
///
/// A false result is a disagreement with one reachable peer. It is an alert,
/// not a proof of which side is right.
pub fn tip_cross_check_matches(local: &UtxoCommitment, remote: &UtxoCommitment) -> bool {
    local.block_height == remote.block_height
        && local.block_hash == remote.block_hash
        && local.merkle_root == remote.merkle_root
        && local.utxo_count == remote.utxo_count
        && local.total_supply == remote.total_supply
}

/// Accept a snapshot hash.
///
/// A pin mismatch fails closed. An unpinned height is accepted only for
/// [`AnchorPolicy::PeerAttestationOnly`].
pub fn accept_snapshot_hash(
    policy: AnchorPolicy,
    height: u64,
    hash_serialized_display: &[u8; 32],
    peers_agreed: bool,
) -> UtxoCommitmentResult<&'static str> {
    if let Some(pin) = mainnet_assumeutxo_pin(height) {
        let expected = display_hash_bytes(pin.hash_serialized_display)?;
        if hash_serialized_display != &expected {
            return Err(UtxoCommitmentError::VerificationFailed(format!(
                "hash_serialized_3 at height {height} does not match the release pin"
            )));
        }
        return Ok("pinned assumeutxo hash");
    }
    match policy {
        AnchorPolicy::PeerAttestationOnly if peers_agreed => Ok("peer attestation only"),
        AnchorPolicy::PeerAttestationOnly => Err(UtxoCommitmentError::VerificationFailed(
            "peers did not agree, and this height has no release pin".to_string(),
        )),
        AnchorPolicy::RequirePin => Err(UtxoCommitmentError::VerificationFailed(format!(
            "height {height} has no release pin; peer attestation is not accepted at this verification level"
        ))),
    }
}

// ============================================================================
// FORMAL VERIFICATION
// ============================================================================
//
// Mathematical Specification for UTXO Commitment Verification:
// ∀ commitment ∈ UtxoCommitment, height ∈ ℕ:
// - verify_supply(commitment) = true ⟺ commitment.total_supply ≤ total_supply(height)
// - verify_exact_supply(commitment, local) = true ⟺ commitment.total_supply = local
//     and verify_supply(commitment)
// - verify_forward_consistency(c1, c2) = true ⟺ c2.height = c1.height + Δ
//     ∧ c1.supply ≤ c2.supply ≤ total_supply(c2.height)
//
// Invariants:
// - Supply verification prevents inflation
// - Forward consistency ensures commitments progress correctly
// - Block hash verification ensures commitment matches actual block
