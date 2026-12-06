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
    if new_commitment.block_height != initial_commitment.block_height + expected_height_increase {
        return Err(UtxoCommitmentError::VerificationFailed(format!(
            "Height mismatch: initial {}, new {}, expected increase {}",
            initial_commitment.block_height, new_commitment.block_height, expected_height_increase
        )));
    }

    // Verify supply progression (should only increase or stay same, never decrease)
    if new_commitment.total_supply < initial_commitment.total_supply {
        return Err(UtxoCommitmentError::VerificationFailed(format!(
            "Supply decreased: initial {}, new {}",
            initial_commitment.total_supply, new_commitment.total_supply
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
