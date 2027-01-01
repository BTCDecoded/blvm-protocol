//! UTXO Commitments Module
//!
//! Implements cryptographic commitments to the UTXO set using Merkle trees.
//! This module enables efficient UTXO set synchronization and verification
//! without requiring full blockchain download.
//!
//! ## Architecture
//!
//! - **Data Structures**: UTXO, UTXO Set, UTXO Commitment
//! - **Merkle Tree**: Sparse Merkle Tree for incremental updates
//! - **Peer Consensus**: N of M peer verification model
//! - **Verification**: PoW-based commitment verification
//!
//! ## Usage
//!
//! ```rust
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use blvm_protocol::utxo_commitments::{UtxoMerkleTree, UtxoCommitment};
//! use blvm_consensus::types::{OutPoint, UTXO, Hash};
//!
//! // Create UTXO Merkle tree
//! let mut utxo_tree = UtxoMerkleTree::new()?;
//!
//! // Add UTXO
//! let outpoint = OutPoint { hash: [1; 32].into(), index: 0 };
//! let utxo = UTXO { value: 1000, script_pubkey: vec![].into(), height: 0, is_coinbase: false };
//! utxo_tree.insert(outpoint, utxo)?;
//!
//! // Generate commitment
//! # let block_hash: Hash = [0; 32].into();
//! # let height = 0;
//! let root = utxo_tree.root();
//! let commitment = UtxoCommitment::new(root, 1000, 1, height, block_hash);
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "utxo-commitments")]
pub mod config;
#[cfg(feature = "utxo-commitments")]
pub mod data_structures;
#[cfg(feature = "utxo-commitments")]
pub mod initial_sync;
#[cfg(feature = "utxo-commitments")]
pub mod merkle_tree;
#[cfg(feature = "utxo-commitments")]
pub mod network_integration;
#[cfg(feature = "utxo-commitments")]
pub mod peer_consensus;
#[cfg(feature = "utxo-commitments")]
pub mod verification;

/// Header hash used by the commitment copies that store version as `i64` and the
/// other integer fields as `u64`. The preimage is 96 bytes, not the 80-byte wire header.
#[cfg(feature = "utxo-commitments")]
pub(crate) fn wide_header_hash(
    header: &blvm_consensus::types::BlockHeader,
) -> blvm_consensus::types::Hash {
    use sha2::{Digest, Sha256};

    let mut bytes = Vec::with_capacity(96);
    bytes.extend_from_slice(&header.version.to_le_bytes());
    bytes.extend_from_slice(&header.prev_block_hash);
    bytes.extend_from_slice(&header.merkle_root);
    bytes.extend_from_slice(&header.timestamp.to_le_bytes());
    bytes.extend_from_slice(&header.bits.to_le_bytes());
    bytes.extend_from_slice(&header.nonce.to_le_bytes());

    let first_hash = Sha256::digest(&bytes);
    let second_hash = Sha256::digest(first_hash);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&second_hash);
    hash
}

// Re-export main types
#[cfg(feature = "utxo-commitments")]
pub use config::*;
#[cfg(feature = "utxo-commitments")]
pub use data_structures::*;
#[cfg(feature = "utxo-commitments")]
pub use initial_sync::{InitialSync, update_commitments_after_block};
#[cfg(feature = "utxo-commitments")]
pub use merkle_tree::{UtxoHasher, UtxoMerkleTree, UtxoValue};
#[cfg(feature = "utxo-commitments")]
pub use network_integration::*;
#[cfg(feature = "utxo-commitments")]
pub use peer_consensus::*;
#[cfg(feature = "utxo-commitments")]
pub use sparse_merkle_tree::H256;
#[cfg(feature = "utxo-commitments")]
pub use sparse_merkle_tree::error::Error as SmtError;
#[cfg(feature = "utxo-commitments")]
pub use sparse_merkle_tree::merge::MergeValue;
#[cfg(feature = "utxo-commitments")]
pub use sparse_merkle_tree::traits::{StoreReadOps, StoreWriteOps};
#[cfg(feature = "utxo-commitments")]
pub use sparse_merkle_tree::{BranchKey, BranchNode};
#[cfg(feature = "utxo-commitments")]
pub use verification::*;
