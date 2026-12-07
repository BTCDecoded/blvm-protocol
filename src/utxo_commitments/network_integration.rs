//! Network Integration Helpers for UTXO Commitments
//!
//! Provides helper functions and types for integrating UTXO commitments
//! with the P2P network layer in blvm-node.

#[cfg(feature = "utxo-commitments")]
use crate::spam_filter::{SpamFilter, SpamSummary};
#[cfg(feature = "utxo-commitments")]
use crate::utxo_commitments::data_structures::{
    UtxoCommitment, UtxoCommitmentError, UtxoCommitmentResult,
};
#[cfg(feature = "utxo-commitments")]
use blvm_consensus::types::{BlockHeader, Hash as HashType, Natural, Transaction};
#[cfg(feature = "utxo-commitments")]
/// Filtered block structure
#[derive(Debug, Clone)]
pub struct FilteredBlock {
    pub header: BlockHeader,
    pub commitment: UtxoCommitment,
    pub transactions: Vec<Transaction>,
    pub transaction_indices: Vec<u32>,
    pub spam_summary: SpamSummary,
}

/// Network client interface for UTXO commitments
///
/// In a full implementation, this would be implemented by the blvm-node's
/// network manager to send/receive P2P messages.
///
/// Note: This trait is designed for static dispatch. For dynamic dispatch,
/// use the helper functions below or wrap in a type-erased async trait.
pub trait UtxoCommitmentsNetworkClient: Send + Sync {
    /// Request UTXO set from a peer at specific height
    ///
    /// This is a synchronous interface that returns a Future.
    /// In practice, implementers will use async/await internally.
    fn request_utxo_set(
        &self,
        peer_id: &str,
        height: Natural,
        block_hash: HashType,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = UtxoCommitmentResult<UtxoCommitment>> + Send + '_>,
    >;

    /// Download one ordered slice of the UTXO set. Coins inside and across
    /// chunks are in Core cursor order. The caller drops the chunk after use.
    ///
    /// Older clients keep this default and receive an error. A node that
    /// downloads chunks overrides it.
    fn request_utxo_chunk(
        &self,
        peer_id: &str,
        height: Natural,
        block_hash: HashType,
        chunk_index: u32,
        chunk_size: u32,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = UtxoCommitmentResult<UtxoCoinChunk>> + Send + '_>,
    > {
        let _ = (peer_id, height, block_hash, chunk_index, chunk_size);
        Box::pin(async {
            Err(UtxoCommitmentError::InvalidUtxo(
                "this client does not download UTXO chunks".to_string(),
            ))
        })
    }

    /// Request filtered block from a peer
    fn request_filtered_block(
        &self,
        peer_id: &str,
        block_hash: HashType,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = UtxoCommitmentResult<FilteredBlock>> + Send + '_>,
    >;

    /// Request full block from a peer (with witnesses)
    ///
    /// Returns the full block and its witnesses for complete validation.
    /// This is required for full transaction validation during sync forward.
    fn request_full_block(
        &self,
        peer_id: &str,
        block_hash: HashType,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = UtxoCommitmentResult<FullBlock>> + Send + '_>,
    >;

    /// Get list of connected peer IDs
    fn get_peer_ids(&self) -> Vec<String>;
}

/// Full block structure with witnesses
///
/// Used for complete block validation during sync forward.
/// The commitment is computed after validation, not included here.
#[derive(Debug, Clone)]
pub struct FullBlock {
    pub block: blvm_consensus::types::Block,
    pub witnesses: Vec<Vec<blvm_consensus::segwit::Witness>>,
}

/// Helper function to request UTXO sets from multiple peers
///
/// Takes a function that can request UTXO sets (for flexibility)
pub async fn request_utxo_sets_from_peers_fn<F, Fut>(
    request_fn: F,
    peers: &[String],
    height: Natural,
    block_hash: HashType,
) -> Vec<(String, UtxoCommitmentResult<UtxoCommitment>)>
where
    F: Fn(&str, Natural, HashType) -> Fut,
    Fut: std::future::Future<Output = UtxoCommitmentResult<UtxoCommitment>>,
{
    let mut results = Vec::new();

    for peer_id in peers {
        let result = request_fn(peer_id, height, block_hash).await;
        results.push((peer_id.clone(), result));
    }

    results
}

/// Helper to process filtered block and verify commitment
pub fn process_and_verify_filtered_block(
    filtered_block: &FilteredBlock,
    expected_height: Natural,
    spam_filter: &SpamFilter,
) -> UtxoCommitmentResult<bool> {
    // Verify block header height matches expected
    // (In real implementation, would verify full header chain)

    // Verify commitment height matches
    if filtered_block.commitment.block_height != expected_height {
        return Err(UtxoCommitmentError::VerificationFailed(format!(
            "Commitment height mismatch: expected {}, got {}",
            expected_height, filtered_block.commitment.block_height
        )));
    }

    // Verify transactions are non-spam (re-apply local filter; fail closed on mismatch).
    verify_filtered_block_spam_filtering(filtered_block, spam_filter)?;

    // Verify commitment block hash matches header
    let computed_hash = compute_block_hash(&filtered_block.header);
    if filtered_block.commitment.block_hash != computed_hash {
        return Err(UtxoCommitmentError::VerificationFailed(format!(
            "Block hash mismatch: expected {:?}, got {:?}",
            computed_hash, filtered_block.commitment.block_hash
        )));
    }

    Ok(true)
}

/// Re-apply the spam filter to a peer-supplied filtered block.
///
/// The wire `FilteredBlock` carries only non-spam transactions; we verify each
/// included transaction passes the local filter. Summary counts for removed spam
/// cannot be checked without the full block — peers must not include spam txs.
fn verify_filtered_block_spam_filtering(
    filtered_block: &FilteredBlock,
    spam_filter: &SpamFilter,
) -> UtxoCommitmentResult<()> {
    for (index, tx) in filtered_block.transactions.iter().enumerate() {
        if spam_filter.is_spam(tx).is_spam {
            return Err(UtxoCommitmentError::VerificationFailed(format!(
                "Filtered block transaction {index} failed local spam filter"
            )));
        }
    }

    let (retained, recomputed_summary) = spam_filter.filter_block(&filtered_block.transactions);
    if retained.len() != filtered_block.transactions.len() {
        return Err(UtxoCommitmentError::VerificationFailed(
            "Filtered block transactions fail local spam re-filter".to_string(),
        ));
    }
    if recomputed_summary.filtered_count != 0 {
        return Err(UtxoCommitmentError::VerificationFailed(
            "Filtered block included transactions classified as spam locally".to_string(),
        ));
    }

    // Summary for removed spam txs is informational when the full block is absent.
    let _ = &filtered_block.spam_summary;

    Ok(())
}

/// One unspent output in Core `TxOutSer` field order.
///
/// `txid` is the serialized uint256 (internal byte order), the same bytes
/// Core uses as the coins-database key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtxoCoinRecord {
    pub txid: HashType,
    pub vout: u32,
    pub height: u32,
    pub coinbase: bool,
    pub amount: i64,
    pub script: Vec<u8>,
}

/// One ordered slice of the UTXO set. `chunk_count` is the whole transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtxoCoinChunk {
    pub chunk_index: u32,
    pub chunk_count: u32,
    pub coins: Vec<UtxoCoinRecord>,
}

/// Coins per `request_utxo_chunk` call. The receiver drops each chunk after insert.
pub const UTXO_COIN_CHUNK_LEN: u32 = 1024;

/// Compute block header hash (double SHA256 of the 80-byte header)
fn compute_block_hash(header: &BlockHeader) -> HashType {
    blvm_consensus::block::block_header_hash(header)
}

#[cfg(all(test, feature = "utxo-commitments"))]
mod verify_tests {
    use super::*;
    use blvm_consensus::types::{OutPoint, Transaction, TransactionInput, TransactionOutput};

    fn sample_header() -> BlockHeader {
        BlockHeader {
            version: 1,
            prev_block_hash: [0u8; 32],
            merkle_root: [1u8; 32],
            timestamp: 1_700_000_000,
            bits: 0x207fffff,
            nonce: 0,
        }
    }

    fn sample_tx() -> Transaction {
        Transaction {
            version: 1,
            inputs: blvm_consensus::tx_inputs![TransactionInput {
                prevout: OutPoint {
                    hash: [2u8; 32],
                    index: 0,
                },
                script_sig: vec![0x51],
                sequence: 0xffff_ffff,
            }],
            outputs: blvm_consensus::tx_outputs![TransactionOutput {
                value: 50_000,
                script_pubkey: vec![0x76, 0xa9, 0x14].repeat(20),
            }],
            lock_time: 0,
        }
    }

    #[test]
    fn process_and_verify_filtered_block_reapplies_spam_filter() {
        let header = sample_header();
        let hash = compute_block_hash(&header);
        let spam_filter = SpamFilter::new();
        let filtered_block = FilteredBlock {
            header: header.clone(),
            commitment: UtxoCommitment {
                merkle_root: [3u8; 32],
                total_supply: 21_000_000,
                utxo_count: 1,
                block_height: 100,
                block_hash: hash,
            },
            transactions: vec![sample_tx()],
            transaction_indices: vec![0],
            spam_summary: SpamSummary::default(),
        };

        assert!(process_and_verify_filtered_block(&filtered_block, 100, &spam_filter).unwrap());
    }

    struct OlderClient;

    impl UtxoCommitmentsNetworkClient for OlderClient {
        fn request_utxo_set(
            &self,
            _peer_id: &str,
            _height: Natural,
            _block_hash: HashType,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = UtxoCommitmentResult<UtxoCommitment>> + Send + '_>,
        > {
            Box::pin(async { Err(UtxoCommitmentError::InvalidUtxo("unused".to_string())) })
        }

        fn request_filtered_block(
            &self,
            _peer_id: &str,
            _block_hash: HashType,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = UtxoCommitmentResult<FilteredBlock>> + Send + '_>,
        > {
            Box::pin(async { Err(UtxoCommitmentError::InvalidUtxo("unused".to_string())) })
        }

        fn request_full_block(
            &self,
            _peer_id: &str,
            _block_hash: HashType,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = UtxoCommitmentResult<FullBlock>> + Send + '_>,
        > {
            Box::pin(async { Err(UtxoCommitmentError::InvalidUtxo("unused".to_string())) })
        }

        fn get_peer_ids(&self) -> Vec<String> {
            Vec::new()
        }
    }

    #[test]
    fn an_older_client_still_implements_the_trait() {
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

        fn empty(_: *const ()) {}
        fn clone_raw(ptr: *const ()) -> RawWaker {
            RawWaker::new(ptr, &VTABLE)
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_raw, empty, empty, empty);

        let client = OlderClient;
        let mut fut = std::pin::pin!(client.request_utxo_chunk("peer", 1, [0u8; 32], 0, 1024));
        let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
        let mut cx = Context::from_waker(&waker);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(Err(UtxoCommitmentError::InvalidUtxo(msg))) => {
                assert!(msg.contains("does not download UTXO chunks"));
            }
            other => panic!("expected the default error, got {other:?}"),
        }
    }
}
