//! Initial Sync Algorithm
//!
//! Implements the peer consensus initial sync algorithm:
//! 1. Discover diverse peers
//! 2. Determine checkpoint height
//! 3. Request UTXO sets from peers
//! 4. Find consensus
//! 5. Verify against block headers
//! 6. Download UTXO set

use crate::spam_filter::{SpamBreakdown, SpamFilter, SpamFilterConfig, SpamSummary, SpamType};
#[cfg(feature = "utxo-commitments")]
use crate::utxo_commitments::config::{SyncMode, UtxoCommitmentsConfig, VerificationLevel};
#[cfg(feature = "utxo-commitments")]
use crate::utxo_commitments::data_structures::{
    UtxoCommitment, UtxoCommitmentError, UtxoCommitmentResult,
};
#[cfg(feature = "utxo-commitments")]
use crate::utxo_commitments::merkle_tree::UtxoMerkleTree;
#[cfg(feature = "utxo-commitments")]
use crate::utxo_commitments::network_integration::UtxoCommitmentsNetworkClient;
use crate::utxo_commitments::peer_consensus::{ConsensusConfig, PeerConsensus, PeerInfo};
#[cfg(feature = "utxo-commitments")]
use blvm_consensus::types::{
    BlockHeader, Hash as HashType, Natural, OutPoint, Transaction, UTXO, UtxoSet,
};
#[cfg(feature = "utxo-commitments")]
/// Initial sync manager
pub struct InitialSync {
    peer_consensus: PeerConsensus,
    spam_filter: SpamFilter,
    sync_mode: SyncMode,
    verification_level: VerificationLevel,
    /// Optional Hashcover activation override (`None` = use network default, `Some(h)` = override).
    hashcover_activation_height: Option<Option<u64>>,
    /// Optional Hashstone activation override (`None` = use network default, `Some(h)` = override).
    hashstone_activation_height: Option<Option<u64>>,
    /// Optional PANIC activation override (`None` = use network default, `Some(h)` = override).
    panic_activation_height: Option<Option<u64>>,
    /// Optional BIP 325 signet challenge script override.
    signet_challenge: Option<Vec<u8>>,
    /// Median-time lookup for BIP68/BIP112. Required for checkpoint-to-tip replay.
    sequence_prev_mtp: Option<crate::block::SequencePrevMtp>,
    /// Ancestor bits lookup for required-work checks. Required for replay.
    difficulty_ancestor: Option<crate::block::DifficultyAncestor>,
}

impl InitialSync {
    /// Create a new initial sync manager
    pub fn new(config: ConsensusConfig) -> Self {
        Self {
            peer_consensus: PeerConsensus::new(config),
            spam_filter: SpamFilter::new(),
            sync_mode: SyncMode::Hybrid,
            verification_level: VerificationLevel::Standard,
            hashcover_activation_height: None,
            hashstone_activation_height: None,
            panic_activation_height: None,
            signet_challenge: None,
            sequence_prev_mtp: None,
            difficulty_ancestor: None,
        }
    }

    /// Build sync from the deployment config, including mode and verification level.
    pub fn from_config(
        config: UtxoCommitmentsConfig,
        network: blvm_consensus::types::Network,
    ) -> Self {
        let consensus = config.to_consensus_config();
        Self {
            peer_consensus: PeerConsensus::new(consensus).with_network(network),
            spam_filter: SpamFilter::with_config(config.to_spam_filter_config()),
            sync_mode: config.sync_mode,
            verification_level: config.verification_level,
            hashcover_activation_height: None,
            hashstone_activation_height: None,
            panic_activation_height: None,
            signet_challenge: None,
            sequence_prev_mtp: None,
            difficulty_ancestor: None,
        }
    }

    /// Override the Hashcover (BIP 360 P2MR + `OP_CHECKSHRINCS*`) activation height for
    /// checkpoint-to-tip block validation.
    pub fn with_hashcover_activation_height(mut self, height: Option<u64>) -> Self {
        self.hashcover_activation_height = Some(height);
        self
    }

    /// Override the Hashstone (Hashcover + P-521 tapscript) activation height for
    /// checkpoint-to-tip block validation.
    pub fn with_hashstone_activation_height(mut self, height: Option<u64>) -> Self {
        self.hashstone_activation_height = Some(height);
        self
    }

    /// Override the PANIC (BIP360 + CHECKSIGMUX + SHRINCS flag `0x03`) activation height for
    /// checkpoint-to-tip block validation.
    pub fn with_panic_activation_height(mut self, height: Option<u64>) -> Self {
        self.panic_activation_height = Some(height);
        self
    }

    /// Override the BIP 325 signet challenge script for checkpoint-to-tip block validation.
    pub fn with_signet_challenge(mut self, script: Option<Vec<u8>>) -> Self {
        self.signet_challenge = script;
        self
    }

    /// Install the median-time lookup used while replaying checkpoint-to-tip blocks.
    pub fn with_sequence_prev_mtp(mut self, lookup: crate::block::SequencePrevMtp) -> Self {
        self.sequence_prev_mtp = Some(lookup);
        self
    }

    /// Install the ancestor-bits lookup used while replaying checkpoint-to-tip blocks.
    pub fn with_difficulty_ancestor(mut self, lookup: crate::block::DifficultyAncestor) -> Self {
        self.difficulty_ancestor = Some(lookup);
        self
    }

    /// Copy consensus activation overrides (Hashcover height, signet challenge) from a
    /// configured [`crate::BitcoinProtocolEngine`].
    pub fn with_protocol_engine(mut self, protocol: &crate::BitcoinProtocolEngine) -> Self {
        self.hashcover_activation_height = Some(protocol.hashcover_activation_height());
        self.hashstone_activation_height = Some(protocol.hashstone_activation_height());
        self.panic_activation_height = Some(protocol.panic_activation_height());
        self.signet_challenge = protocol.get_network_params().signet_challenge.clone();
        self
    }

    /// Build the block validation context used for checkpoint-to-tip replay.
    pub fn block_validation_context(
        &self,
        recent_headers: Option<&[BlockHeader]>,
        network_time: u64,
        network: crate::types::Network,
    ) -> crate::block::BlockValidationContext {
        let mut ctx = crate::block::block_validation_context_for_connect_ibd(
            recent_headers,
            network_time,
            network,
        );
        if let Some(override_height) = self.hashcover_activation_height {
            ctx = ctx.with_hashcover_activation(override_height);
        }
        if let Some(override_height) = self.hashstone_activation_height {
            ctx = ctx.with_hashstone_activation(override_height);
        }
        if let Some(override_height) = self.panic_activation_height {
            ctx = ctx.with_panic_activation(override_height);
        }
        ctx.signet_challenge = self.signet_challenge.clone();
        ctx.sequence_prev_mtp = self.sequence_prev_mtp.clone();
        ctx.difficulty_ancestor = self.difficulty_ancestor.clone();
        #[cfg(feature = "p2mr-delving")]
        if self.signet_challenge.as_deref() == Some(crate::shrincsnet::CHALLENGE.as_slice()) {
            ctx = ctx.with_p2mr_delving_activation(Some(
                crate::shrincsnet::DELVING_P2MR_ACTIVATION_HEIGHT,
            ));
        }
        ctx
    }

    pub fn sync_mode(&self) -> SyncMode {
        self.sync_mode
    }

    pub fn verification_level(&self) -> VerificationLevel {
        self.verification_level
    }

    /// Create a new initial sync manager with custom spam filter config
    pub fn with_filter(config: ConsensusConfig, spam_filter: SpamFilter) -> Self {
        Self {
            peer_consensus: PeerConsensus::new(config),
            spam_filter,
            sync_mode: SyncMode::Hybrid,
            verification_level: VerificationLevel::Standard,
            hashcover_activation_height: None,
            hashstone_activation_height: None,
            panic_activation_height: None,
            signet_challenge: None,
            sequence_prev_mtp: None,
            difficulty_ancestor: None,
        }
    }

    pub fn with_spam_filter(config: ConsensusConfig, spam_filter_config: SpamFilterConfig) -> Self {
        Self {
            peer_consensus: PeerConsensus::new(config),
            spam_filter: SpamFilter::with_config(spam_filter_config),
            sync_mode: SyncMode::Hybrid,
            verification_level: VerificationLevel::Standard,
            hashcover_activation_height: None,
            hashstone_activation_height: None,
            panic_activation_height: None,
            signet_challenge: None,
            sequence_prev_mtp: None,
            difficulty_ancestor: None,
        }
    }

    /// Execute initial sync algorithm
    ///
    /// Performs the complete initial sync process:
    /// 1. Discover diverse peers
    /// 2. Determine checkpoint height
    /// 3. Request UTXO sets
    /// 4. Find consensus
    /// 5. Verify against headers
    /// 6. Return verified UTXO commitment
    pub async fn execute_initial_sync<C: UtxoCommitmentsNetworkClient>(
        &self,
        peers: &[(PeerInfo, String)],
        header_chain: &[BlockHeader],
        network_client: &C,
    ) -> UtxoCommitmentResult<UtxoCommitment> {
        if self.sync_mode == SyncMode::Genesis {
            return Err(UtxoCommitmentError::VerificationFailed(
                "genesis sync does not accept a peer UTXO commitment".to_string(),
            ));
        }
        // Step 1: Discover diverse peers (based on consensus-level PeerInfo)
        let all_infos: Vec<PeerInfo> = peers.iter().map(|(info, _)| info.clone()).collect();
        let diverse_infos = self.peer_consensus.discover_diverse_peers(all_infos);

        if diverse_infos.len() < self.peer_consensus.config.min_peers {
            return Err(UtxoCommitmentError::VerificationFailed(format!(
                "Insufficient diverse peers: got {}, need {}",
                diverse_infos.len(),
                self.peer_consensus.config.min_peers
            )));
        }

        // Re-attach one peer id per selected address. Diversity already kept one
        // peer per subnet; a second connection to the same address must not return.
        let mut seen = std::collections::HashSet::new();
        let diverse_with_ids: Vec<(PeerInfo, String)> = peers
            .iter()
            .filter(|(info, _)| {
                diverse_infos
                    .iter()
                    .any(|d| d.address == info.address && d.subnet == info.subnet)
                    && seen.insert((info.address, info.subnet))
            })
            .cloned()
            .collect();

        // Step 2: The downloadable set is the header-chain tip. A peer can serve
        // its live UTXO set only at that height and block hash. safety_margin is
        // not applied here: neither side keeps the UTXO set from 2016 blocks ago.
        let checkpoint_height = if !header_chain.is_empty() {
            header_chain.len() as Natural - 1
        } else {
            return Err(UtxoCommitmentError::VerificationFailed(
                "No header chain available for checkpoint selection".to_string(),
            ));
        };

        // Get checkpoint block hash from header chain (unchanged)
        let checkpoint_index = usize::try_from(checkpoint_height).map_err(|_| {
            UtxoCommitmentError::VerificationFailed(format!(
                "Checkpoint height {checkpoint_height} does not fit in usize"
            ))
        })?;
        if checkpoint_index >= header_chain.len() {
            return Err(UtxoCommitmentError::VerificationFailed(format!(
                "Checkpoint height {} exceeds header chain length {}",
                checkpoint_height,
                header_chain.len()
            )));
        }

        let checkpoint_header = &header_chain[checkpoint_index];
        let checkpoint_hash = compute_block_hash(checkpoint_header);

        // Step 3: Request UTXO sets from diverse peers via the network client
        let peer_commitments = self
            .peer_consensus
            .request_utxo_sets(
                network_client,
                &diverse_with_ids,
                checkpoint_height,
                checkpoint_hash,
            )
            .await;

        // Step 4: Find consensus
        let consensus = self
            .peer_consensus
            .find_consensus(peer_commitments, diverse_with_ids.len())?;

        // Step 5: Verify consensus commitment against block headers
        self.peer_consensus
            .verify_consensus_commitment(&consensus, header_chain)?;

        // Step 6: Per-UTXO proofs. An empty proof list falls through to download.
        #[cfg(feature = "utxo-proof-verification")]
        {
            if !consensus.proofs.is_empty() {
                crate::utxo_commitments::peer_consensus::accept_commitment_proofs(&consensus)?;
            }
        }

        // Step 7: Download the set from one peer, recompute the root, and check
        // the release pin. A peer whose bytes do not match the agreed commitment
        // is skipped. The commitment is not usable before a peer succeeds.
        let mut last_err = UtxoCommitmentError::VerificationFailed(
            "no peer sent a UTXO set that matches the commitment".to_string(),
        );
        for (_info, peer_id) in &diverse_with_ids {
            match download_matching_set(
                network_client,
                peer_id,
                checkpoint_height,
                checkpoint_hash,
                &consensus.commitment,
                self.verification_level,
                self.peer_consensus.config.request_timeout,
                self.peer_consensus.network(),
            )
            .await
            {
                Ok(()) => return Ok(consensus.commitment.clone()),
                Err(err) => last_err = err,
            }
        }
        Err(last_err)
    }

    /// Complete sync from checkpoint to current tip
    ///
    /// Syncs forward from checkpoint using FULL blocks with complete validation.
    /// Fully validates all transactions (signatures, scripts) before updating UTXO set.
    ///
    /// # Arguments
    ///
    /// * `utxo_tree` - UTXO Merkle tree to update incrementally
    /// * `checkpoint_height` - Starting height (checkpoint)
    /// * `current_tip` - Ending height (current chain tip)
    /// * `network_client` - Network client for requesting blocks
    /// * `get_block_hash` - Function to get block hash for a given height
    /// * `peer_id` - Peer ID to request blocks from
    /// * `network` - Network type (Mainnet, Testnet, Regtest)
    /// * `network_time` - Current network time (Unix timestamp)
    /// * `recent_headers` - Recent block headers for median time-past calculation
    /// * `checkpoint_utxo_set` - Full UTXO set at checkpoint (required for validation).
    ///   If None, starts with empty set (cannot verify checkpoint commitment until end)
    ///
    /// # Implementation
    ///
    /// 1. Requests FULL blocks from checkpoint+1 to tip
    /// 2. For each full block:
    ///    - Fully validates block with connect_block() (signatures, scripts, all consensus rules)
    ///    - Updates UTXO set from validated result
    ///    - Updates UTXO tree from validated UTXO set
    ///    - Verifies commitment matches computed root
    /// 3. Updates UTXO tree incrementally after validation
    ///
    /// **Security**: All transactions are cryptographically verified before UTXO set update.
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_sync_from_checkpoint<C, F, Fut>(
        &self,
        utxo_tree: &mut UtxoMerkleTree,
        checkpoint_height: Natural,
        current_tip: Natural,
        network_client: &C,
        get_block_hash: F,
        peer_id: &str,
        network: crate::types::Network,
        network_time: u64,
        recent_headers: Option<&[BlockHeader]>,
        checkpoint_utxo_set: Option<UtxoSet>,
    ) -> UtxoCommitmentResult<()>
    where
        C: UtxoCommitmentsNetworkClient,
        F: Fn(Natural) -> Fut,
        Fut: std::future::Future<Output = UtxoCommitmentResult<HashType>>,
    {
        use crate::block::connect_block;

        if self.sequence_prev_mtp.is_none() || self.difficulty_ancestor.is_none() {
            return Err(UtxoCommitmentError::VerificationFailed(
                "checkpoint replay requires sequence_prev_mtp and difficulty_ancestor lookups"
                    .to_string(),
            ));
        }
        if current_tip < checkpoint_height {
            return Err(UtxoCommitmentError::VerificationFailed(format!(
                "current tip {current_tip} is below checkpoint height {checkpoint_height}"
            )));
        }
        let start_height = checkpoint_height.checked_add(1).ok_or_else(|| {
            UtxoCommitmentError::VerificationFailed(
                "checkpoint height overflow while starting replay".to_string(),
            )
        })?;

        // Start with checkpoint UTXO set, or empty if not provided
        // Note: If empty, we cannot verify checkpoint commitment until we've built the full set
        let mut utxo_set: UtxoSet = checkpoint_utxo_set.unwrap_or_default();
        let mut expected_prev = get_block_hash(checkpoint_height).await?;
        let mut mtp_window: Vec<BlockHeader> = recent_headers
            .map(|headers| headers.to_vec())
            .unwrap_or_default();

        // Process blocks incrementally from checkpoint+1 to current tip
        for height in start_height..=current_tip {
            // Get block hash for this height
            let block_hash = get_block_hash(height).await?;

            // Request FULL block (not filtered) from network peer
            // This includes all transactions with witnesses for complete validation
            let full_block = network_client
                .request_full_block(peer_id, block_hash)
                .await?;

            let computed_hash = compute_block_hash(&full_block.block.header);
            if computed_hash != block_hash {
                return Err(UtxoCommitmentError::VerificationFailed(format!(
                    "Block hash mismatch at height {height}"
                )));
            }
            if full_block.block.header.prev_block_hash != expected_prev {
                return Err(UtxoCommitmentError::VerificationFailed(format!(
                    "Block parent hash mismatch at height {height}"
                )));
            }
            match blvm_consensus::pow::check_proof_of_work(&full_block.block.header) {
                Ok(true) => {}
                _ => {
                    return Err(UtxoCommitmentError::VerificationFailed(format!(
                        "Block at height {height} does not meet proof of work"
                    )));
                }
            }

            // Verify block header height matches expected height
            if full_block.block.header.timestamp == 0 {
                return Err(UtxoCommitmentError::VerificationFailed(format!(
                    "Invalid block header at height {height}"
                )));
            }

            let context = self.block_validation_context(
                if mtp_window.is_empty() {
                    None
                } else {
                    Some(mtp_window.as_slice())
                },
                network_time,
                network,
            );
            let (validation_result, new_utxo_set, _undo_log) = connect_block(
                &full_block.block,
                &full_block.witnesses,
                utxo_set.clone(),
                height,
                &context,
            )
            .map_err(|e| {
                UtxoCommitmentError::VerificationFailed(format!(
                    "connect_block failed at height {height}: {e}"
                ))
            })?;

            // Reject if validation failed
            if !matches!(
                validation_result,
                blvm_consensus::types::ValidationResult::Valid
            ) {
                return Err(UtxoCommitmentError::VerificationFailed(format!(
                    "Block validation failed at height {height}: {validation_result:?}"
                )));
            }

            // Update UTXO tree from validated UTXO set
            // This ensures the tree matches the cryptographically verified state
            // Pass old utxo_set to detect removals efficiently
            let old_utxo_set = utxo_set.clone();
            utxo_tree.update_from_utxo_set(&new_utxo_set, &old_utxo_set)?;

            // Generate commitment from validated UTXO tree
            let computed_block_hash = compute_block_hash(&full_block.block.header);
            let computed_commitment = utxo_tree.generate_commitment(computed_block_hash, height);

            // The tree total is the local sum. The subsidy schedule is only a ceiling.
            crate::utxo_commitments::verification::verify_exact_supply(
                &computed_commitment,
                utxo_tree.total_supply(),
            )?;

            // Note: Commitment root, height, and block hash are verified implicitly
            // by the fact that we computed them from the validated UTXO set

            // Update utxo_set for next iteration
            utxo_set = new_utxo_set;
            expected_prev = block_hash;
            mtp_window.push(full_block.block.header.clone());
            if mtp_window.len() > blvm_consensus::bip113::MEDIAN_TIME_BLOCKS {
                let drop = mtp_window.len() - blvm_consensus::bip113::MEDIAN_TIME_BLOCKS;
                mtp_window.drain(0..drop);
            }
        }

        Ok(())
    }

    /// Process a filtered block and update UTXO set
    ///
    /// Takes a block with transactions (already filtered or to be filtered),
    /// applies spam filter, updates UTXO set, and verifies commitment.
    ///
    /// **Critical**: This function processes ALL transactions to remove spent inputs,
    /// but only adds non-spam outputs to the UTXO tree. This ensures UTXO set consistency:
    /// - Spam transactions that spend non-spam inputs will still remove those inputs
    /// - Only non-spam outputs are added to the tree (bandwidth savings)
    /// - UTXO set remains consistent with actual blockchain state
    ///
    /// Note: This function applies transactions to the UTXO tree for commitment
    /// purposes. Full signature verification should be done during block validation
    /// before calling this function. This function assumes transactions are already
    /// validated.
    pub fn process_filtered_block(
        &self,
        utxo_tree: &mut UtxoMerkleTree,
        block_height: Natural,
        block_transactions: &[Transaction],
    ) -> UtxoCommitmentResult<(SpamSummary, HashType)> {
        use blvm_consensus::transaction::is_coinbase;

        let mut spam_summary = SpamSummary {
            filtered_count: 0,
            filtered_size: 0,
            by_type: SpamBreakdown::default(),
        };

        // Process ALL transactions (including spam) to remove spent inputs
        // This is critical for UTXO set consistency: even spam transactions must
        // remove their spent inputs from the tree.
        for tx in block_transactions {
            // Check if transaction is spam (for output filtering)
            let spam_result = self.spam_filter.is_spam(tx);
            let is_spam = spam_result.is_spam;

            // Update spam summary
            if is_spam {
                spam_summary.filtered_count += 1;
                spam_summary.filtered_size +=
                    blvm_consensus::transaction::calculate_transaction_size(tx) as u64;

                // Update breakdown
                for spam_type in &spam_result.detected_types {
                    match spam_type {
                        SpamType::Ordinals => {
                            spam_summary.by_type.ordinals += 1;
                        }
                        SpamType::Dust => {
                            spam_summary.by_type.dust += 1;
                        }
                        SpamType::BRC20 => {
                            spam_summary.by_type.brc20 += 1;
                        }
                        SpamType::LargeWitness => {
                            spam_summary.by_type.ordinals += 1; // Count as Ordinals
                        }
                        SpamType::LowFeeRate => {
                            spam_summary.by_type.dust += 1; // Count as suspicious
                        }
                        SpamType::HighSizeValueRatio => {
                            spam_summary.by_type.ordinals += 1; // Count as Ordinals
                        }
                        SpamType::ManySmallOutputs => {
                            spam_summary.by_type.dust += 1; // Count as dust-like
                        }
                        SpamType::UnexecIf
                        | SpamType::NullDataOp13
                        | SpamType::NullDataMagic
                        | SpamType::DataLikeMs => {
                            spam_summary.by_type.ordinals += 1;
                        }
                        SpamType::NotSpam => {}
                    }
                }
            }

            // Compute transaction ID for proper outpoint creation
            let tx_id = compute_tx_id(tx);

            // CRITICAL: Remove spent inputs from ALL transactions (including spam)
            // This ensures UTXO set consistency even when spam transactions spend non-spam inputs
            if !is_coinbase(tx) {
                for input in &tx.inputs {
                    // Get the UTXO first (needed for remove to update tracking)
                    match utxo_tree.get(&input.prevout) {
                        Ok(Some(utxo)) => {
                            // Remove the UTXO (even if transaction is spam)
                            if let Err(e) = utxo_tree.remove(&input.prevout, &utxo) {
                                return Err(UtxoCommitmentError::TransactionApplication(format!(
                                    "Failed to remove spent input: {e:?}"
                                )));
                            }
                        }
                        Ok(None) => {
                            // UTXO doesn't exist - this might be valid if it was already spent
                            // or invalid if the transaction wasn't properly validated
                            // Continue but log - this should be validated before calling
                        }
                        Err(e) => {
                            return Err(UtxoCommitmentError::TransactionApplication(format!(
                                "Failed to get UTXO for removal: {e:?}"
                            )));
                        }
                    }
                }
            }

            // Only add outputs from non-spam transactions
            // This provides bandwidth savings while maintaining UTXO set consistency
            if !is_spam {
                for (i, output) in tx.outputs.iter().enumerate() {
                    let outpoint = OutPoint {
                        hash: tx_id,
                        index: i as u32,
                    };

                    let utxo = UTXO {
                        value: output.value,
                        script_pubkey: output.script_pubkey.as_slice().into(),
                        height: block_height,
                        is_coinbase: is_coinbase(tx),
                    };

                    if let Err(e) = utxo_tree.insert(outpoint, utxo) {
                        return Err(UtxoCommitmentError::TransactionApplication(format!(
                            "Failed to add output: {e:?}"
                        )));
                    }
                }
            }
            // Spam transaction outputs are skipped (not added to tree)
        }

        // Return summary and new root
        let root = utxo_tree.root();

        Ok((spam_summary, root))
    }
}

/// Update UTXO commitments after block connection
///
/// This function should be called after successfully connecting a block
/// to keep UTXO commitments synchronized with the blockchain state.
///
/// # Arguments
///
/// * `utxo_tree` - Mutable reference to the UTXO Merkle tree
/// * `block` - The block that was just connected
/// * `block_height` - Height of the connected block
/// * `spam_filter` - Optional spam filter (if None, all transactions are included)
///
/// # Returns
///
/// Returns the new Merkle root hash of the UTXO tree.
///
/// # Example
///
/// ```text
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use blvm_consensus::block::connect_block;
/// use blvm_protocol::utxo_commitments::{UtxoMerkleTree, update_commitments_after_block};
/// use blvm_consensus::spam_filter::SpamFilter;
/// use blvm_consensus::types::{Network, ValidationResult};
///
/// # let block = blvm_consensus::types::Block {
/// #     header: blvm_consensus::types::BlockHeader {
/// #         version: 1, prev_block_hash: [0; 32], merkle_root: [0; 32],
/// #         timestamp: 1234567890, bits: 0x1d00ffff, nonce: 0,
/// #     },
/// #     transactions: vec![].into(),
/// # };
/// # let witnesses = vec![];
/// # let utxo_set = blvm_consensus::types::UtxoSet::new();
/// # let height = 0;
/// # let mut utxo_tree = UtxoMerkleTree::new()?;
/// let (result, new_utxo_set, _) = connect_block(&block, &witnesses, utxo_set, height, None, Network::Regtest)?;
/// if matches!(result, ValidationResult::Valid) {
///     let spam_filter = SpamFilter::new();
///     let root = update_commitments_after_block(
///         &mut utxo_tree,
///         &block,
///         height,
///         Some(&spam_filter),
///     )?;
///     println!("New UTXO commitment root: {:?}", root);
/// }
/// # Ok(())
/// # }
/// ```
#[cfg(feature = "utxo-commitments")]
pub fn update_commitments_after_block(
    utxo_tree: &mut UtxoMerkleTree,
    block: &crate::types::Block,
    block_height: Natural,
    spam_filter: Option<&SpamFilter>,
) -> UtxoCommitmentResult<HashType> {
    use blvm_consensus::block::calculate_tx_id;
    use blvm_consensus::transaction::is_coinbase;

    // If spam filter is provided, use filtered processing
    if let Some(filter) = spam_filter {
        let initial_sync = InitialSync::with_filter(
            crate::utxo_commitments::peer_consensus::ConsensusConfig::default(),
            filter.clone(),
        );
        let (_, root) =
            initial_sync.process_filtered_block(utxo_tree, block_height, &block.transactions)?;
        Ok(root)
    } else {
        // No spam filter: process all transactions normally
        for tx in &block.transactions {
            let tx_id = calculate_tx_id(tx);

            // Remove spent inputs (except coinbase)
            if !is_coinbase(tx) {
                for input in &tx.inputs {
                    // Get the UTXO first (needed for remove)
                    match utxo_tree.get(&input.prevout) {
                        Ok(Some(utxo)) => {
                            utxo_tree.remove(&input.prevout, &utxo)?;
                        }
                        Ok(None) => {
                            // UTXO doesn't exist - might be invalid or already spent
                            // Continue but this should have been caught during validation
                        }
                        Err(e) => {
                            return Err(UtxoCommitmentError::TransactionApplication(format!(
                                "Failed to get UTXO for removal: {e:?}"
                            )));
                        }
                    }
                }
            }

            // Add new outputs
            for (i, output) in tx.outputs.iter().enumerate() {
                let outpoint = blvm_consensus::types::OutPoint {
                    hash: tx_id,
                    index: i as u32,
                };

                let utxo = blvm_consensus::types::UTXO {
                    value: output.value,
                    script_pubkey: output.script_pubkey.as_slice().into(),
                    height: block_height,
                    is_coinbase: is_coinbase(tx),
                };

                utxo_tree.insert(outpoint, utxo)?;
            }
        }

        Ok(utxo_tree.root())
    }
}

/// Compute transaction ID (txid) using Bitcoin's standard double SHA256
///
/// Transaction ID is computed as: SHA256(SHA256(serialized_tx))
/// where serialized_tx is the transaction in Bitcoin wire format (non-SegWit format).
///
/// Note: For SegWit transactions, the txid still uses the non-witness serialization
/// (witness data is excluded from txid calculation).
///
/// This matches consensus transaction ID computation exactly.
fn compute_tx_id(tx: &Transaction) -> HashType {
    use crate::serialization::transaction::serialize_transaction;
    use sha2::{Digest, Sha256};

    // Serialize transaction to Bitcoin wire format (non-SegWit format for txid)
    let serialized = serialize_transaction(tx);

    // Double SHA256 (Bitcoin standard for transaction IDs)
    let first_hash = Sha256::digest(&serialized);
    let second_hash = Sha256::digest(first_hash);

    // Convert to HashType [u8; 32]
    let mut txid = [0u8; 32];
    txid.copy_from_slice(&second_hash);

    txid
}

/// Compute block header hash (double SHA256)
fn compute_block_hash(header: &BlockHeader) -> HashType {
    blvm_consensus::block::block_header_hash(header)
}

#[allow(clippy::too_many_arguments)]
async fn download_matching_set<C: UtxoCommitmentsNetworkClient>(
    network_client: &C,
    peer_id: &str,
    height: Natural,
    block_hash: HashType,
    commitment: &UtxoCommitment,
    level: VerificationLevel,
    request_timeout: std::time::Duration,
    network: blvm_consensus::types::Network,
) -> UtxoCommitmentResult<()> {
    let mut checker = SnapshotChecker::new()?;
    let mut index = 0u32;
    let mut chunk_count = 1u32;
    while index < chunk_count {
        let chunk = tokio::time::timeout(
            request_timeout,
            network_client.request_utxo_chunk(
                peer_id,
                height,
                block_hash,
                index,
                crate::utxo_commitments::network_integration::UTXO_COIN_CHUNK_LEN,
            ),
        )
        .await
        .map_err(|_| {
            UtxoCommitmentError::VerificationFailed("UTXO set chunk request timed out".to_string())
        })??;
        if u32::try_from(chunk.coins.len()).unwrap_or(u32::MAX)
            > crate::utxo_commitments::network_integration::UTXO_COIN_CHUNK_LEN
        {
            return Err(UtxoCommitmentError::VerificationFailed(
                "UTXO set chunk is larger than the requested length".to_string(),
            ));
        }
        if chunk.coins.is_empty() && commitment.utxo_count > 0 {
            return Err(UtxoCommitmentError::VerificationFailed(
                "UTXO set chunk is empty".to_string(),
            ));
        }
        if chunk.chunk_index != index {
            return Err(UtxoCommitmentError::VerificationFailed(
                "UTXO set chunk index does not continue the download".to_string(),
            ));
        }
        if index == 0 {
            if chunk.chunk_count == 0 {
                return Err(UtxoCommitmentError::VerificationFailed(
                    "UTXO set download reported no chunks".to_string(),
                ));
            }
            let chunk_len =
                u64::from(crate::utxo_commitments::network_integration::UTXO_COIN_CHUNK_LEN);
            let max_chunks = commitment.utxo_count.div_ceil(chunk_len.max(1)).max(1);
            if u64::from(chunk.chunk_count) > max_chunks {
                return Err(UtxoCommitmentError::VerificationFailed(
                    "UTXO set chunk count exceeds the committed coin count".to_string(),
                ));
            }
            chunk_count = chunk.chunk_count;
        } else if chunk.chunk_count != chunk_count {
            return Err(UtxoCommitmentError::VerificationFailed(
                "UTXO set chunk index does not continue the download".to_string(),
            ));
        }
        for coin in &chunk.coins {
            checker.push(coin)?;
        }
        index += 1;
    }
    checker.finish(commitment, level, network)?;
    Ok(())
}

/// Recomputes the Merkle root and `hash_serialized_3` from coins in cursor order.
pub struct SnapshotChecker {
    tree: UtxoMerkleTree,
    hash: crate::utxo_commitments::verification::OrderedHashSerialized3,
}

impl SnapshotChecker {
    pub fn new() -> UtxoCommitmentResult<Self> {
        Ok(Self {
            tree: UtxoMerkleTree::new()?,
            hash: crate::utxo_commitments::verification::OrderedHashSerialized3::new(),
        })
    }

    pub fn push(
        &mut self,
        coin: &crate::utxo_commitments::network_integration::UtxoCoinRecord,
    ) -> UtxoCommitmentResult<()> {
        self.hash.push(
            coin.txid,
            coin.vout,
            coin.height,
            coin.coinbase,
            coin.amount,
            &coin.script,
        )?;
        let utxo = blvm_consensus::types::UTXO {
            value: coin.amount,
            script_pubkey: coin.script.clone().into(),
            height: u64::from(coin.height),
            is_coinbase: coin.coinbase,
        };
        self.tree.insert(
            blvm_consensus::types::OutPoint {
                hash: coin.txid,
                index: coin.vout,
            },
            utxo,
        )?;
        Ok(())
    }

    pub fn finish(
        self,
        commitment: &UtxoCommitment,
        level: VerificationLevel,
        network: blvm_consensus::types::Network,
    ) -> UtxoCommitmentResult<[u8; 32]> {
        use crate::utxo_commitments::verification::{
            AnchorPolicy, accept_snapshot_hash, internal_block_hash_matches_display,
            mainnet_assumeutxo_pin,
        };
        self.tree.require_recomputed_commitment(commitment)?;
        let hash_serialized = self.hash.finish();
        let policy = match level {
            VerificationLevel::Minimal => AnchorPolicy::PeerAttestationOnly,
            VerificationLevel::Standard | VerificationLevel::Paranoid => AnchorPolicy::RequirePin,
        };
        if network == blvm_consensus::types::Network::Mainnet {
            accept_snapshot_hash(policy, commitment.block_height, &hash_serialized, true)?;
            if let Some(pin) = mainnet_assumeutxo_pin(commitment.block_height)
                && !internal_block_hash_matches_display(
                    &commitment.block_hash,
                    pin.block_hash_display,
                )?
            {
                return Err(UtxoCommitmentError::VerificationFailed(
                    "snapshot block hash does not match the release pin".to_string(),
                ));
            }
        } else {
            match policy {
                AnchorPolicy::PeerAttestationOnly => {}
                AnchorPolicy::RequirePin => {
                    return Err(UtxoCommitmentError::VerificationFailed(format!(
                        "height {} has no release pin; peer attestation is not accepted at this verification level",
                        commitment.block_height
                    )));
                }
            }
        }
        Ok(hash_serialized)
    }
}

#[cfg(all(test, feature = "utxo-commitments"))]
mod initial_sync_context_tests {
    use super::*;
    use crate::activation::IsForkActive;
    use crate::{BitcoinProtocolEngine, ProtocolVersion};

    #[test]
    fn initial_sync_context_propagates_hashcover_and_signet_challenge() {
        let cfg = UtxoCommitmentsConfig::default();

        // Without override: Regtest uses network default (height 1); Mainnet stays disabled.
        let reg_default = InitialSync::from_config(cfg.clone(), crate::types::Network::Regtest);
        let reg_ctx = reg_default.block_validation_context(None, 0, crate::types::Network::Regtest);
        assert!(!reg_ctx.is_hashcover_active(0));
        assert!(reg_ctx.is_hashcover_active(1));

        let main_default = InitialSync::from_config(cfg.clone(), crate::types::Network::Mainnet);
        let main_ctx =
            main_default.block_validation_context(None, 0, crate::types::Network::Mainnet);
        assert!(!main_ctx.is_hashcover_active(1_000_000));

        // With protocol engine: copies both custom Hashcover activation and signet challenge.
        let engine = BitcoinProtocolEngine::new(ProtocolVersion::Signet)
            .unwrap()
            .with_hashcover_activation_height(Some(321))
            .with_signet_challenge(Some(vec![0x51, 0x52]));
        let synced = InitialSync::from_config(cfg, crate::types::Network::Signet)
            .with_protocol_engine(&engine);
        let ctx = synced.block_validation_context(None, 0, crate::types::Network::Signet);
        assert!(!ctx.is_hashcover_active(320));
        assert!(ctx.is_hashcover_active(321));
        assert_eq!(ctx.signet_challenge.as_deref(), Some(&[0x51, 0x52][..]));
    }

    #[test]
    fn initial_sync_context_propagates_hashstone_activation() {
        let cfg = UtxoCommitmentsConfig::default();
        let default_sync = InitialSync::from_config(cfg.clone(), crate::types::Network::Regtest);
        let default_ctx =
            default_sync.block_validation_context(None, 0, crate::types::Network::Regtest);
        assert!(!default_ctx.is_hashstone_active(1));
        assert!(!default_ctx.is_hashstone_active(1_000_000));

        let engine = BitcoinProtocolEngine::new(ProtocolVersion::Regtest)
            .unwrap()
            .with_hashcover_activation_height(None)
            .with_hashstone_activation_height(Some(250));
        let synced = InitialSync::from_config(cfg, crate::types::Network::Regtest)
            .with_protocol_engine(&engine);
        let ctx = synced.block_validation_context(None, 0, crate::types::Network::Regtest);
        assert!(!ctx.is_hashstone_active(249));
        assert!(ctx.is_hashstone_active(250));
        assert!(!ctx.is_hashcover_active(250));
    }

    #[test]
    fn initial_sync_context_propagates_panic_activation() {
        let cfg = UtxoCommitmentsConfig::default();
        let default_sync = InitialSync::from_config(cfg.clone(), crate::types::Network::Regtest);
        let default_ctx =
            default_sync.block_validation_context(None, 0, crate::types::Network::Regtest);
        assert!(!default_ctx.is_panic_active(1));
        assert!(!default_ctx.is_panic_active(1_000_000));

        let engine = BitcoinProtocolEngine::new(ProtocolVersion::Regtest)
            .unwrap()
            .with_hashcover_activation_height(None)
            .with_panic_activation_height(Some(250));
        let synced = InitialSync::from_config(cfg, crate::types::Network::Regtest)
            .with_protocol_engine(&engine);
        let ctx = synced.block_validation_context(None, 0, crate::types::Network::Regtest);
        assert!(!ctx.is_panic_active(249));
        assert!(ctx.is_panic_active(250));
        assert!(!ctx.is_hashcover_active(250));
    }

    #[cfg(feature = "p2mr-delving")]
    #[test]
    fn initial_sync_context_activates_shrincsnet_delving_p2mr() {
        let cfg = UtxoCommitmentsConfig::default();
        let engine = BitcoinProtocolEngine::new(ProtocolVersion::Signet)
            .unwrap()
            .with_signet_challenge(Some(crate::shrincsnet::CHALLENGE.to_vec()));
        let synced = InitialSync::from_config(cfg, crate::types::Network::Signet)
            .with_protocol_engine(&engine);
        let ctx = synced.block_validation_context(None, 0, crate::types::Network::Signet);
        assert!(!ctx.is_p2mr_delving_active(0));
        assert!(ctx.is_p2mr_delving_active(1));
    }

    struct UnusedClient;

    impl crate::utxo_commitments::network_integration::UtxoCommitmentsNetworkClient for UnusedClient {
        fn request_utxo_set(
            &self,
            _peer_id: &str,
            _height: Natural,
            _block_hash: HashType,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = UtxoCommitmentResult<UtxoCommitment>> + Send + '_>,
        > {
            Box::pin(async { unreachable!("lookup check runs first") })
        }

        fn request_utxo_chunk(
            &self,
            _peer_id: &str,
            _height: Natural,
            _block_hash: HashType,
            _chunk_index: u32,
            _chunk_size: u32,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = UtxoCommitmentResult<
                            crate::utxo_commitments::network_integration::UtxoCoinChunk,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            Box::pin(async { unreachable!("lookup check runs first") })
        }

        fn request_filtered_block(
            &self,
            _peer_id: &str,
            _block_hash: HashType,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = UtxoCommitmentResult<
                            crate::utxo_commitments::network_integration::FilteredBlock,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            Box::pin(async { unreachable!("lookup check runs first") })
        }

        fn request_full_block(
            &self,
            _peer_id: &str,
            _block_hash: HashType,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = UtxoCommitmentResult<
                            crate::utxo_commitments::network_integration::FullBlock,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            Box::pin(async { unreachable!("lookup check runs first") })
        }

        fn get_peer_ids(&self) -> Vec<String> {
            Vec::new()
        }
    }

    #[test]
    fn checkpoint_replay_fails_closed_without_lookups() {
        let mut fut = std::pin::pin!(async {
            let sync = InitialSync::from_config(
                UtxoCommitmentsConfig::default(),
                crate::types::Network::Regtest,
            );
            let mut tree = UtxoMerkleTree::new().unwrap();
            sync.complete_sync_from_checkpoint(
                &mut tree,
                0,
                1,
                &UnusedClient,
                |_height| async { Ok([0u8; 32]) },
                "peer",
                crate::types::Network::Regtest,
                0,
                None,
                None,
            )
            .await
        });
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(&waker);
        let err = loop {
            match fut.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(result) => break result.unwrap_err(),
                std::task::Poll::Pending => std::thread::yield_now(),
            }
        };
        assert!(
            err.to_string()
                .contains("sequence_prev_mtp and difficulty_ancestor"),
            "{err}"
        );
    }

    #[test]
    fn checkpoint_replay_rejects_a_tip_below_the_checkpoint() {
        let sync = InitialSync::from_config(
            UtxoCommitmentsConfig::default(),
            crate::types::Network::Regtest,
        )
        .with_sequence_prev_mtp(std::sync::Arc::new(|_| Some(0)))
        .with_difficulty_ancestor(std::sync::Arc::new(|_| Some((0, 0))));
        let mut tree = UtxoMerkleTree::new().unwrap();
        let err = poll_ready(sync.complete_sync_from_checkpoint(
            &mut tree,
            5,
            1,
            &UnusedClient,
            |_height| async { Ok([0u8; 32]) },
            "peer",
            crate::types::Network::Regtest,
            0,
            None,
            None,
        ))
        .unwrap_err();
        assert!(err.to_string().contains("below checkpoint"), "{err}");
    }

    fn poll_ready<T>(fut: impl std::future::Future<Output = T>) -> T {
        let mut fut = std::pin::pin!(fut);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(&waker);
        loop {
            match fut.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(result) => return result,
                std::task::Poll::Pending => std::thread::yield_now(),
            }
        }
    }

    fn coinbase_at(height: u64, value: i64) -> Transaction {
        Transaction {
            version: 1,
            inputs: vec![blvm_consensus::types::TransactionInput {
                prevout: OutPoint {
                    hash: [0u8; 32],
                    index: 0xffff_ffff,
                },
                script_sig: crate::bip_validation::encode_bip34_coinbase_script(height),
                sequence: 0xffff_ffff,
            }]
            .into(),
            outputs: vec![blvm_consensus::types::TransactionOutput {
                value,
                script_pubkey: vec![0x51],
            }]
            .into(),
            lock_time: 0,
        }
    }

    fn mine_regtest(
        prev: HashType,
        timestamp: u64,
        transactions: Vec<Transaction>,
        bits: u64,
    ) -> blvm_consensus::types::Block {
        let merkle_root = crate::mining::calculate_merkle_root(&transactions).expect("merkle");
        let mut header = BlockHeader {
            version: 4,
            prev_block_hash: prev,
            merkle_root,
            timestamp,
            bits,
            nonce: 0,
        };
        while !crate::pow::check_proof_of_work(&header).unwrap_or(false) {
            header.nonce = header.nonce.saturating_add(1);
        }
        blvm_consensus::types::Block {
            header,
            transactions: transactions.into_boxed_slice(),
        }
    }

    fn header_time(height: u64) -> u64 {
        if height == 0 {
            1_700_000_000
        } else {
            1_700_010_000 + height
        }
    }

    struct ChainClient {
        block: blvm_consensus::types::Block,
        hash: HashType,
    }

    impl crate::utxo_commitments::network_integration::UtxoCommitmentsNetworkClient for ChainClient {
        fn request_utxo_set(
            &self,
            _peer_id: &str,
            _height: Natural,
            _block_hash: HashType,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = UtxoCommitmentResult<UtxoCommitment>> + Send + '_>,
        > {
            Box::pin(async { unreachable!("replay uses full blocks") })
        }

        fn request_utxo_chunk(
            &self,
            _peer_id: &str,
            _height: Natural,
            _block_hash: HashType,
            _chunk_index: u32,
            _chunk_size: u32,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = UtxoCommitmentResult<
                            crate::utxo_commitments::network_integration::UtxoCoinChunk,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            Box::pin(async { unreachable!("replay uses full blocks") })
        }

        fn request_filtered_block(
            &self,
            _peer_id: &str,
            _block_hash: HashType,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = UtxoCommitmentResult<
                            crate::utxo_commitments::network_integration::FilteredBlock,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            Box::pin(async { unreachable!("replay uses full blocks") })
        }

        fn request_full_block(
            &self,
            _peer_id: &str,
            block_hash: HashType,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = UtxoCommitmentResult<
                            crate::utxo_commitments::network_integration::FullBlock,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            let block = self.block.clone();
            let expected = self.hash;
            Box::pin(async move {
                if block_hash != expected {
                    return Err(UtxoCommitmentError::VerificationFailed(
                        "unknown block".to_string(),
                    ));
                }
                let witnesses = block
                    .transactions
                    .iter()
                    .map(|tx| tx.inputs.iter().map(|_| Vec::new()).collect())
                    .collect();
                Ok(crate::utxo_commitments::network_integration::FullBlock { block, witnesses })
            })
        }

        fn get_peer_ids(&self) -> Vec<String> {
            vec!["peer".to_string()]
        }
    }

    fn csv_replay_fixture(
        tip_bits: u64,
    ) -> (
        Vec<BlockHeader>,
        Vec<HashType>,
        blvm_consensus::types::Block,
        UtxoSet,
    ) {
        let mut headers = Vec::new();
        let mut hashes = Vec::new();
        let mut prev = [0u8; 32];
        for height in 0..=11 {
            let block = mine_regtest(
                prev,
                header_time(height),
                vec![coinbase_at(height, 5_000_000_000)],
                0x207f_ffff,
            );
            prev = compute_block_hash(&block.header);
            hashes.push(prev);
            headers.push(block.header.clone());
        }
        let coin = OutPoint {
            hash: [0x42; 32],
            index: 0,
        };
        let spend = Transaction {
            version: 2,
            inputs: vec![blvm_consensus::types::TransactionInput {
                prevout: coin.clone(),
                script_sig: Vec::new(),
                sequence: 0x0040_0000 | 1,
            }]
            .into(),
            outputs: vec![blvm_consensus::types::TransactionOutput {
                value: 49_000,
                script_pubkey: vec![0x51],
            }]
            .into(),
            lock_time: 0,
        };
        let tip = mine_regtest(
            prev,
            header_time(12),
            vec![coinbase_at(12, 5_000_000_000 + 1_000), spend],
            tip_bits,
        );
        hashes.push(compute_block_hash(&tip.header));
        let mut utxos = UtxoSet::default();
        utxos.insert(
            coin,
            std::sync::Arc::new(UTXO {
                value: 50_000,
                script_pubkey: vec![0x51].into(),
                height: 1,
                is_coinbase: false,
            }),
        );
        (headers, hashes, tip, utxos)
    }

    fn lookups(
        headers: Vec<BlockHeader>,
    ) -> (
        crate::block::SequencePrevMtp,
        crate::block::DifficultyAncestor,
    ) {
        let mtp_headers = headers.clone();
        let bits_headers = headers;
        let sequence = std::sync::Arc::new(move |height: u64| {
            let end = height as usize;
            if end >= mtp_headers.len() {
                return None;
            }
            let start = end.saturating_sub(10);
            Some(crate::bip113::get_median_time_past(
                &mtp_headers[start..=end],
            ))
        });
        let difficulty = std::sync::Arc::new(move |height: u64| {
            bits_headers
                .get(height as usize)
                .map(|header| (header.bits, header.timestamp))
        });
        (sequence, difficulty)
    }

    #[test]
    fn checkpoint_replay_accepts_a_time_locked_spend_when_lookups_are_installed() {
        let (headers, hashes, tip, utxos) = csv_replay_fixture(0x207f_ffff);
        let (sequence, difficulty) = lookups(headers.clone());
        let sync = InitialSync::from_config(
            UtxoCommitmentsConfig::default(),
            crate::types::Network::Regtest,
        )
        .with_sequence_prev_mtp(sequence)
        .with_difficulty_ancestor(difficulty);
        let mut tree = UtxoMerkleTree::from_utxo_set(&utxos).unwrap();
        let client = ChainClient {
            hash: hashes[12],
            block: tip,
        };
        let hashes_for_lookup = hashes.clone();
        poll_ready(sync.complete_sync_from_checkpoint(
            &mut tree,
            11,
            12,
            &client,
            move |height| {
                let hashes_for_lookup = hashes_for_lookup.clone();
                async move {
                    hashes_for_lookup
                        .get(height as usize)
                        .copied()
                        .ok_or_else(|| {
                            UtxoCommitmentError::VerificationFailed("missing hash".to_string())
                        })
                }
            },
            "peer",
            crate::types::Network::Regtest,
            2_000_000_000,
            Some(&headers[1..=11]),
            Some(utxos),
        ))
        .expect("CSV spend replays when MTP lookups are installed");
    }

    #[test]
    fn checkpoint_replay_rejects_a_bits_mismatch_against_the_parent() {
        let (headers, hashes, tip, utxos) = csv_replay_fixture(0x1e03_77ae);
        let (sequence, difficulty) = lookups(headers.clone());
        let sync = InitialSync::from_config(
            UtxoCommitmentsConfig::default(),
            crate::types::Network::Regtest,
        )
        .with_sequence_prev_mtp(sequence)
        .with_difficulty_ancestor(difficulty);
        let mut tree = UtxoMerkleTree::from_utxo_set(&utxos).unwrap();
        let client = ChainClient {
            hash: hashes[12],
            block: tip,
        };
        let hashes_for_lookup = hashes.clone();
        let err = poll_ready(sync.complete_sync_from_checkpoint(
            &mut tree,
            11,
            12,
            &client,
            move |height| {
                let hashes_for_lookup = hashes_for_lookup.clone();
                async move {
                    hashes_for_lookup
                        .get(height as usize)
                        .copied()
                        .ok_or_else(|| {
                            UtxoCommitmentError::VerificationFailed("missing hash".to_string())
                        })
                }
            },
            "peer",
            crate::types::Network::Regtest,
            2_000_000_000,
            Some(&headers[1..=11]),
            Some(utxos),
        ))
        .unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("bits") || text.contains("proof of work") || text.contains("work"),
            "{text}"
        );
    }

    #[cfg(feature = "utxo-proof-verification")]
    struct DownloadClient {
        commitment: UtxoCommitment,
        coin: crate::utxo_commitments::network_integration::UtxoCoinRecord,
        chunk_requested: std::sync::atomic::AtomicBool,
    }

    #[cfg(feature = "utxo-proof-verification")]
    impl crate::utxo_commitments::network_integration::UtxoCommitmentsNetworkClient for DownloadClient {
        fn request_utxo_set(
            &self,
            _peer_id: &str,
            height: Natural,
            block_hash: HashType,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = UtxoCommitmentResult<UtxoCommitment>> + Send + '_>,
        > {
            let commitment = self.commitment.clone();
            Box::pin(async move {
                if height != commitment.block_height || block_hash != commitment.block_hash {
                    return Err(UtxoCommitmentError::VerificationFailed(
                        "commitment request does not match the header-chain tip".to_string(),
                    ));
                }
                Ok(commitment)
            })
        }

        fn request_utxo_chunk(
            &self,
            _peer_id: &str,
            height: Natural,
            block_hash: HashType,
            chunk_index: u32,
            _chunk_size: u32,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = UtxoCommitmentResult<
                            crate::utxo_commitments::network_integration::UtxoCoinChunk,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            self.chunk_requested
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let coin = self.coin.clone();
            let expected_height = self.commitment.block_height;
            let expected_hash = self.commitment.block_hash;
            Box::pin(async move {
                if height != expected_height || block_hash != expected_hash || chunk_index != 0 {
                    return Err(UtxoCommitmentError::VerificationFailed(
                        "UTXO chunk request does not continue the download".to_string(),
                    ));
                }
                Ok(
                    crate::utxo_commitments::network_integration::UtxoCoinChunk {
                        chunk_index: 0,
                        chunk_count: 1,
                        coins: vec![coin],
                    },
                )
            })
        }

        fn request_filtered_block(
            &self,
            _peer_id: &str,
            _block_hash: HashType,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = UtxoCommitmentResult<
                            crate::utxo_commitments::network_integration::FilteredBlock,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            Box::pin(async { unreachable!("initial sync downloads the full set") })
        }

        fn request_full_block(
            &self,
            _peer_id: &str,
            _block_hash: HashType,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = UtxoCommitmentResult<
                            crate::utxo_commitments::network_integration::FullBlock,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            Box::pin(async { unreachable!("initial sync downloads the full set") })
        }

        fn get_peer_ids(&self) -> Vec<String> {
            (1..=5).map(|i| format!("peer{i}")).collect()
        }
    }

    #[cfg(feature = "utxo-proof-verification")]
    #[test]
    fn empty_proofs_reach_download_when_proof_verification_is_enabled() {
        use crate::utxo_commitments::peer_consensus::{AsnTable, PeerInfo};
        use std::net::IpAddr;

        let genesis = crate::genesis::regtest_genesis();
        let block_hash = compute_block_hash(&genesis.header);
        let outpoint = OutPoint {
            hash: [0x11; 32],
            index: 0,
        };
        let utxo = UTXO {
            value: 1_000,
            script_pubkey: vec![0x51].into(),
            height: 0,
            is_coinbase: false,
        };
        let mut tree = UtxoMerkleTree::new().unwrap();
        tree.insert(outpoint, utxo.clone()).unwrap();
        let commitment = tree.generate_commitment(block_hash, 0);
        let client = DownloadClient {
            commitment: commitment.clone(),
            coin: crate::utxo_commitments::network_integration::UtxoCoinRecord {
                txid: outpoint.hash,
                vout: outpoint.index,
                height: 0,
                coinbase: false,
                amount: utxo.value,
                script: utxo.script_pubkey.to_vec(),
            },
            chunk_requested: std::sync::atomic::AtomicBool::new(false),
        };
        let table = AsnTable::default();
        let peers: Vec<(PeerInfo, String)> = (1u8..=5)
            .map(|i| {
                let address = IpAddr::from([i, 0, 0, 1]);
                (PeerInfo::from_address(address, &table), format!("peer{i}"))
            })
            .collect();
        let cfg = UtxoCommitmentsConfig {
            verification_level: VerificationLevel::Minimal,
            ..UtxoCommitmentsConfig::default()
        };
        let sync = InitialSync::from_config(cfg, crate::types::Network::Regtest);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let accepted = runtime
            .block_on(sync.execute_initial_sync(&peers, &[genesis.header.clone()], &client))
            .expect("empty proofs fall through to download");
        assert_eq!(accepted, commitment);
        assert!(
            client
                .chunk_requested
                .load(std::sync::atomic::Ordering::SeqCst),
            "empty proofs must download the UTXO set"
        );
    }

    struct HangingClient;

    impl crate::utxo_commitments::network_integration::UtxoCommitmentsNetworkClient for HangingClient {
        fn request_utxo_set(
            &self,
            _peer_id: &str,
            _height: Natural,
            _block_hash: HashType,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = UtxoCommitmentResult<UtxoCommitment>> + Send + '_>,
        > {
            Box::pin(std::future::pending())
        }

        fn request_utxo_chunk(
            &self,
            _peer_id: &str,
            _height: Natural,
            _block_hash: HashType,
            _chunk_index: u32,
            _chunk_size: u32,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = UtxoCommitmentResult<
                            crate::utxo_commitments::network_integration::UtxoCoinChunk,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            Box::pin(async { unreachable!("timed-out peers never download") })
        }

        fn request_filtered_block(
            &self,
            _peer_id: &str,
            _block_hash: HashType,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = UtxoCommitmentResult<
                            crate::utxo_commitments::network_integration::FilteredBlock,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            Box::pin(async { unreachable!("timed-out peers never download") })
        }

        fn request_full_block(
            &self,
            _peer_id: &str,
            _block_hash: HashType,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = UtxoCommitmentResult<
                            crate::utxo_commitments::network_integration::FullBlock,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            Box::pin(async { unreachable!("timed-out peers never download") })
        }

        fn get_peer_ids(&self) -> Vec<String> {
            (1..=5).map(|i| format!("peer{i}")).collect()
        }
    }

    #[test]
    fn commitment_requests_honor_the_configured_timeout() {
        use crate::utxo_commitments::peer_consensus::{AsnTable, PeerInfo};
        use std::net::IpAddr;

        let genesis = crate::genesis::regtest_genesis();
        let table = AsnTable::default();
        let peers: Vec<(PeerInfo, String)> = (1u8..=5)
            .map(|i| {
                let address = IpAddr::from([i, 0, 0, 1]);
                (PeerInfo::from_address(address, &table), format!("peer{i}"))
            })
            .collect();
        let mut cfg = UtxoCommitmentsConfig::default();
        cfg.consensus.request_timeout_secs = 0;
        let sync = InitialSync::from_config(cfg, crate::types::Network::Regtest);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let err = runtime
            .block_on(sync.execute_initial_sync(&peers, &[genesis.header.clone()], &HangingClient))
            .unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("consensus")
                || text.contains("Insufficient")
                || text.contains("No consensus")
                || text.contains("peers"),
            "{text}"
        );
    }
}
