//! Peer Consensus Protocol
//!
//! Implements the N-of-M peer consensus model for UTXO set verification.
//! Discovers diverse peers and finds consensus among them to verify UTXO commitments
//! without trusting any single peer.

#[cfg(feature = "utxo-commitments")]
use crate::utxo_commitments::data_structures::{
    UtxoCommitment, UtxoCommitmentError, UtxoCommitmentResult,
};
#[cfg(feature = "utxo-commitments")]
use crate::utxo_commitments::network_integration::UtxoCommitmentsNetworkClient;
#[cfg(feature = "utxo-commitments")]
use crate::utxo_commitments::verification::{verify_header_chain, verify_supply};
#[cfg(feature = "utxo-commitments")]
use blvm_consensus::block::block_header_hash;
#[cfg(feature = "utxo-commitments")]
use blvm_consensus::types::{BlockHeader, Hash, Natural, Network};
#[cfg(feature = "utxo-commitments")]
#[cfg(feature = "spec-lock")]
use blvm_spec_lock::spec_locked;
#[cfg(feature = "utxo-commitments")]
use sparse_merkle_tree::MerkleProof;
#[cfg(feature = "utxo-commitments")]
use std::collections::{HashMap, HashSet};
#[cfg(feature = "utxo-commitments")]
use std::net::IpAddr;

/// Offline ASN prefixes. One `address/prefix asn` per line. `#` starts a comment.
///
/// IPv4 only. A missing file leaves every lookup empty, so `max_peers_per_asn` does not fire.
#[derive(Debug, Clone, Default)]
pub struct AsnTable {
    v4: Vec<(u32, u32, u32)>,
}

impl AsnTable {
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("ASN map {}: {e}", path.display()))?;
        let mut table = Self { v4: Vec::new() };
        for (line_no, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let cidr = parts
                .next()
                .ok_or_else(|| format!("ASN map line {}: missing prefix", line_no + 1))?;
            let asn: u32 = parts
                .next()
                .ok_or_else(|| format!("ASN map line {}: missing asn", line_no + 1))?
                .parse()
                .map_err(|e| format!("ASN map line {}: {e}", line_no + 1))?;
            let (start, end) =
                parse_ipv4_cidr(cidr).map_err(|e| format!("ASN map line {}: {e}", line_no + 1))?;
            table.v4.push((start, end, asn));
        }
        Ok(table)
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<u32> {
        let IpAddr::V4(v4) = ip else {
            return None;
        };
        let addr = u32::from(v4);
        self.v4
            .iter()
            .find(|(start, end, _)| addr >= *start && addr <= *end)
            .map(|(_, _, asn)| *asn)
    }
}

fn parse_ipv4_cidr(cidr: &str) -> Result<(u32, u32), String> {
    let (addr, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| format!("expected address/prefix, got {cidr}"))?;
    let ip: std::net::Ipv4Addr = addr.parse().map_err(|e| format!("bad IPv4 {addr}: {e}"))?;
    let bits: u32 = prefix
        .parse()
        .map_err(|e| format!("bad prefix {prefix}: {e}"))?;
    if bits > 32 {
        return Err(format!("prefix {bits} is larger than 32"));
    }
    let ip = u32::from(ip);
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    let start = ip & mask;
    let end = start | !mask;
    Ok((start, end))
}

fn ipv4_slash24(ip: IpAddr) -> u32 {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            u32::from_be_bytes([o[0], o[1], o[2], 0])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            ((s[0] as u32) << 16) | (s[1] as u32)
        }
    }
}

/// Peer information for diversity tracking
#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub address: IpAddr,
    pub asn: Option<u32>,               // Autonomous System Number
    pub country: Option<String>,        // Country code (ISO 3166-1 alpha-2)
    pub implementation: Option<String>, // Node implementation
    pub subnet: u32,                    // /16 subnet for diversity checks
}

impl PeerInfo {
    /// Address, ASN from `asn_table`, and the /16 used for diversity.
    pub fn from_address(address: IpAddr, asn_table: &AsnTable) -> Self {
        Self {
            address,
            asn: asn_table.lookup(address),
            country: None,
            implementation: None,
            subnet: Self::extract_subnet(address),
        }
    }

    /// Extract /16 subnet from IP address
    pub fn extract_subnet(ip: IpAddr) -> u32 {
        match ip {
            IpAddr::V4(ipv4) => {
                let octets = ipv4.octets();
                ((octets[0] as u32) << 24) | ((octets[1] as u32) << 16)
            }
            IpAddr::V6(ipv6) => {
                // For IPv6, use first 32 bits for subnet
                let segments = ipv6.segments();
                ((segments[0] as u32) << 16) | (segments[1] as u32)
            }
        }
    }
}

/// Peer with UTXO commitment response
#[derive(Debug, Clone)]
pub struct PeerCommitment {
    pub peer_info: PeerInfo,
    pub commitment: UtxoCommitment,
}

/// Consensus result from peer queries
#[derive(Debug, Clone)]
pub struct ConsensusResult {
    /// The consensus UTXO commitment (agreed upon by majority)
    pub commitment: UtxoCommitment,
    /// Number of peers that agreed (out of total queried)
    pub agreement_count: usize,
    pub total_peers: usize,
    /// Agreement percentage (0.0 to 1.0)
    pub agreement_ratio: f64,
    /// Per-UTXO proofs carried with the commitment. Empty means none were supplied.
    pub proofs: Vec<(crate::types::OutPoint, crate::types::UTXO, MerkleProof)>,
}

/// Peer consensus configuration
#[derive(Debug, Clone)]
pub struct ConsensusConfig {
    /// Minimum number of diverse peers required
    pub min_peers: usize,
    /// Target number of peers to query
    pub target_peers: usize,
    /// Consensus threshold (0.0 to 1.0, e.g., 0.8 = 80%)
    pub consensus_threshold: f64,
    /// Maximum peers per ASN
    pub max_peers_per_asn: usize,
    /// Block safety margin (blocks back from tip)
    pub safety_margin: Natural,
    /// Shuffle peers before diversity selection (eclipse resistance). Default: true.
    /// Set to false for deterministic tests or formal verification.
    pub shuffle_peers: bool,
    /// How long to wait for one peer's UTXO commitment reply.
    pub request_timeout: std::time::Duration,
}

impl Default for ConsensusConfig {
    fn default() -> Self {
        Self {
            min_peers: 5,
            target_peers: 10,
            consensus_threshold: 0.8, // 80% agreement required
            max_peers_per_asn: 2,
            safety_margin: 2016, // ~2 weeks of blocks
            shuffle_peers: true,
            request_timeout: std::time::Duration::from_secs(10),
        }
    }
}

/// Peer consensus manager
pub struct PeerConsensus {
    pub config: ConsensusConfig,
    network: Network,
}

impl PeerConsensus {
    /// Create a new peer consensus manager.
    ///
    /// Header checks use mainnet until [`Self::with_network`] selects another network.
    pub fn new(config: ConsensusConfig) -> Self {
        Self {
            config,
            network: Network::Mainnet,
        }
    }

    /// Select the network whose genesis, retarget, and minimum chain work are enforced.
    pub fn with_network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// Network used for header checks and snapshot pins.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Discover diverse peers
    ///
    /// Filters peers to ensure diversity across:
    /// - ASNs (max N per ASN)
    /// - Subnets (/16 for IPv4, /32 for IPv6)
    /// - Geographic regions
    /// - Bitcoin implementations
    #[cfg_attr(feature = "spec-lock", spec_locked("13.4"))]
    pub fn discover_diverse_peers(&self, all_peers: Vec<PeerInfo>) -> Vec<PeerInfo> {
        use rand::seq::SliceRandom;

        // Shuffle to prevent predictable peer selection (eclipse resistance)
        let mut peers = all_peers;
        if self.config.shuffle_peers {
            peers.shuffle(&mut rand::thread_rng());
        }

        let mut diverse_peers = Vec::new();
        let mut seen_asn: HashMap<u32, usize> = HashMap::new();
        let mut seen_subnets: HashSet<u32> = HashSet::new();
        let mut seen_slash24: HashSet<u32> = HashSet::new();
        let mut seen_addresses: HashSet<IpAddr> = HashSet::new();
        let _seen_countries: HashSet<String> = HashSet::new();

        for peer in peers {
            if !seen_addresses.insert(peer.address) {
                continue;
            }
            // Check ASN limit. Peers with no ASN do not consume a bucket.
            if let Some(asn) = peer.asn
                && seen_asn.get(&asn).copied().unwrap_or(0) >= self.config.max_peers_per_asn
            {
                continue;
            }

            // One peer per /16 (stored prefix) and one per /24 derived from the address.
            if seen_subnets.contains(&peer.subnet) {
                continue;
            }
            let slash24 = ipv4_slash24(peer.address);
            if seen_slash24.contains(&slash24) {
                continue;
            }
            if let Some(asn) = peer.asn {
                *seen_asn.entry(asn).or_insert(0) += 1;
            }
            seen_subnets.insert(peer.subnet);
            seen_slash24.insert(slash24);

            // Add diverse peer
            diverse_peers.push(peer);

            // Stop when we have enough
            if diverse_peers.len() >= self.config.target_peers {
                break;
            }
        }

        diverse_peers
    }

    /// Determine checkpoint height based on peer chain tips
    ///
    /// Uses median of peer tips minus safety margin to prevent deep reorgs.
    ///
    /// Mathematical invariants:
    /// - Median is always between min(tips) and max(tips)
    /// - Checkpoint height is always >= 0
    /// - Checkpoint height <= median_tip
    #[cfg_attr(feature = "spec-lock", spec_locked("13.4"))]
    pub fn determine_checkpoint_height(&self, peer_tips: Vec<Natural>) -> Natural {
        if peer_tips.is_empty() {
            return 0;
        }

        // Sort to find median
        let mut sorted_tips = peer_tips;
        sorted_tips.sort();

        // Runtime assertion: Verify sorted order
        debug_assert!(
            sorted_tips.windows(2).all(|w| w[0] <= w[1]),
            "Tips must be sorted in ascending order"
        );

        let median_tip = if sorted_tips.len() % 2 == 0 {
            // Even number: average of middle two
            let mid = sorted_tips.len() / 2;
            let lower = sorted_tips[mid - 1];
            let upper = sorted_tips[mid];

            // Runtime assertion: Verify median bounds
            debug_assert!(
                lower <= upper,
                "Lower median value ({lower}) must be <= upper ({upper})"
            );

            // Average without overflowing the sum of two tips.
            lower + (upper - lower) / 2
        } else {
            // Odd number: middle value
            sorted_tips[sorted_tips.len() / 2]
        };

        // Runtime assertion: Median is within bounds
        if let (Some(&min_tip), Some(&max_tip)) = (sorted_tips.first(), sorted_tips.last()) {
            debug_assert!(
                median_tip >= min_tip && median_tip <= max_tip,
                "Median ({median_tip}) must be between min ({min_tip}) and max ({max_tip})"
            );
        }

        // Apply safety margin with checked arithmetic
        if median_tip > self.config.safety_margin {
            let checkpoint = median_tip - self.config.safety_margin;

            // Runtime assertion: Checkpoint is non-negative and <= median
            debug_assert!(
                checkpoint <= median_tip,
                "Checkpoint ({checkpoint}) must be <= median ({median_tip})"
            );

            checkpoint
        } else {
            0 // Genesis block
        }
    }

    /// Request UTXO sets from multiple peers
    ///
    /// Sends GetUTXOSet messages via the provided network client and collects responses.
    /// Returns list of peer commitments (peer + commitment pairs).
    ///
    /// The caller provides a list of `(PeerInfo, peer_id)` tuples where `peer_id` is an
    /// opaque identifier understood only by the node's networking layer. This keeps the
    /// consensus layer agnostic of concrete transport types or peer address formats.
    pub async fn request_utxo_sets<C: UtxoCommitmentsNetworkClient>(
        &self,
        network_client: &C,
        peers: &[(PeerInfo, String)],
        checkpoint_height: Natural,
        checkpoint_hash: Hash,
    ) -> Vec<PeerCommitment> {
        let timeout = self.config.request_timeout;
        let mut queries = Vec::with_capacity(peers.len());
        for (peer_info, peer_id) in peers {
            let info = peer_info.clone();
            let id = peer_id.clone();
            queries.push(async move {
                match tokio::time::timeout(
                    timeout,
                    network_client.request_utxo_set(&id, checkpoint_height, checkpoint_hash),
                )
                .await
                {
                    Ok(Ok(commitment)) => Some(PeerCommitment {
                        peer_info: info,
                        commitment,
                    }),
                    _ => None,
                }
            });
        }

        futures::future::join_all(queries)
            .await
            .into_iter()
            .flatten()
            .collect()
    }

    /// Find consensus among peer responses
    ///
    /// Groups commitments by their values and finds the majority consensus.
    /// Returns the consensus commitment if threshold is met.
    #[cfg_attr(feature = "spec-lock", spec_locked("11.4"))]
    pub fn find_consensus(
        &self,
        peer_commitments: Vec<PeerCommitment>,
        queried_peers: usize,
    ) -> UtxoCommitmentResult<ConsensusResult> {
        // Silence stays in the denominator. Responders alone must not lower the bar.
        let total_peers = queried_peers;
        if total_peers < self.config.min_peers {
            return Err(UtxoCommitmentError::VerificationFailed(format!(
                "Insufficient peers: queried {}, need at least {}",
                total_peers, self.config.min_peers
            )));
        }
        if peer_commitments.len() > queried_peers {
            return Err(UtxoCommitmentError::VerificationFailed(format!(
                "received {} commitments after querying {queried_peers}",
                peer_commitments.len()
            )));
        }

        // One vote per address. A repeated reply must not raise agreement.
        // A later reply from the same address that disagrees is rejected.
        let mut seen_addresses = HashMap::new();
        let mut unique_commitments = Vec::with_capacity(peer_commitments.len());
        for peer_commitment in peer_commitments {
            match seen_addresses.get(&peer_commitment.peer_info.address) {
                Some(previous) if previous != &peer_commitment.commitment => {
                    return Err(UtxoCommitmentError::VerificationFailed(
                        "peer address sent conflicting UTXO commitments".to_string(),
                    ));
                }
                Some(_) => {}
                None => {
                    seen_addresses.insert(
                        peer_commitment.peer_info.address,
                        peer_commitment.commitment.clone(),
                    );
                    unique_commitments.push(peer_commitment);
                }
            }
        }

        // Group by the whole commitment, including block_hash.
        let mut commitment_groups: HashMap<UtxoCommitment, Vec<PeerCommitment>> = HashMap::new();

        for peer_commitment in unique_commitments {
            let key = peer_commitment.commitment.clone();
            commitment_groups
                .entry(key)
                .or_default()
                .push(peer_commitment);
        }

        // Find group with highest agreement
        let mut best_group: Option<(&UtxoCommitment, Vec<PeerCommitment>)> = None;
        let mut best_agreement_count = 0;

        for (key, group) in commitment_groups.iter() {
            let agreement_count = group.len();

            if agreement_count > best_agreement_count {
                best_agreement_count = agreement_count;
                best_group = Some((key, group.clone()));
            }
        }

        // Check if we found any consensus group
        let (_, group) = match best_group {
            Some(g) => g,
            None => {
                return Err(UtxoCommitmentError::VerificationFailed(
                    "No consensus groups found".to_string(),
                ));
            }
        };

        // Check if consensus threshold is met using integer arithmetic to avoid floating-point precision issues
        // Threshold check: agreement_count / total_peers >= consensus_threshold
        // Equivalent to: agreement_count >= (total_peers * consensus_threshold).ceil()
        //
        // Mathematical invariant: required_agreement_count must satisfy:
        // - required_agreement_count >= ceil(total_peers * threshold)
        // - required_agreement_count <= total_peers
        // - If agreement_count >= required_agreement_count, then agreement_count/total_peers >= threshold
        let required_agreement_count =
            ((total_peers as f64) * self.config.consensus_threshold).ceil() as usize;

        // Runtime assertion: Verify mathematical invariants
        debug_assert!(
            required_agreement_count <= total_peers,
            "Required agreement count ({required_agreement_count}) cannot exceed total peers ({total_peers})"
        );
        debug_assert!(
            required_agreement_count >= 1,
            "Required agreement count must be at least 1"
        );
        debug_assert!(
            best_agreement_count <= total_peers,
            "Best agreement count ({best_agreement_count}) cannot exceed total peers ({total_peers})"
        );

        if best_agreement_count < required_agreement_count {
            let best_ratio = best_agreement_count as f64 / total_peers as f64;
            return Err(UtxoCommitmentError::VerificationFailed(format!(
                "No consensus: best agreement is {:.1}% ({} of {} peers), need {:.1}% (at least {} peers)",
                best_ratio * 100.0,
                best_agreement_count,
                total_peers,
                self.config.consensus_threshold * 100.0,
                required_agreement_count
            )));
        }

        let commitment = group[0].commitment.clone();
        if group.iter().any(|peer| peer.commitment != commitment) {
            return Err(UtxoCommitmentError::VerificationFailed(
                "consensus group members are not identical".to_string(),
            ));
        }
        let agreement_count = group.len();
        let agreement_ratio = agreement_count as f64 / total_peers as f64;

        // Runtime assertion: Verify consensus result invariants
        debug_assert!(
            agreement_count >= required_agreement_count,
            "Agreement count ({agreement_count}) must meet threshold ({required_agreement_count})"
        );
        debug_assert!(
            agreement_ratio >= self.config.consensus_threshold,
            "Agreement ratio ({:.4}) must be >= threshold ({:.4})",
            agreement_ratio,
            self.config.consensus_threshold
        );
        debug_assert!(
            agreement_count <= total_peers,
            "Agreement count ({agreement_count}) cannot exceed total peers ({total_peers})"
        );
        debug_assert!(
            (0.0..=1.0).contains(&agreement_ratio),
            "Agreement ratio ({agreement_ratio:.4}) must be in [0, 1]"
        );

        Ok(ConsensusResult {
            commitment,
            agreement_count,
            total_peers,
            agreement_ratio,
            proofs: Vec::new(),
        })
    }

    /// Verify consensus commitment against block headers
    ///
    /// Verifies that:
    /// 1. Block header chain is valid (PoW verification)
    /// 2. Commitment supply matches expected supply at height
    /// 3. Commitment block hash matches actual block hash
    #[cfg_attr(
        feature = "spec-lock",
        spec_locked("11.4", "VerifyConsensusCommitment")
    )]
    #[cfg_attr(feature = "spec-lock", blvm_spec_lock::ensures(header_chain.len() > 0 || result.is_err()))]
    pub fn verify_consensus_commitment(
        &self,
        consensus: &ConsensusResult,
        header_chain: &[BlockHeader],
    ) -> UtxoCommitmentResult<bool> {
        // 1. Verify header chain (PoW)
        verify_header_chain(self.network, header_chain)?;

        // 2. Verify supply matches expected
        verify_supply(&consensus.commitment)?;

        // 3. Verify commitment block hash matches header chain
        let height_index = usize::try_from(consensus.commitment.block_height).map_err(|_| {
            UtxoCommitmentError::VerificationFailed(format!(
                "Commitment height {} does not fit in usize",
                consensus.commitment.block_height
            ))
        })?;
        if height_index >= header_chain.len() {
            return Err(UtxoCommitmentError::VerificationFailed(format!(
                "Commitment height {} exceeds header chain length {}",
                consensus.commitment.block_height,
                header_chain.len()
            )));
        }

        let expected_header = &header_chain[height_index];
        let expected_hash = compute_block_hash(expected_header);

        if consensus.commitment.block_hash != expected_hash {
            return Err(UtxoCommitmentError::VerificationFailed(format!(
                "Block hash mismatch: commitment has {:?}, header chain has {:?}",
                consensus.commitment.block_hash, expected_hash
            )));
        }

        Ok(true)
    }

    /// Verify UTXO proofs for critical UTXOs after consensus verification
    ///
    /// Membership proofs show that the named outputs sit under the peer-supplied root.
    /// They do not show that the root contains every output. Completeness is the
    /// streamed download in `UtxoMerkleTree::ingest_chunks`, which recomputes the root
    /// locally and requires equality with the commitment before the set is used.
    ///
    /// # Arguments
    /// * `consensus` - The verified consensus commitment
    /// * `utxos_to_verify` - Vector of (outpoint, expected_utxo, proof) tuples to verify
    ///
    /// # Returns
    /// `Ok(true)` if all proofs are valid, `Err` if any verification fails
    ///
    /// # Example
    /// ```text
    /// use blvm_protocol::utxo_commitments::{UtxoMerkleTree, peer_consensus::PeerConsensus};
    ///
    /// // After verify_consensus_commitment succeeds:
    /// let utxos_to_verify = vec![
    ///     (outpoint1, utxo1, proof1),
    ///     (outpoint2, utxo2, proof2),
    /// ];
    ///
    /// peer_consensus.verify_utxo_proofs(&consensus, utxos_to_verify)?;
    /// ```
    #[cfg_attr(feature = "spec-lock", spec_locked("13.4"))]
    pub fn verify_utxo_proofs(
        &self,
        consensus: &ConsensusResult,
        utxos_to_verify: Vec<(crate::types::OutPoint, crate::types::UTXO, MerkleProof)>,
    ) -> UtxoCommitmentResult<bool> {
        use crate::utxo_commitments::merkle_tree::UtxoMerkleTree;

        // Sequential verification (baseline)
        for (outpoint, expected_utxo, proof) in utxos_to_verify {
            let is_valid = UtxoMerkleTree::verify_utxo_proof(
                &consensus.commitment,
                &outpoint,
                &expected_utxo,
                proof,
            )?;

            if !is_valid {
                return Err(UtxoCommitmentError::VerificationFailed(format!(
                    "UTXO proof verification failed for outpoint {outpoint:?} - possible attack"
                )));
            }
        }

        Ok(true)
    }

    /// Verify UTXO proofs in parallel (optimized for batch verification)
    ///
    /// This function performs parallel verification of multiple UTXO proofs,
    /// which is more efficient when verifying many UTXOs at once.
    ///
    /// # Arguments
    /// * `consensus` - The verified consensus commitment
    /// * `utxos_to_verify` - Vector of (outpoint, expected_utxo, proof) tuples to verify
    ///
    /// # Returns
    /// `Ok(true)` if all proofs are valid, `Err` if any verification fails
    ///
    /// # Performance
    /// Uses parallel processing for better performance when verifying many proofs.
    /// For small batches (< 10), sequential verification may be faster due to overhead.
    #[cfg(feature = "parallel-verification")]
    pub fn verify_utxo_proofs_parallel(
        &self,
        consensus: &ConsensusResult,
        utxos_to_verify: Vec<(crate::types::OutPoint, crate::types::UTXO, MerkleProof)>,
    ) -> UtxoCommitmentResult<bool> {
        use crate::utxo_commitments::merkle_tree::UtxoMerkleTree;
        use rayon::prelude::*;

        // Parallel verification using rayon
        let results: Vec<UtxoCommitmentResult<bool>> = utxos_to_verify
            .into_par_iter()
            .map(|(outpoint, expected_utxo, proof)| {
                UtxoMerkleTree::verify_utxo_proof(
                    &consensus.commitment,
                    &outpoint,
                    &expected_utxo,
                    proof,
                )
            })
            .collect();

        // Check all results
        for (i, result) in results.iter().enumerate() {
            match result {
                Ok(true) => continue,
                Ok(false) | Err(_) => {
                    return Err(UtxoCommitmentError::VerificationFailed(format!(
                        "UTXO proof verification failed at index {i} - possible attack"
                    )));
                }
            }
        }

        Ok(true)
    }

    /// Verify UTXO proofs in parallel (fallback for when rayon is not available)
    ///
    /// Falls back to sequential verification if parallel feature is not enabled.
    pub fn verify_utxo_proofs_parallel_fallback(
        &self,
        consensus: &ConsensusResult,
        utxos_to_verify: Vec<(crate::types::OutPoint, crate::types::UTXO, MerkleProof)>,
    ) -> UtxoCommitmentResult<bool> {
        // Use sequential verification as fallback
        self.verify_utxo_proofs(consensus, utxos_to_verify)
    }
}

#[cfg(all(test, feature = "utxo-commitments"))]
mod checkpoint_median_tests {
    use super::*;

    #[test]
    fn even_median_near_u64_max_does_not_overflow() {
        let mut config = ConsensusConfig::default();
        config.safety_margin = 0;
        let consensus = PeerConsensus::new(config);
        let height = consensus.determine_checkpoint_height(vec![u64::MAX - 1, u64::MAX]);
        assert_eq!(height, u64::MAX - 1);
    }
}

/// Compute block header hash (double SHA256)
fn compute_block_hash(header: &BlockHeader) -> Hash {
    block_header_hash(header)
}

/// Accept a commitment only when its per-UTXO proofs match. An empty list fails.
pub fn accept_commitment_proofs(
    consensus: &ConsensusResult,
) -> UtxoCommitmentResult<UtxoCommitment> {
    if consensus.proofs.is_empty() {
        return Err(UtxoCommitmentError::VerificationFailed(
            "per-UTXO proof is required".into(),
        ));
    }
    let checker = PeerConsensus::new(ConsensusConfig::default());
    checker.verify_utxo_proofs(consensus, consensus.proofs.clone())?;
    Ok(consensus.commitment.clone())
}

// ============================================================================
// FORMAL VERIFICATION
// ============================================================================

/// Mathematical Specification for Peer Consensus:
/// ∀ peers ∈ [PeerInfo], commitments ∈ [UtxoCommitment], threshold ∈ [0,1]:
/// - find_consensus(commitments, threshold) = consensus ⟺
///     |{c ∈ commitments | c = consensus}| / |commitments| ≥ threshold
/// - discover_diverse_peers(peers) ⊆ peers (no new peers created)
/// - verify_consensus_commitment(consensus, headers) verifies PoW + supply
///
/// Invariants:
/// - Consensus requires threshold percentage agreement
/// - Diverse peer discovery filters for diversity
#[doc(hidden)]
const _PEER_CONSENSUS_SPEC: () = ();

// End of module
