# UTXO commitment threat model

This note says what each check can defend, and what the startup path runs. Peer attestation is agreement among queried peers. It is not a proof of the UTXO set.

The startup task runs only when `NodeConfig.utxo_commitments` is set. Omitting that section does not start commitment sync. Normal IBD still starts from `Node::start_components`.

## What each check defends

### Proof of work

`verify_header_chain` checks the header chain for the configured network:

- header 0 is that network's genesis block
- each header's 80-byte hash meets its claimed proof of work
- each header links to the previous header's 80-byte hash
- claimed bits match `next_required_bits` when that function returns a value
- the expanded target is within the network proof-of-work limit
- accumulated chain work meets the network minimum copied from Bitcoin Core `chainparams.cpp`

`execute_initial_sync` calls this through `verify_consensus_commitment` before it downloads coins. A chain mined at regtest difficulty fails these checks on mainnet. Proof of work does not say the UTXO set is complete or correctly summed.

### Downloaded set

After peers agree, `download_matching_set` requests `getutxochunk` until `chunk_count`. Coins must arrive in txid then vout order. `SnapshotChecker` recomputes the sparse Merkle root, the coin count, and `hash_serialized_3`, then `require_recomputed_commitment` and `verify_exact_supply` must match the agreed commitment. A membership proof does not prove the set is complete.

The request height is the header-chain tip. A peer serves its live UTXO set only when the request height and the 80-byte header hash are that peer's chain tip. It can also serve coins it stored for an accepted snapshot at that snapshot's height and block hash. `safety_margin` is not applied to this height. Neither side keeps the UTXO set from 2016 blocks earlier.

Each chunk request asks for 1024 coins. The receiver drops the chunk after the checker inserts it. The sparse tree keeps one hashed leaf per coin, so the check is not bounded to one chunk of memory. The node stores a peer's coins in `utxo_commitment_snapshot` and folds the same bytes into a MuHash. The next peer starts by clearing that tree, and the MuHash is replaced only after the clear returns. A clear that fails aborts that download and leaves the MuHash unchanged. If every peer fails, the capture is cancelled and the sink is dropped. A coin that cannot be stored fails that download.

`hash_serialized_3` sorts by txid then vout and hashes the Core `TxOutSer` layout. It has not been checked against a live `gettxoutsetinfo` result.

The `utxo-proof-verification` feature is a separate path. When that feature is enabled and the consensus result carries per-UTXO proofs, `execute_initial_sync` checks those proofs with `accept_commitment_proofs`. An empty proof list falls through to the full-set download. `accept_commitment_proofs` still rejects an empty list when it is called directly. The default build leaves that feature off.

### Pinned hash

`accept_snapshot_hash` compares the recomputed `hash_serialized_3` with the mainnet assumeutxo rows copied from Bitcoin Core `chainparams.cpp` at heights 840000, 880000, 910000, and 935000. A mismatch fails for every policy, including Minimal. At a pinned height the commitment block hash must also match the pin.

At any other height, Minimal (`AnchorPolicy::PeerAttestationOnly`) may accept peer agreement. Standard and Paranoid (`AnchorPolicy::RequirePin`) reject that height. `SnapshotChecker::finish` applies that mapping before the commitment is returned.

### Peer attestation

`find_consensus` groups whole commitments, including block hash. Every member of a group must be identical. The agreement threshold uses the number of peers queried, so a silent peer stays in the denominator. Requests run concurrently and time out.

Diversity limits apply when peers are built from addresses: at most `max_peers_per_asn` from the optional offline ASN file, and at most that many peers in one IPv4 /16 or /24. Country and implementation diversity are not enforced.

This is a count of matching replies. Silence, collusion, or a missing ASN file changes who is counted. It does not prove the set.

### Supply

`verify_supply` rejects a total above `blvm_consensus::economic::total_supply` at that height. Exact equality is `verify_exact_supply` against the total this node computed from the coins it inserted. A mainnet `total_amount` from a Core node was not available. The test at height 840000 checks the schedule ceiling. It does not claim a measured supply.

### Background validation

Hybrid, and Paranoid verification, arm a replay target at the snapshot height. The engine MuHash fold finalizes when `folded_through` equals that height and compares the digest with the MuHash accumulated during download. Equal MuHash means the same coins. A second Merkle root of the replayed set is not built on that path. The same root is passed on both sides of `compare_snapshot_with_replay`, so a root match is not an independent check.

A match or a mismatch clears the snapshot overlay and the snapshot tree. `gettxout` then reads chainstate. A mismatch also clears `UTXO_COMMITMENT_SERVING` and logs. A match leaves that flag set. The flag means the snapshot overlay may be used. It does not fail every RPC.

If the engine validation tip is already past the snapshot when the snapshot is accepted, or a later fold moves past that height without landing on it, the overlay is cleared and the snapshot is not served. There is no saved MuHash for a height the folder already passed.

`SyncMode::Genesis` makes the commitment task return without requesting a peer set. It does not start IBD. IBD is the existing component startup.

`SyncMode::PeerConsensus` with a verification level other than Paranoid does not arm the replay target. The overlay stays until a tip mismatch or a process restart. Standard and the config default are Hybrid, so the default arms the replay.

### Tip cross-check

After a commitment is accepted, the overlay stays off until one connected TCP peer returns `getutxotip` for that snapshot and `tip_cross_check_matches` succeeds. Total silence, including an empty peer list, leaves the overlay off. The node retries after 10 minutes. One returned commitment that fails the check clears the overlay, the snapshot tree, and `UTXO_COMMITMENT_SERVING`.

After the overlay is on, the node repeats that ask, and also asks for tip minus 6 when a stored commitment exists at that header and that header is not the snapshot already checked. A timeout then stays silence. A mismatch still clears the overlay, the tree, and the serving flag.

The live UTXO set is the chain tip. This node cannot rebuild the set at an arbitrary earlier height. A cleared snapshot is not answered as an empty chunk. Chunk requests for that height fall through to the chain tip, which refuses a height that is not the tip.

### What `gettxout` serves

`gettxout` reads `utxo_commitment_snapshot` only when the overlay is on, serving is allowed, the chain tip height is the snapshot height, and the 80-byte header hash is the snapshot block hash. A mempool spend of that outpoint returns null before the snapshot is read. Confirmations use the same count as chainstate: zero when the coin height is above the tip, otherwise tip height minus coin height plus one. When the tip has moved, `gettxout` does not read that tree. Other RPC methods do not read it. Consensus prevout reads do not read it.

## Sync mode

| Mode | Proof of work | Pinned hash | Peer attestation | Background validation |
| --- | --- | --- | --- | --- |
| PeerConsensus | Header checks inside `verify_consensus_commitment` | Required at Standard and Paranoid. Minimal may accept an unpinned height after the download matches | Required before the download | Not armed unless verification is Paranoid |
| Hybrid (config default) | Same header checks | Same pin rule | Same peer count, then the download must match | Replay target armed. Overlay served until the fold compares, the fold has already passed the height, or a tip check disagrees |
| Genesis | The normal IBD path, outside this task | Not used | Refused | Not started by this task |

`InitialSync::new`, `with_filter`, `with_spam_filter`, and `UtxoCommitmentsConfig` select Hybrid.

## Verification level

| Level | Proof of work | Pinned hash | Peer attestation | Background validation |
| --- | --- | --- | --- | --- |
| Minimal | Header checks still apply | A pinned height must match. An unpinned height may be accepted after the download matches the commitment | Enough for an unpinned height | Armed only when the sync mode is Hybrid |
| Standard (config default) | Header checks apply | An unpinned height is rejected | Not sufficient by itself at an unpinned height | Armed when the sync mode is Hybrid |
| Paranoid | Same as Standard | Same as Standard | Same as Standard | Replay target armed even if the sync mode is PeerConsensus |

## What this build does not claim

- Peer agreement is not a proof that the UTXO set is the network's set.
- `hash_serialized_3` is not known to match Core's coin-database cursor on a real set.
- No measured mainnet `total_amount` is checked. The supply test is the subsidy ceiling.
- Tip minus 6 is checked when a stored commitment exists at that header. It is not a historical UTXO rebuild. The served snapshot is checked at its own height while the overlay is on.
- A node whose engine validation is already past the snapshot does not compare MuHash. It does not serve that snapshot.
- Genesis mode does not start IBD.
- Enabling `utxo-proof-verification` checks per-UTXO proofs only when the consensus result includes them. An empty proof list still downloads the full set.
