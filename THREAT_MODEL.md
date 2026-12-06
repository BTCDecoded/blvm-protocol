# UTXO commitment threat model

This note says what each check can defend, and what the current startup path actually runs. Peer attestation is agreement among queried peers. It is not a proof of the UTXO set.

The startup task runs only when `NodeConfig.utxo_commitments` is set. Omitting that section does not start commitment sync.

## What each check defends

### Proof of work

`verify_header_chain` checks the header chain for the configured network:

- header 0 is that network's genesis block
- each header's 80-byte hash meets its claimed proof of work
- each header links to the previous header's 80-byte hash
- claimed bits match `next_required_bits` when that function returns a value
- the expanded target is within the network proof-of-work limit
- accumulated chain work meets the network minimum copied from Bitcoin Core `chainparams.cpp`

A chain mined at regtest difficulty fails these checks on mainnet. Proof of work does not say the UTXO set is complete or correctly summed.

### Pinned hash

`accept_snapshot_hash` compares a caller-supplied `hash_serialized_3` with the mainnet assumeutxo rows copied from Bitcoin Core `chainparams.cpp` at heights 840000, 880000, 910000, and 935000. A mismatch fails for every policy, including Minimal.

At any other height, Minimal (`AnchorPolicy::PeerAttestationOnly`) may accept peer agreement. Standard and Paranoid (`AnchorPolicy::RequirePin`) reject that height.

`hash_serialized_3` sorts coins by txid then vout and hashes the Core `TxOutSer` layout. It has not been checked against a live `gettxoutsetinfo` result. The pin check is not called from `execute_initial_sync` or from node startup, so a running node does not yet enforce it.

### Peer attestation

`find_consensus` groups whole commitments, including block hash. Every member of a group must be identical. The agreement threshold uses the number of peers queried, so a silent peer stays in the denominator. Requests run concurrently and time out.

Diversity limits apply when peers are built from addresses: at most `max_peers_per_asn` from the optional offline ASN file, and at most that many peers in one IPv4 /16 or /24.

This is a count of matching replies. Silence, collusion, or a missing ASN file changes who is counted. It does not prove the set.

### Background validation and tip cross-check

`compare_snapshot_with_replay` compares caller-supplied MuHash and Merkle root bytes. A mismatch logs and clears `UTXO_COMMITMENT_SERVING`. `note_tip_cross_check_mismatch` clears the same flag when `tip_cross_check_matches` is false for one peer at the same height and block hash.

The commitment startup task does not start the IBD replay, does not call either function, and does not schedule `getutxotip`. The wire handler logs that a tip-check message is not answered. Wallet and RPC paths do not yet read the serving flag.

`SyncMode::Genesis` makes `execute_initial_sync` refuse a peer commitment. It does not itself start IBD.

## Sync mode

| Mode | Proof of work | Pinned hash | Peer attestation | Background validation |
| --- | --- | --- | --- | --- |
| PeerConsensus | Header checks when the caller passes a chain into `verify_header_chain` | Not required by this mode | Required to accept a commitment | Not part of this mode |
| Hybrid (config default) | Same header checks | Required when the caller uses Standard or Paranoid and calls `accept_snapshot_hash` | Same peer count as PeerConsensus on the current `execute_initial_sync` path | The serving flag exists. Replay is not started. |
| Genesis | The normal IBD path, outside this function | Not used | Refused. `execute_initial_sync` returns an error | Not started here |

`InitialSync::from_config` keeps the configured mode. `InitialSync::new` still selects PeerConsensus and Standard.

## Verification level

| Level | Proof of work | Pinned hash | Peer attestation | Background validation |
| --- | --- | --- | --- | --- |
| Minimal | Header checks still apply when invoked | A pinned height must match. An unpinned height may be accepted on peer agreement alone | Enough to accept an unpinned height | Not implied by this level |
| Standard (config default) | Header checks when invoked | `accept_snapshot_hash` rejects an unpinned height | Not sufficient by itself at an unpinned height | Not implied by this level |
| Paranoid | Same as Standard | Same as Standard | Same as Standard | The level name expects a genesis replay. This build does not start one from the commitment task |

Supply checks are separate from these levels. `verify_supply` rejects a total above the subsidy schedule. Exact equality is only `verify_exact_supply` against a total this node computed. A mainnet `total_amount` from a Core node was not available, so that fixture test is ignored.

A self-consistent fake set with a fake root fails `require_recomputed_commitment`, because the root is recomputed from the coins. That check runs only when the caller ingests the set. Startup still returns the peer commitment without that ingest.

## What this build does not claim

- Peer agreement is not a proof that the UTXO set is the network's set.
- A release pin is not enforced on the live sync path yet.
- `hash_serialized_3` is not known to match Core's coin-database cursor on a real set.
- Background validation does not yet replay from genesis, and a tip mismatch is not yet requested on a timer.
- Clearing the serving flag does not yet stop wallet or RPC responses.
