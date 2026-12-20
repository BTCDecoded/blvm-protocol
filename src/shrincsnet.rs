//! SHRINCSnet, the custom signet named by R1 `52785a92`.
//!
//! It is a signet challenge, not a new chain type. Default signet, mainnet,
//! testnet, and regtest do not use these constants.

use sha2::{Digest, Sha256};

/// R1 `SHRINCSNET_SIGNET_CHALLENGE` (`src/kernel/chainparams.h`).
/// 1-of-1: `OP_1 PUSH_33 <compressed key> OP_CHECKSIG`.
pub const CHALLENGE_HEX: &str =
    "512103e315631984f5d5cbe7e95fe0cf05e9807e90a951c63fa4c01935e59286fb612551ae";

pub const CHALLENGE: [u8; 37] = blvm_consensus::signet::SHRINCSNET_CHALLENGE;

/// First 4 bytes of SHA256d(compact-size || challenge). Confirmed by a version
/// handshake with `shrincsnet.com:38333` on 2026-12-18. R3 documents the same bytes.
pub const MESSAGE_START: [u8; 4] = [0x2d, 0xae, 0x4e, 0x98];

/// R1 signet `nDefaultPort`. The same port as public signet.
pub const DEFAULT_PORT: u16 = 38333;

/// Public peer from R1's running network and R3's operator notes.
pub const PEER: &str = "shrincsnet.com:38333";

/// R1 `signetblocktime`. The two-week retarget stays 1,209,600 seconds, so the
/// period is 8,064 blocks. `blvm_consensus::signet::signet_target_spacing` applies
/// this only when the signet challenge is [`CHALLENGE`].
pub const BLOCK_INTERVAL_SECS: u64 = blvm_consensus::signet::SHRINCSNET_POW_SPACING;

/// R1 `SHRINCSNET_HASHCOVER_HEIGHT`. Hashcover (`OP_CHECKSHRINCS*` and leaf `0xc0`).
pub const HASHCOVER_ACTIVATION_HEIGHT: u64 = 1850;

/// R1 `testactivationheight=p2mr@1`. Delving leaves `0xc2` and `0xc4`.
/// Applied when the `p2mr-delving` feature is on and the signet challenge is
/// [`CHALLENGE`]. Default signet stays off.
pub const DELVING_P2MR_ACTIVATION_HEIGHT: u64 = 1;

/// BIP 325 message start, matching Bitcoin Core `GetSignetMessageStart`:
/// the first four bytes of SHA256d of the challenge serialized as a vector.
pub fn message_start(challenge: &[u8]) -> [u8; 4] {
    let mut payload = Vec::with_capacity(challenge.len() + 9);
    write_compact_size(&mut payload, challenge.len() as u64);
    payload.extend_from_slice(challenge);
    let once = Sha256::digest(&payload);
    let twice = Sha256::digest(once);
    let mut out = [0u8; 4];
    out.copy_from_slice(&twice[..4]);
    out
}

fn write_compact_size(out: &mut Vec<u8>, n: u64) {
    if n < 253 {
        out.push(n as u8);
    } else if n <= u64::from(u16::MAX) {
        out.push(253);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= u64::from(u32::MAX) {
        out.push(254);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(255);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R2 `kernel/signet.h` `SIGNET_DEFAULT_CHALLENGE`. Its message start is the
    /// public signet magic already hardcoded for `NetworkParameters::signet`.
    const DEFAULT_SIGNET_CHALLENGE: &str = "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae";

    #[test]
    fn default_signet_message_start_is_unchanged() {
        let script = hex::decode(DEFAULT_SIGNET_CHALLENGE).unwrap();
        assert_eq!(message_start(&script), [0x0a, 0x03, 0xcf, 0x40]);
    }

    #[test]
    fn shrincsnet_message_start_matches_the_live_peer() {
        assert_eq!(CHALLENGE_HEX.len(), 74);
        assert_eq!(hex::encode(CHALLENGE), CHALLENGE_HEX);
        assert_eq!(message_start(&CHALLENGE), MESSAGE_START);
        assert_eq!(MESSAGE_START, [0x2d, 0xae, 0x4e, 0x98]);
    }

    #[test]
    fn custom_challenge_replaces_signet_magic_only() {
        use crate::{BitcoinProtocolEngine, ProtocolVersion};
        let signet = BitcoinProtocolEngine::new(ProtocolVersion::Signet)
            .unwrap()
            .with_signet_challenge(Some(CHALLENGE.to_vec()));
        assert_eq!(signet.get_network_params().magic_bytes, MESSAGE_START);
        let plain = BitcoinProtocolEngine::new(ProtocolVersion::Signet).unwrap();
        assert_eq!(
            plain.get_network_params().magic_bytes,
            [0x0a, 0x03, 0xcf, 0x40]
        );
        let mainnet = BitcoinProtocolEngine::new(ProtocolVersion::BitcoinV1)
            .unwrap()
            .with_signet_challenge(Some(CHALLENGE.to_vec()));
        assert_eq!(
            mainnet.get_network_params().magic_bytes,
            [0xf9, 0xbe, 0xb4, 0xd9]
        );
    }

    #[test]
    fn activation_heights_match_r1() {
        assert_eq!(HASHCOVER_ACTIVATION_HEIGHT, 1850);
        assert_eq!(DELVING_P2MR_ACTIVATION_HEIGHT, 1);
        assert_eq!(BLOCK_INTERVAL_SECS, 150);
        assert_eq!(DEFAULT_PORT, 38333);
    }

    #[test]
    fn clearing_signet_challenge_restores_public_signet_magic() {
        use crate::{BitcoinProtocolEngine, ProtocolVersion};
        let engine = BitcoinProtocolEngine::new(ProtocolVersion::Signet)
            .unwrap()
            .with_signet_challenge(Some(CHALLENGE.to_vec()))
            .with_signet_challenge(None);
        assert_eq!(
            engine.get_network_params().magic_bytes,
            [0x0a, 0x03, 0xcf, 0x40]
        );
        assert!(engine.get_network_params().signet_challenge.is_none());
    }

    #[cfg(feature = "p2mr-delving")]
    #[test]
    fn shrincsnet_challenge_activates_delving_p2mr_from_height_1() {
        use crate::activation::IsForkActive;
        use crate::{BitcoinProtocolEngine, ProtocolVersion};
        use blvm_consensus::types::{Network, TimeContext};

        let engine = BitcoinProtocolEngine::new(ProtocolVersion::Signet)
            .unwrap()
            .with_signet_challenge(Some(CHALLENGE.to_vec()));
        let ctx = engine.connect_block_validation_context(None::<&[crate::BlockHeader]>, 0);
        assert!(!ctx.is_p2mr_delving_active(0));
        assert!(ctx.is_p2mr_delving_active(1));

        let timed = engine.apply_engine_activation_overrides(
            crate::block::BlockValidationContext::from_time_context_and_network(
                Some(TimeContext {
                    network_time: 1,
                    median_time_past: 1,
                }),
                Network::Signet,
                None,
            ),
        );
        assert!(timed.is_p2mr_delving_active(1));

        let plain = BitcoinProtocolEngine::new(ProtocolVersion::Signet).unwrap();
        let plain_ctx = plain.connect_block_validation_context(None::<&[crate::BlockHeader]>, 0);
        assert!(!plain_ctx.is_p2mr_delving_active(1));
    }
}
