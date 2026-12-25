//! Bounded bincode decode for P2P payloads.
//!
//! A length prefix inside the payload must not allocate past the bytes that remain.

use crate::p2p_framing::MAX_PROTOCOL_PAYLOAD;
use anyhow::{Result, anyhow};
use bincode::Options;
use serde::de::DeserializeOwned;

/// Deserialize `T` from a P2P payload. The payload and every allocation stay
/// within [`MAX_PROTOCOL_PAYLOAD`].
pub fn deserialize<T: DeserializeOwned>(data: &[u8]) -> Result<T> {
    if data.len() > MAX_PROTOCOL_PAYLOAD {
        return Err(anyhow!(
            "bincode payload {} exceeds {MAX_PROTOCOL_PAYLOAD} bytes",
            data.len()
        ));
    }
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(data.len() as u64)
        .reject_trailing_bytes()
        .deserialize(data)
        .map_err(|e| anyhow!("bincode deserialize failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::deserialize;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        request_id: u64,
        height: u32,
    }

    #[test]
    fn fixint_payload_round_trips() {
        let sample = Sample {
            request_id: 0xfd,
            height: 7,
        };
        let bytes = bincode::serialize(&sample).expect("serialize");
        let decoded: Sample = deserialize(&bytes).expect("fixint deserialize");
        assert_eq!(decoded, sample);
    }

    #[test]
    fn huge_tx_input_count_fails_without_reserving_the_claimed_length() {
        // Fixint Transaction: version, then the input-sequence length.
        let mut bogus = Vec::new();
        bogus.extend_from_slice(&1u64.to_le_bytes());
        bogus.extend_from_slice(&0x00ffffffffffffffu64.to_le_bytes());
        let err = deserialize::<crate::Transaction>(&bogus).expect_err("huge input count");
        let msg = err.to_string();
        assert!(
            !msg.contains("Allocation error"),
            "decode reserved the claimed input count: {msg}"
        );
    }
}
