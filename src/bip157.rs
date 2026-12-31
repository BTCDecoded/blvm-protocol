//! BIP157: Client-Side Block Filtering Network Protocol
//!
//! Specification: https://github.com/bitcoin/bips/blob/master/bip-0157.mediawiki
//!
//! Defines network messages for requesting and serving compact block filters.
//! Enables efficient transaction discovery for light clients.

use super::bip158::CompactBlockFilter;
use crate::Hash;
use sha2::{Digest, Sha256};

/// Filter header - commits to previous filter header and current filter
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterHeader {
    /// Filter hash (double SHA256 of filter data)
    pub filter_hash: Hash,
    /// Previous filter header hash
    pub prev_header_hash: Hash,
}

/// Double SHA256 of `data`.
pub fn hash256(data: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let first = hasher.finalize();

    let mut hasher = Sha256::new();
    hasher.update(first);
    let hash_bytes = hasher.finalize();

    let mut hash = [0u8; 32];
    hash.copy_from_slice(&hash_bytes);
    hash
}

/// Double SHA256 of `left` followed by `right`, with no extra buffer.
pub fn hash256_concat(left: &[u8], right: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    let first_hash = hasher.finalize();

    let mut hasher = Sha256::new();
    hasher.update(first_hash);
    let hash_bytes = hasher.finalize();

    let mut hash = [0u8; 32];
    hash.copy_from_slice(&hash_bytes);
    hash
}

impl FilterHeader {
    /// Calculate filter header from filter and previous header
    pub fn new(filter: &CompactBlockFilter, prev_header: Option<&FilterHeader>) -> Self {
        let filter_hash = hash256(filter.filter_data.as_slice());

        // Previous header hash is SHA256(SHA256(filter_hash || prev_header_hash)).
        let prev_header_hash = if let Some(prev) = prev_header {
            hash256_concat(&prev.filter_hash, &prev.prev_header_hash)
        } else {
            // Genesis filter header (all zeros or block hash)
            [0u8; 32]
        };

        FilterHeader {
            filter_hash,
            prev_header_hash,
        }
    }

    /// Calculate header hash (double SHA256 of filter_hash || prev_header_hash)
    pub fn header_hash(&self) -> Hash {
        hash256_concat(&self.filter_hash, &self.prev_header_hash)
    }
}

/// Filter type (currently only Basic Compact Filters)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterType {
    /// Basic compact filters (BIP158)
    Basic = 0,
}

impl FilterType {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(FilterType::Basic),
            _ => None,
        }
    }

    pub fn to_u8(self) -> u8 {
        self as u8
    }
}

/// getcfilters message - request filters for block range
#[derive(Debug, Clone)]
pub struct GetCfilters {
    /// Filter type
    pub filter_type: FilterType,
    /// Start block height
    pub start_height: u32,
    /// Stop block hash
    pub stop_hash: Hash,
}

/// cfilter message - compact block filter response
#[derive(Debug, Clone)]
pub struct CFilter {
    /// Filter type
    pub filter_type: FilterType,
    /// Block hash
    pub block_hash: Hash,
    /// Compact block filter
    pub filter: CompactBlockFilter,
}

/// getcfheaders message - request filter headers
#[derive(Debug, Clone)]
pub struct GetCfheaders {
    /// Filter type
    pub filter_type: FilterType,
    /// Start block height
    pub start_height: u32,
    /// Stop block hash
    pub stop_hash: Hash,
}

/// cfheaders message - filter headers response
#[derive(Debug, Clone)]
pub struct Cfheaders {
    /// Filter type
    pub filter_type: FilterType,
    /// Stop block hash
    pub stop_hash: Hash,
    /// Previous filter header
    pub prev_header: FilterHeader,
    /// Filter headers (one per block in range)
    pub filter_headers: Vec<Hash>,
}

/// getcfcheckpt message - request filter checkpoints
#[derive(Debug, Clone)]
pub struct GetCfcheckpt {
    /// Filter type
    pub filter_type: FilterType,
    /// Stop block hash
    pub stop_hash: Hash,
}

/// cfcheckpt message - filter checkpoint response
#[derive(Debug, Clone)]
pub struct Cfcheckpt {
    /// Filter type
    pub filter_type: FilterType,
    /// Stop block hash
    pub stop_hash: Hash,
    /// Filter header hashes at checkpoint intervals
    pub filter_header_hashes: Vec<Hash>,
}

/// BIP157 service flag bit
pub const NODE_COMPACT_FILTERS: u64 = 1 << 6;

fn wire_err(msg: impl Into<String>) -> crate::ProtocolError {
    crate::ProtocolError::Consensus(crate::ConsensusError::Serialization(msg.into().into()))
}

fn read_hash(data: &[u8], offset: &mut usize) -> crate::Result<Hash> {
    if data.len() < *offset + 32 {
        return Err(wire_err("BIP157 hash truncated"));
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&data[*offset..*offset + 32]);
    *offset += 32;
    Ok(hash)
}

fn read_u32(data: &[u8], offset: &mut usize) -> crate::Result<u32> {
    if data.len() < *offset + 4 {
        return Err(wire_err("BIP157 u32 truncated"));
    }
    let n = u32::from_le_bytes(data[*offset..*offset + 4].try_into().unwrap());
    *offset += 4;
    Ok(n)
}

/// `getcfilters`: FilterType, StartHeight, StopHash.
pub fn serialize_getcfilters(filter_type: u8, start_height: u32, stop_hash: &Hash) -> Vec<u8> {
    let mut buf = Vec::with_capacity(37);
    buf.push(filter_type);
    buf.extend_from_slice(&start_height.to_le_bytes());
    buf.extend_from_slice(stop_hash);
    buf
}

pub fn deserialize_getcfilters(data: &[u8]) -> crate::Result<(u8, u32, Hash)> {
    if data.is_empty() {
        return Err(wire_err("getcfilters truncated"));
    }
    let filter_type = data[0];
    let mut offset = 1;
    let start_height = read_u32(data, &mut offset)?;
    let stop_hash = read_hash(data, &mut offset)?;
    if offset != data.len() {
        return Err(wire_err("getcfilters trailing bytes"));
    }
    Ok((filter_type, start_height, stop_hash))
}

/// `cfilter`: FilterType, BlockHash, CompactSize, FilterBytes.
pub fn serialize_cfilter(
    filter_type: u8,
    block_hash: &Hash,
    filter_data: &[u8],
) -> crate::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(33 + 5 + filter_data.len());
    buf.push(filter_type);
    buf.extend_from_slice(block_hash);
    crate::varint::write_varint(&mut buf, filter_data.len() as u64)?;
    buf.extend_from_slice(filter_data);
    Ok(buf)
}

pub fn deserialize_cfilter(data: &[u8]) -> crate::Result<(u8, Hash, Vec<u8>)> {
    if data.is_empty() {
        return Err(wire_err("cfilter truncated"));
    }
    let filter_type = data[0];
    let mut offset = 1;
    let block_hash = read_hash(data, &mut offset)?;
    let mut cursor = std::io::Cursor::new(&data[offset..]);
    let len = usize::try_from(crate::varint::read_varint(&mut cursor)?)
        .map_err(|_| wire_err("cfilter length out of range"))?;
    offset += cursor.position() as usize;
    let end = offset
        .checked_add(len)
        .ok_or_else(|| wire_err("cfilter length overflows"))?;
    if data.len() < end {
        return Err(wire_err("cfilter bytes truncated"));
    }
    let filter_data = data[offset..end].to_vec();
    if end != data.len() {
        return Err(wire_err("cfilter trailing bytes"));
    }
    filter_element_count(&filter_data)?;
    Ok((filter_type, block_hash, filter_data))
}

/// CompactSize `N` at the start of a serialized BIP158 GCS.
pub fn filter_element_count(filter_data: &[u8]) -> crate::Result<u32> {
    let Some((counted, _)) = crate::bip158::read_compact_size_prefix(filter_data) else {
        return Err(wire_err("cfilter element count truncated"));
    };
    u32::try_from(counted).map_err(|_| wire_err("cfilter element count exceeds u32"))
}

/// `getcfheaders`: FilterType, StartHeight, StopHash.
pub fn serialize_getcfheaders(filter_type: u8, start_height: u32, stop_hash: &Hash) -> Vec<u8> {
    serialize_getcfilters(filter_type, start_height, stop_hash)
}

pub fn deserialize_getcfheaders(data: &[u8]) -> crate::Result<(u8, u32, Hash)> {
    deserialize_getcfilters(data)
}

/// `cfheaders`: FilterType, StopHash, PreviousFilterHeader, FilterHashes.
pub fn serialize_cfheaders(
    filter_type: u8,
    stop_hash: &Hash,
    prev_header: &Hash,
    filter_hashes: &[Hash],
) -> crate::Result<Vec<u8>> {
    let mut buf = Vec::new();
    buf.push(filter_type);
    buf.extend_from_slice(stop_hash);
    buf.extend_from_slice(prev_header);
    crate::varint::write_varint(&mut buf, filter_hashes.len() as u64)?;
    for hash in filter_hashes {
        buf.extend_from_slice(hash);
    }
    Ok(buf)
}

pub fn deserialize_cfheaders(data: &[u8]) -> crate::Result<(u8, Hash, Hash, Vec<Hash>)> {
    if data.is_empty() {
        return Err(wire_err("cfheaders truncated"));
    }
    let filter_type = data[0];
    let mut offset = 1;
    let stop_hash = read_hash(data, &mut offset)?;
    let prev_header = read_hash(data, &mut offset)?;
    let mut cursor = std::io::Cursor::new(&data[offset..]);
    let count = usize::try_from(crate::varint::read_varint(&mut cursor)?)
        .map_err(|_| wire_err("cfheaders count out of range"))?;
    if count > 2000 {
        return Err(wire_err("cfheaders count exceeds 2000"));
    }
    offset += cursor.position() as usize;
    let remaining = data.len().saturating_sub(offset);
    if count > remaining / 32 {
        return Err(wire_err("cfheaders truncated"));
    }
    let mut hashes = Vec::with_capacity(count.min(remaining / 32));
    for _ in 0..count {
        hashes.push(read_hash(data, &mut offset)?);
    }
    if offset != data.len() {
        return Err(wire_err("cfheaders trailing bytes"));
    }
    Ok((filter_type, stop_hash, prev_header, hashes))
}

/// `getcfcheckpt`: FilterType, StopHash.
pub fn serialize_getcfcheckpt(filter_type: u8, stop_hash: &Hash) -> Vec<u8> {
    let mut buf = Vec::with_capacity(33);
    buf.push(filter_type);
    buf.extend_from_slice(stop_hash);
    buf
}

pub fn deserialize_getcfcheckpt(data: &[u8]) -> crate::Result<(u8, Hash)> {
    if data.is_empty() {
        return Err(wire_err("getcfcheckpt truncated"));
    }
    let mut offset = 1;
    let stop_hash = read_hash(data, &mut offset)?;
    if offset != data.len() {
        return Err(wire_err("getcfcheckpt trailing bytes"));
    }
    Ok((data[0], stop_hash))
}

/// `cfcheckpt`: FilterType, StopHash, FilterHeaders.
pub fn serialize_cfcheckpt(
    filter_type: u8,
    stop_hash: &Hash,
    headers: &[Hash],
) -> crate::Result<Vec<u8>> {
    let mut buf = Vec::new();
    buf.push(filter_type);
    buf.extend_from_slice(stop_hash);
    crate::varint::write_varint(&mut buf, headers.len() as u64)?;
    for hash in headers {
        buf.extend_from_slice(hash);
    }
    Ok(buf)
}

pub fn deserialize_cfcheckpt(data: &[u8]) -> crate::Result<(u8, Hash, Vec<Hash>)> {
    if data.is_empty() {
        return Err(wire_err("cfcheckpt truncated"));
    }
    let filter_type = data[0];
    let mut offset = 1;
    let stop_hash = read_hash(data, &mut offset)?;
    let mut cursor = std::io::Cursor::new(&data[offset..]);
    let count = usize::try_from(crate::varint::read_varint(&mut cursor)?)
        .map_err(|_| wire_err("cfcheckpt count out of range"))?;
    offset += cursor.position() as usize;
    let remaining = data.len().saturating_sub(offset);
    if count > remaining / 32 {
        return Err(wire_err("cfcheckpt truncated"));
    }
    let mut headers = Vec::with_capacity(count.min(remaining / 32));
    for _ in 0..count {
        headers.push(read_hash(data, &mut offset)?);
    }
    if offset != data.len() {
        return Err(wire_err("cfcheckpt trailing bytes"));
    }
    Ok((filter_type, stop_hash, headers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_filter_header() {
        let empty_filter = CompactBlockFilter {
            filter_data: std::sync::Arc::new(vec![1, 2, 3]),
            num_elements: 0,
        };

        let header1 = FilterHeader::new(&empty_filter, None);
        let header2 = FilterHeader::new(&empty_filter, Some(&header1));

        // Filter hashes should be the same (same filter data)
        assert_eq!(header1.filter_hash, header2.filter_hash);
        // Header hashes should be different when chained
        assert_ne!(header1.header_hash(), header2.header_hash());
        assert_eq!(header2.prev_header_hash, header1.header_hash());
        assert_eq!(
            header1.header_hash(),
            concat_hash256(&header1.filter_hash, &header1.prev_header_hash)
        );
        assert_eq!(
            header2.header_hash(),
            concat_hash256(&header2.filter_hash, &header2.prev_header_hash)
        );
    }

    #[test]
    fn cfheaders_rejects_more_than_2000_hashes() {
        let mut payload = vec![0u8];
        payload.extend_from_slice(&[0u8; 32]);
        payload.extend_from_slice(&[0u8; 32]);
        crate::varint::write_varint(&mut payload, 2001).unwrap();
        payload.extend(std::iter::repeat(0u8).take(2001 * 32));
        let err = deserialize_cfheaders(&payload).unwrap_err();
        assert!(err.to_string().contains("2000"), "{err}");
    }

    #[test]
    fn cfcheckpt_accepts_more_than_2000_headers_and_rejects_a_short_count() {
        let headers: Vec<Hash> = (0..2001u32)
            .map(|i| {
                let mut hash = [0u8; 32];
                hash[..4].copy_from_slice(&i.to_le_bytes());
                hash
            })
            .collect();
        let wire = serialize_cfcheckpt(0, &[0x11; 32], &headers).unwrap();
        let (_, _, decoded) = deserialize_cfcheckpt(&wire).unwrap();
        assert_eq!(decoded.len(), 2001);

        let mut short = vec![0u8];
        short.extend_from_slice(&[0x11; 32]);
        crate::varint::write_varint(&mut short, 3).unwrap();
        short.extend_from_slice(&[0u8; 32]);
        let err = deserialize_cfcheckpt(&short).unwrap_err();
        assert!(err.to_string().contains("truncated"), "{err}");
    }

    #[test]
    fn cfilter_reads_gcs_element_count() {
        let filter = CompactBlockFilter {
            filter_data: std::sync::Arc::new(vec![0x02, 0xaa, 0xbb]),
            num_elements: 2,
        };
        let wire = serialize_cfilter(0, &[0x11; 32], filter.filter_data.as_slice()).unwrap();
        let (_, _, data) = deserialize_cfilter(&wire).unwrap();
        assert_eq!(filter_element_count(&data).unwrap(), 2);
        assert!(deserialize_cfilter(&serialize_cfilter(0, &[0x11; 32], &[]).unwrap()).is_err());
    }

    #[test]
    fn cfilter_overflow_length_is_an_error() {
        let mut payload = vec![0u8];
        payload.extend_from_slice(&[0x11; 32]);
        payload.push(0xff);
        payload.extend_from_slice(&(u64::MAX - 41).to_le_bytes());
        assert_eq!(payload.len(), 42);
        let err = deserialize_cfilter(&payload).unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("overflow") || text.contains("truncated"),
            "{text}"
        );
    }

    fn concat_hash256(left: &[u8], right: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut combined = Vec::new();
        combined.extend_from_slice(left);
        combined.extend_from_slice(right);
        let mut hasher = Sha256::new();
        hasher.update(&combined);
        let first = hasher.finalize();
        let mut hasher = Sha256::new();
        hasher.update(first);
        let bytes = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes);
        hash
    }
}
