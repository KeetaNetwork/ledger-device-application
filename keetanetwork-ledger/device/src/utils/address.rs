//! Keeta address formatting utilities

use alloc::string::String;
use alloc::vec::Vec;
use ledger_device_sdk::io::{Reply, StatusWords};

use crate::app::Algorithm;
use crate::crypto::hashing::hash_sha3_256;
use crate::utils::base32::encode_base32;

/// Keeta address prefix
const ADDRESS_PREFIX: &str = "keeta_";

/// Format a public key as a Keeta address
///
/// Address format: keeta_{base32([algo_id][pubkey][checksum])}
/// - algo_id: 1 byte (0x00=secp256k1, 0x01=Ed25519, 0x06=secp256r1)
/// - pubkey: 33 bytes (compressed EC) or 32 bytes (Ed25519)
/// - checksum: 4 bytes (first 4 bytes of SHA3-256 hash of algo_id + pubkey)
pub fn format_keeta_address(algorithm: Algorithm, public_key: &[u8]) -> Result<String, Reply> {
    // Build data to encode: algo_id + pubkey
    let mut data = Vec::with_capacity(1 + public_key.len() + 4);

    // Add algorithm identifier
    let algo_id = match algorithm {
        Algorithm::Secp256k1 => 0x00u8,
        Algorithm::Ed25519 => 0x01u8,
        Algorithm::Secp256r1 => 0x06u8,
    };
    data.push(algo_id);

    // Add public key
    data.extend_from_slice(public_key);

    // Calculate checksum (first 4 bytes of SHA3-256)
    let hash = hash_sha3_256(&data)?;
    let checksum = &hash[..4];

    // Append checksum
    data.extend_from_slice(checksum);

    // Encode as base32
    let encoded = encode_base32(&data);

    // Build final address
    let mut address = String::with_capacity(ADDRESS_PREFIX.len() + encoded.len());
    address.push_str(ADDRESS_PREFIX);
    address.push_str(&encoded);

    Ok(address)
}

/// Validate a Keeta address format
#[allow(dead_code)]
pub fn validate_keeta_address(address: &str) -> bool {
    // Check prefix
    if !address.starts_with(ADDRESS_PREFIX) {
        return false;
    }

    // Decode base32 portion
    let encoded = &address[ADDRESS_PREFIX.len()..];
    let decoded = match crate::utils::base32::decode_base32(encoded) {
        Ok(d) => d,
        Err(_) => return false,
    };

    // Check minimum length (algo_id + min_pubkey + checksum)
    if decoded.len() < 1 + 32 + 4 {
        return false;
    }

    // Verify checksum
    let data_len = decoded.len() - 4;
    let data = &decoded[..data_len];
    let checksum = &decoded[data_len..];

    match hash_sha3_256(data) {
        Ok(hash) => hash[..4] == *checksum,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_address_format() {
        // Test with a dummy 33-byte compressed public key
        let pubkey = [0x02u8; 33];
        let address = format_keeta_address(Algorithm::Secp256k1, &pubkey).unwrap();

        assert!(address.starts_with("keeta_"));
        assert!(address.len() > ADDRESS_PREFIX.len());
    }
}
