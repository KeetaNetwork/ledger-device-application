//! GET_ADDRESS / GET_PUBLIC_KEY command handler (INS 0x02, 0x06)
//!
//! Derives and returns a public key/address for a BIP32 path.

use alloc::vec::Vec;
use crate::{Algorithm, TxContext};
use ledger_device_sdk::ecc::{Ed25519, Secp256k1, Secp256r1, SeedDerive};
use ledger_device_sdk::io::{Comm, Reply, StatusWords};

/// Parse BIP32 path from APDU data
fn parse_path(data: &[u8]) -> Result<[u32; 5], StatusWords> {
    if data.len() < 21 {
        return Err(StatusWords::BadLen);
    }

    let path_len = data[0] as usize;
    if path_len != 5 {
        return Err(StatusWords::BadLen);
    }

    let mut path = [0u32; 5];
    for i in 0..5 {
        let offset = 1 + i * 4;
        path[i] = u32::from_be_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]);
    }

    Ok(path)
}

/// Generate Keeta address from public key
fn generate_address(pubkey: &[u8], _algorithm: Algorithm) -> [u8; 64] {
    // Keeta address format: keeta_<base32(algo_id || pubkey || checksum)>
    // For simplicity, just return hex-encoded pubkey for now
    let mut address = [0u8; 64];
    let prefix = b"keeta_";
    address[..6].copy_from_slice(prefix);

    // Hex encode the first 29 bytes of pubkey to fill the rest
    for (i, byte) in pubkey.iter().take(29).enumerate() {
        let hex_chars = [
            b"0123456789abcdef"[(byte >> 4) as usize],
            b"0123456789abcdef"[(byte & 0x0f) as usize],
        ];
        address[6 + i * 2] = hex_chars[0];
        address[6 + i * 2 + 1] = hex_chars[1];
    }

    address
}

/// Handle GET_PUBLIC_KEY/GET_ADDRESS command
pub fn handler_get_public_key(
    comm: &mut Comm,
    _display: bool,
    tx_ctx: &mut TxContext,
) -> Result<(), Reply> {
    let data = comm.get_data()?;

    // Parse path and algorithm
    let path = parse_path(data)?;
    let algorithm = if data.len() > 21 {
        Algorithm::try_from(data[21])?
    } else {
        Algorithm::Secp256k1
    };

    // Store in context
    tx_ctx.path = path;
    tx_ctx.algorithm = algorithm;

    // Derive key based on algorithm
    let pubkey: Vec<u8> = match algorithm {
        Algorithm::Secp256k1 => {
            let key = Secp256k1::derive_from_path(&path);
            match key.public_key() {
                Ok(pk) => pk.pubkey.to_vec(),
                Err(_) => return Err(StatusWords::Unknown.into()),
            }
        }
        Algorithm::Ed25519 => {
            let key = Ed25519::derive_from_path(&path);
            match key.public_key() {
                // Ed25519 public keys are 32 bytes
                Ok(pk) => {
                    let bytes = pk.as_ref();
                    // Take only the first 32 bytes (Ed25519 key size)
                    bytes[..32].to_vec()
                }
                Err(_) => return Err(StatusWords::Unknown.into()),
            }
        }
        Algorithm::Secp256r1 => {
            let key = Secp256r1::derive_from_path(&path);
            match key.public_key() {
                Ok(pk) => pk.pubkey.to_vec(),
                Err(_) => return Err(StatusWords::Unknown.into()),
            }
        }
    };

    // Generate address
    let address = generate_address(&pubkey, algorithm);

    // TODO: Display on device if requested (requires BAGL UI for Nano S+)
    // For now, skip display confirmation

    // Build response: pubkey_len || pubkey || address_len || address
    comm.append(&[pubkey.len() as u8]);
    comm.append(&pubkey);
    comm.append(&[address.len() as u8]);
    comm.append(&address);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // ============================================================================
    // Path Parsing Tests
    // ============================================================================

    #[test]
    fn test_parse_path_valid() {
        // Valid 5-element BIP44 path: m/44'/12345'/0'/0/0
        let data = [
            5u8, // path length = 5
            // 44' (0x8000002C)
            0x80, 0x00, 0x00, 0x2C,
            // 12345' (0x80003039)
            0x80, 0x00, 0x30, 0x39,
            // 0' (0x80000000)
            0x80, 0x00, 0x00, 0x00,
            // 0 (0x00000000)
            0x00, 0x00, 0x00, 0x00,
            // 0 (0x00000000)
            0x00, 0x00, 0x00, 0x00,
        ];

        let result = parse_path(&data);
        assert!(result.is_ok());

        let path = result.unwrap();
        assert_eq!(path[0], 0x8000002C); // 44'
        assert_eq!(path[1], 0x80003039); // 12345'
        assert_eq!(path[2], 0x80000000); // 0'
        assert_eq!(path[3], 0x00000000); // 0
        assert_eq!(path[4], 0x00000000); // 0
    }

    #[test]
    fn test_parse_path_empty_data() {
        // Empty data should fail
        let data: [u8; 0] = [];
        let result = parse_path(&data);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), StatusWords::BadLen);
    }

    #[test]
    fn test_parse_path_truncated_data() {
        // Only 10 bytes when 21 required
        let data = [5u8, 0x80, 0x00, 0x00, 0x2C, 0x80, 0x00, 0x30, 0x39, 0x80];
        let result = parse_path(&data);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), StatusWords::BadLen);
    }

    #[test]
    fn test_parse_path_wrong_length() {
        // Path length != 5 (e.g., 3)
        let data = [
            3u8, // path length = 3 (invalid)
            0x80, 0x00, 0x00, 0x2C,
            0x80, 0x00, 0x30, 0x39,
            0x80, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];

        let result = parse_path(&data);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), StatusWords::BadLen);
    }

    #[test]
    fn test_parse_path_length_too_large() {
        // Path length > 5 (e.g., 10)
        let data = [
            10u8, // path length = 10 (invalid)
            0x80, 0x00, 0x00, 0x2C,
            0x80, 0x00, 0x30, 0x39,
            0x80, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];

        let result = parse_path(&data);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), StatusWords::BadLen);
    }

    #[test]
    fn test_parse_path_exactly_minimum_length() {
        // Exactly 21 bytes (minimum valid)
        let data = [
            5u8,
            0x80, 0x00, 0x00, 0x2C,
            0x80, 0x00, 0x30, 0x39,
            0x80, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(data.len(), 21);

        let result = parse_path(&data);
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_path_with_extra_data() {
        // More than 21 bytes (valid - extra data is for algorithm byte)
        let data = [
            5u8,
            0x80, 0x00, 0x00, 0x2C,
            0x80, 0x00, 0x30, 0x39,
            0x80, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x01, // Algorithm byte (Ed25519)
        ];

        let result = parse_path(&data);
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_path_max_values() {
        // All path components at max value (0xFFFFFFFF)
        let data = [
            5u8,
            0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF,
        ];

        let result = parse_path(&data);
        assert!(result.is_ok());

        let path = result.unwrap();
        for i in 0..5 {
            assert_eq!(path[i], 0xFFFFFFFF);
        }
    }

    // ============================================================================
    // Address Generation Tests
    // ============================================================================

    #[test]
    fn test_generate_address_prefix() {
        let pubkey = [0x02u8; 33]; // Dummy compressed pubkey
        let address = generate_address(&pubkey, Algorithm::Secp256k1);

        // Address should start with "keeta_"
        assert_eq!(&address[..6], b"keeta_");
    }

    #[test]
    fn test_generate_address_hex_encoding() {
        // Use a known pubkey to verify hex encoding
        let mut pubkey = [0u8; 33];
        pubkey[0] = 0xAB;
        pubkey[1] = 0xCD;
        pubkey[2] = 0xEF;

        let address = generate_address(&pubkey, Algorithm::Secp256k1);

        // Check hex encoding of first 3 bytes
        assert_eq!(&address[6..8], b"ab");
        assert_eq!(&address[8..10], b"cd");
        assert_eq!(&address[10..12], b"ef");
    }

    #[test]
    fn test_generate_address_length() {
        let pubkey = [0x42u8; 33];
        let address = generate_address(&pubkey, Algorithm::Secp256k1);

        // Address is always 64 bytes
        assert_eq!(address.len(), 64);
    }

    #[test]
    fn test_generate_address_different_algorithms_same_pubkey() {
        let pubkey = [0x42u8; 33];

        // Currently algorithm doesn't affect address generation
        // (placeholder implementation)
        let addr_k1 = generate_address(&pubkey, Algorithm::Secp256k1);
        let addr_r1 = generate_address(&pubkey, Algorithm::Secp256r1);
        let addr_ed = generate_address(&pubkey, Algorithm::Ed25519);

        // With current implementation, all addresses are the same
        // This test documents current behavior
        assert_eq!(addr_k1, addr_r1);
        assert_eq!(addr_r1, addr_ed);
    }
}
