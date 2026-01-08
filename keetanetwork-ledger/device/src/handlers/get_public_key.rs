//! GET_ADDRESS / GET_PUBLIC_KEY command handler (INS 0x02, 0x06)
//!
//! Derives and returns a public key/address for a BIP32 path.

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

/// Compress an uncompressed secp256k1/secp256r1 public key (65 bytes -> 33 bytes)
///
/// Uncompressed format: 0x04 || X (32 bytes) || Y (32 bytes)
/// Compressed format: 0x02/0x03 || X (32 bytes)
/// - 0x02 if Y is even, 0x03 if Y is odd
fn compress_pubkey(uncompressed: &[u8], compressed: &mut [u8; 33]) {
    // Prefix: 0x02 if Y is even, 0x03 if Y is odd
    // Y's parity is determined by its last byte's LSB
    let y_is_odd = uncompressed[64] & 1 == 1;
    compressed[0] = if y_is_odd { 0x03 } else { 0x02 };
    // Copy X coordinate (bytes 1-32 of uncompressed key)
    compressed[1..33].copy_from_slice(&uncompressed[1..33]);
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

    // Derive key based on algorithm (use fixed buffer to avoid heap allocation)
    let mut pubkey = [0u8; 33]; // Compressed secp256k1/r1 or Ed25519
    let pubkey_len: usize = match algorithm {
        Algorithm::Secp256k1 => {
            let key = Secp256k1::derive_from_path(&path);
            match key.public_key() {
                Ok(pk) => {
                    // Compress the 65-byte uncompressed key to 33 bytes
                    let mut compressed = [0u8; 33];
                    compress_pubkey(&pk.pubkey, &mut compressed);
                    pubkey[..33].copy_from_slice(&compressed);
                    33
                }
                Err(_) => return Err(StatusWords::Unknown.into()),
            }
        }
        Algorithm::Ed25519 => {
            let key = Ed25519::derive_from_path(&path);
            match key.public_key() {
                Ok(pk) => {
                    let bytes = pk.as_ref();
                    // Ed25519 public keys are already 32 bytes (no compression needed)
                    pubkey[..32].copy_from_slice(&bytes[..32]);
                    32
                }
                Err(_) => return Err(StatusWords::Unknown.into()),
            }
        }
        Algorithm::Secp256r1 => {
            let key = Secp256r1::derive_from_path(&path);
            match key.public_key() {
                Ok(pk) => {
                    // Compress the 65-byte uncompressed key to 33 bytes
                    let mut compressed = [0u8; 33];
                    compress_pubkey(&pk.pubkey, &mut compressed);
                    pubkey[..33].copy_from_slice(&compressed);
                    33
                }
                Err(_) => return Err(StatusWords::Unknown.into()),
            }
        }
    };

    // Generate address
    let address = generate_address(&pubkey[..pubkey_len], algorithm);

    // TODO: Display on device if requested (requires BAGL UI for Nano S+)
    // For now, skip display confirmation

    // Build response: pubkey_len || pubkey || address_len || address
    comm.append(&[pubkey_len as u8]);
    comm.append(&pubkey[..pubkey_len]);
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

    // ============================================================================
    // Public Key Compression Tests
    // ============================================================================

    #[test]
    fn test_compress_pubkey_even_y() {
        // Uncompressed key with even Y (last byte even)
        let mut uncompressed = [0u8; 65];
        uncompressed[0] = 0x04; // Uncompressed prefix
        uncompressed[1..33].copy_from_slice(&[0x11u8; 32]); // X coordinate
        uncompressed[33..65].copy_from_slice(&[0x22u8; 32]); // Y coordinate (even)
        uncompressed[64] = 0x02; // Y is even

        let mut compressed = [0u8; 33];
        compress_pubkey(&uncompressed, &mut compressed);

        assert_eq!(compressed[0], 0x02); // Even Y prefix
        assert_eq!(&compressed[1..33], &[0x11u8; 32]); // X coordinate preserved
    }

    #[test]
    fn test_compress_pubkey_odd_y() {
        // Uncompressed key with odd Y (last byte odd)
        let mut uncompressed = [0u8; 65];
        uncompressed[0] = 0x04; // Uncompressed prefix
        uncompressed[1..33].copy_from_slice(&[0xABu8; 32]); // X coordinate
        uncompressed[33..65].copy_from_slice(&[0xCDu8; 32]); // Y coordinate
        uncompressed[64] = 0x03; // Y is odd

        let mut compressed = [0u8; 33];
        compress_pubkey(&uncompressed, &mut compressed);

        assert_eq!(compressed[0], 0x03); // Odd Y prefix
        assert_eq!(&compressed[1..33], &[0xABu8; 32]); // X coordinate preserved
    }

    #[test]
    fn test_compress_pubkey_known_vector() {
        // Known test vector (example uncompressed secp256k1 point)
        let uncompressed: [u8; 65] = [
            0x04, // Uncompressed prefix
            // X coordinate (32 bytes)
            0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC,
            0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87, 0x0B, 0x07,
            0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9,
            0x59, 0xF2, 0x81, 0x5B, 0x16, 0xF8, 0x17, 0x98,
            // Y coordinate (32 bytes) - this is the generator point G
            0x48, 0x3A, 0xDA, 0x77, 0x26, 0xA3, 0xC4, 0x65,
            0x5D, 0xA4, 0xFB, 0xFC, 0x0E, 0x11, 0x08, 0xA8,
            0xFD, 0x17, 0xB4, 0x48, 0xA6, 0x85, 0x54, 0x19,
            0x9C, 0x47, 0xD0, 0x8F, 0xFB, 0x10, 0xD4, 0xB8, // Last byte even
        ];

        let mut compressed = [0u8; 33];
        compress_pubkey(&uncompressed, &mut compressed);

        // Y's last byte (0xB8) is even, so prefix should be 0x02
        assert_eq!(compressed[0], 0x02);
        // X coordinate should be preserved
        assert_eq!(&compressed[1..33], &uncompressed[1..33]);
    }
}
