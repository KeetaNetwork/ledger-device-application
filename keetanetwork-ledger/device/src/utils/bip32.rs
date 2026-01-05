//! BIP32 path parsing utilities

use ledger_device_sdk::io::{Reply, StatusWords};

/// Parse a BIP32 path from bytes
///
/// Path format: 5 x 4 bytes (big-endian u32)
/// Example: m/44'/9999'/0'/0/0
pub fn parse_bip32_path(data: &[u8]) -> Result<[u32; 5], Reply> {
    if data.len() < 20 {
        return Err(StatusWords::BadLen.into());
    }

    let mut path = [0u32; 5];

    for (i, chunk) in data.chunks_exact(4).take(5).enumerate() {
        path[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }

    // Validate path structure
    validate_path(&path)?;

    Ok(path)
}

/// Validate BIP32 path for Keeta derivation
///
/// Expected format: m/44'/COIN_TYPE'/account'/0/index
/// Where:
/// - 44' is the BIP44 purpose (hardened)
/// - COIN_TYPE' is the registered coin type (hardened)
/// - account' is the account index (hardened)
/// - 0 is the change level (always 0 for Keeta)
/// - index is the address index
fn validate_path(path: &[u32; 5]) -> Result<(), Reply> {
    // BIP44 purpose must be 44' (hardened)
    const BIP44_PURPOSE: u32 = 0x8000_002C; // 44 + hardened bit

    if path[0] != BIP44_PURPOSE {
        return Err(StatusWords::BadP1P2.into());
    }

    // Coin type must be hardened
    if path[1] & 0x8000_0000 == 0 {
        return Err(StatusWords::BadP1P2.into());
    }

    // Account must be hardened
    if path[2] & 0x8000_0000 == 0 {
        return Err(StatusWords::BadP1P2.into());
    }

    // Change level should be 0 (not hardened)
    if path[3] != 0 {
        return Err(StatusWords::BadP1P2.into());
    }

    // Index should not be hardened
    if path[4] & 0x8000_0000 != 0 {
        return Err(StatusWords::BadP1P2.into());
    }

    Ok(())
}

/// Serialize a BIP32 path to bytes
#[allow(dead_code)]
pub fn serialize_bip32_path(path: &[u32; 5]) -> [u8; 20] {
    let mut result = [0u8; 20];

    for (i, &value) in path.iter().enumerate() {
        let bytes = value.to_be_bytes();
        result[i * 4..(i + 1) * 4].copy_from_slice(&bytes);
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_valid_path() {
        // m/44'/9999'/0'/0/0
        let data = [
            0x80, 0x00, 0x00, 0x2C, // 44' (hardened)
            0x80, 0x00, 0x27, 0x0F, // 9999' (hardened)
            0x80, 0x00, 0x00, 0x00, // 0' (hardened)
            0x00, 0x00, 0x00, 0x00, // 0
            0x00, 0x00, 0x00, 0x00, // 0
        ];

        let path = parse_bip32_path(&data).unwrap();
        assert_eq!(path[0], 0x8000_002C);
        assert_eq!(path[1], 0x8000_270F);
        assert_eq!(path[2], 0x8000_0000);
        assert_eq!(path[3], 0);
        assert_eq!(path[4], 0);
    }
}
