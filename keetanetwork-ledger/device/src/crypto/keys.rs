//! Key derivation and management
//!
//! Implements BIP32 key derivation for all supported algorithms using
//! the Ledger SDK's secure cryptographic functions.

use alloc::vec::Vec;
use ledger_device_sdk::ecc::{
    CurvesId, CxError, ECPrivateKey, ECPublicKey, Ed25519, Secp256k1, Secp256r1,
};
use ledger_device_sdk::io::{Reply, StatusWords};

use crate::app::Algorithm;

/// Derive a key pair from a BIP32 path for the specified algorithm
///
/// # Arguments
/// * `algorithm` - The cryptographic algorithm to use
/// * `path` - BIP32 derivation path (5 levels)
///
/// # Returns
/// A tuple of (private_key_bytes, public_key_bytes)
pub fn derive_key_pair(
    algorithm: Algorithm,
    path: &[u32; 5],
) -> Result<(Vec<u8>, Vec<u8>), Reply> {
    match algorithm {
        Algorithm::Secp256k1 => derive_secp256k1(path),
        Algorithm::Ed25519 => derive_ed25519(path),
        Algorithm::Secp256r1 => derive_secp256r1(path),
    }
}

/// Derive secp256k1 key pair
fn derive_secp256k1(path: &[u32; 5]) -> Result<(Vec<u8>, Vec<u8>), Reply> {
    // Derive private key using Ledger's secure derivation
    let private_key = Secp256k1::derive_from_path(path).map_err(|_| StatusWords::TechnicalProblem)?;

    // Get public key in compressed format
    let public_key = private_key
        .public_key()
        .map_err(|_| StatusWords::TechnicalProblem)?;

    // Return as byte vectors
    let private_bytes = private_key.as_ref().to_vec();
    let public_bytes = compress_secp_public_key(&public_key)?;

    Ok((private_bytes, public_bytes))
}

/// Derive Ed25519 key pair
fn derive_ed25519(path: &[u32; 5]) -> Result<(Vec<u8>, Vec<u8>), Reply> {
    // Derive private key using Ledger's secure derivation
    let private_key = Ed25519::derive_from_path(path).map_err(|_| StatusWords::TechnicalProblem)?;

    // Get public key
    let public_key = private_key
        .public_key()
        .map_err(|_| StatusWords::TechnicalProblem)?;

    // Return as byte vectors
    let private_bytes = private_key.as_ref().to_vec();
    let public_bytes = public_key.as_ref().to_vec();

    Ok((private_bytes, public_bytes))
}

/// Derive secp256r1 key pair
fn derive_secp256r1(path: &[u32; 5]) -> Result<(Vec<u8>, Vec<u8>), Reply> {
    // Derive private key using Ledger's secure derivation
    let private_key = Secp256r1::derive_from_path(path).map_err(|_| StatusWords::TechnicalProblem)?;

    // Get public key in compressed format
    let public_key = private_key
        .public_key()
        .map_err(|_| StatusWords::TechnicalProblem)?;

    // Return as byte vectors
    let private_bytes = private_key.as_ref().to_vec();
    let public_bytes = compress_secp_public_key(&public_key)?;

    Ok((private_bytes, public_bytes))
}

/// Compress a secp256k1/secp256r1 public key from 65 bytes to 33 bytes
///
/// Ledger SDK returns uncompressed keys (04 || x || y)
/// We need compressed format (02/03 || x)
fn compress_secp_public_key<const N: usize>(public_key: &ECPublicKey<N>) -> Result<Vec<u8>, Reply> {
    let key_bytes = public_key.as_ref();

    // Uncompressed key format: 0x04 || x (32 bytes) || y (32 bytes)
    if key_bytes.len() != 65 || key_bytes[0] != 0x04 {
        return Err(StatusWords::TechnicalProblem.into());
    }

    // Determine prefix based on Y coordinate parity
    let y_last_byte = key_bytes[64];
    let prefix = if y_last_byte & 1 == 0 { 0x02 } else { 0x03 };

    // Build compressed key: prefix || x
    let mut compressed = Vec::with_capacity(33);
    compressed.push(prefix);
    compressed.extend_from_slice(&key_bytes[1..33]);

    Ok(compressed)
}

/// Get public key from private key for signing operations
pub fn get_public_key(algorithm: Algorithm, private_key: &[u8]) -> Result<Vec<u8>, Reply> {
    match algorithm {
        Algorithm::Secp256k1 => {
            let sk = Secp256k1::from_raw(private_key).map_err(|_| StatusWords::TechnicalProblem)?;
            let pk = sk.public_key().map_err(|_| StatusWords::TechnicalProblem)?;
            compress_secp_public_key(&pk)
        }
        Algorithm::Ed25519 => {
            let sk = Ed25519::from_raw(private_key).map_err(|_| StatusWords::TechnicalProblem)?;
            let pk = sk.public_key().map_err(|_| StatusWords::TechnicalProblem)?;
            Ok(pk.as_ref().to_vec())
        }
        Algorithm::Secp256r1 => {
            let sk = Secp256r1::from_raw(private_key).map_err(|_| StatusWords::TechnicalProblem)?;
            let pk = sk.public_key().map_err(|_| StatusWords::TechnicalProblem)?;
            compress_secp_public_key(&pk)
        }
    }
}
