//! Signing operations
//!
//! Implements message and block signing for all supported algorithms.

use alloc::vec::Vec;
use ledger_device_sdk::ecc::{Ed25519, Secp256k1, Secp256r1};
use ledger_device_sdk::io::{Reply, StatusWords};

use crate::app::{Algorithm, SigningOptions};
use crate::crypto::hashing::{hash_sha2_256, hash_sha3_256};

/// Sign data with the specified algorithm and options
///
/// # Arguments
/// * `algorithm` - The cryptographic algorithm to use
/// * `path` - BIP32 derivation path
/// * `data` - Data to sign
/// * `options` - Signing options (raw, for_cert)
///
/// # Returns
/// 64-byte raw signature (r || s)
pub fn sign_data(
    algorithm: Algorithm,
    path: &[u32; 5],
    data: &[u8],
    options: SigningOptions,
) -> Result<Vec<u8>, Reply> {
    // Pre-hash the data unless raw mode is enabled
    let hash = if options.raw {
        // Raw mode: data should already be 32-byte hash
        if data.len() != 32 {
            return Err(StatusWords::BadLen.into());
        }
        data.to_vec()
    } else if options.for_cert {
        // Certificate mode: use SHA2-256
        hash_sha2_256(data)?
    } else {
        // Default mode: use SHA3-256
        hash_sha3_256(data)?
    };

    // Sign the hash
    match algorithm {
        Algorithm::Secp256k1 => sign_secp256k1(path, &hash),
        Algorithm::Ed25519 => sign_ed25519(path, data, options.raw),
        Algorithm::Secp256r1 => sign_secp256r1(path, &hash),
    }
}

/// Sign with secp256k1
fn sign_secp256k1(path: &[u32; 5], hash: &[u8]) -> Result<Vec<u8>, Reply> {
    // Derive private key
    let private_key = Secp256k1::derive_from_path(path)
        .map_err(|_| StatusWords::TechnicalProblem)?;

    // Sign the hash
    let (signature, _) = private_key
        .deterministic_sign(hash)
        .map_err(|_| StatusWords::TechnicalProblem)?;

    // Convert from DER to raw format (r || s)
    let raw_sig = der_to_raw_signature(&signature)?;

    Ok(raw_sig)
}

/// Sign with Ed25519
fn sign_ed25519(path: &[u32; 5], data: &[u8], raw: bool) -> Result<Vec<u8>, Reply> {
    // Derive private key
    let private_key = Ed25519::derive_from_path(path)
        .map_err(|_| StatusWords::TechnicalProblem)?;

    // Ed25519 handles its own hashing internally, but we need to be careful
    // about what we pass. For raw mode, we're signing the hash directly.
    // For normal mode, we're signing the full message.
    let (signature, _) = if raw {
        // For raw mode, sign the pre-hashed data
        private_key
            .sign(data)
            .map_err(|_| StatusWords::TechnicalProblem)?
    } else {
        // For normal mode, let Ed25519 do its internal hashing
        private_key
            .sign(data)
            .map_err(|_| StatusWords::TechnicalProblem)?
    };

    // Ed25519 signature is already 64 bytes
    Ok(signature.to_vec())
}

/// Sign with secp256r1
fn sign_secp256r1(path: &[u32; 5], hash: &[u8]) -> Result<Vec<u8>, Reply> {
    // Derive private key
    let private_key = Secp256r1::derive_from_path(path)
        .map_err(|_| StatusWords::TechnicalProblem)?;

    // Sign the hash
    let (signature, _) = private_key
        .deterministic_sign(hash)
        .map_err(|_| StatusWords::TechnicalProblem)?;

    // Convert from DER to raw format (r || s)
    let raw_sig = der_to_raw_signature(&signature)?;

    Ok(raw_sig)
}

/// Convert DER signature to raw format (r || s, 64 bytes total)
///
/// DER format: 0x30 || len || 0x02 || r_len || r || 0x02 || s_len || s
fn der_to_raw_signature(der: &[u8]) -> Result<Vec<u8>, Reply> {
    if der.len() < 8 || der[0] != 0x30 {
        return Err(StatusWords::TechnicalProblem.into());
    }

    let mut result = vec![0u8; 64];
    let mut pos = 2; // Skip 0x30 and length byte

    // Parse R
    if der[pos] != 0x02 {
        return Err(StatusWords::TechnicalProblem.into());
    }
    pos += 1;
    let r_len = der[pos] as usize;
    pos += 1;

    // Handle leading zero padding in R
    let r_start = if r_len == 33 && der[pos] == 0x00 {
        pos += 1;
        pos - 1
    } else {
        pos
    };
    let r_actual_len = if r_len == 33 { 32 } else { r_len };

    // Copy R, right-aligned in first 32 bytes
    let r_offset = 32 - r_actual_len;
    result[r_offset..32].copy_from_slice(&der[r_start..r_start + r_actual_len]);
    pos = r_start + r_actual_len;

    // Parse S
    if der[pos] != 0x02 {
        return Err(StatusWords::TechnicalProblem.into());
    }
    pos += 1;
    let s_len = der[pos] as usize;
    pos += 1;

    // Handle leading zero padding in S
    let s_start = if s_len == 33 && der[pos] == 0x00 {
        pos + 1
    } else {
        pos
    };
    let s_actual_len = if s_len == 33 { 32 } else { s_len };

    // Copy S, right-aligned in second 32 bytes
    let s_offset = 64 - s_actual_len;
    result[s_offset..64].copy_from_slice(&der[s_start..s_start + s_actual_len]);

    Ok(result)
}
