//! Hashing functions
//!
//! Implements SHA3-256 and SHA2-256 using Ledger SDK.

use alloc::vec::Vec;
use ledger_device_sdk::hash::{HashInit, Hasher, Sha256, Sha3_256};
use ledger_device_sdk::io::{Reply, StatusWords};

/// Hash data using SHA3-256 (Keeta default)
pub fn hash_sha3_256(data: &[u8]) -> Result<Vec<u8>, Reply> {
    let mut hasher = Sha3_256::new();
    hasher.update(data).map_err(|_| StatusWords::TechnicalProblem)?;

    let mut output = [0u8; 32];
    hasher.finalize(&mut output).map_err(|_| StatusWords::TechnicalProblem)?;

    Ok(output.to_vec())
}

/// Hash data using SHA2-256 (for certificates)
pub fn hash_sha2_256(data: &[u8]) -> Result<Vec<u8>, Reply> {
    let mut hasher = Sha256::new();
    hasher.update(data).map_err(|_| StatusWords::TechnicalProblem)?;

    let mut output = [0u8; 32];
    hasher.finalize(&mut output).map_err(|_| StatusWords::TechnicalProblem)?;

    Ok(output.to_vec())
}

/// Hash data using SHA2-512 (for Ed25519 to X25519 conversion)
#[allow(dead_code)]
pub fn hash_sha2_512(data: &[u8]) -> Result<Vec<u8>, Reply> {
    use ledger_device_sdk::hash::Sha512;

    let mut hasher = Sha512::new();
    hasher.update(data).map_err(|_| StatusWords::TechnicalProblem)?;

    let mut output = [0u8; 64];
    hasher.finalize(&mut output).map_err(|_| StatusWords::TechnicalProblem)?;

    Ok(output.to_vec())
}
