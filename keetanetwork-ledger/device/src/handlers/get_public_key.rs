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
                Ok(pk) => pk.as_ref().to_vec(),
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
