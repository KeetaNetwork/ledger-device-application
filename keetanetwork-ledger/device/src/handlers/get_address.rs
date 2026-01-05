//! GET_ADDRESS command handler (INS 0x02)
//!
//! Derives a key from the given BIP32 path and returns the public key
//! and formatted Keeta address.
//!
//! ## Request
//! - P1: Display flag
//!   - 0x00: Don't display on screen
//!   - 0x01: Display address for user verification
//! - P2: Algorithm
//!   - 0x00: secp256k1
//!   - 0x01: Ed25519
//!   - 0x06: secp256r1
//! - Data: BIP32 path (5 x 4 bytes, big-endian)
//!
//! ## Response
//! - Public key length (1 byte)
//! - Public key (32-33 bytes depending on algorithm)
//! - Address length (1 byte)
//! - Address string (keeta_...)

use alloc::string::String;
use alloc::vec::Vec;
use ledger_device_sdk::io::{Comm, Reply, StatusWords};

use crate::app::{Algorithm, KeetaApp};
use crate::crypto::keys::derive_key_pair;
use crate::ui::address::display_address;
use crate::utils::bip32::parse_bip32_path;
use crate::utils::address::format_keeta_address;

/// Handle GET_ADDRESS command
pub fn handle_get_address(app: &mut KeetaApp, comm: &mut Comm) -> Result<(), Reply> {
    let apdu = comm.get_apdu_metadata();

    // Parse P1: display flag
    let display = apdu.p1 != 0x00;

    // Parse P2: algorithm
    let algorithm = Algorithm::try_from(apdu.p2)?;

    // Get APDU data (BIP32 path)
    let data = comm.get_data()?;

    // Parse BIP32 path (5 levels, 4 bytes each)
    if data.len() < 20 {
        return Err(StatusWords::BadLen.into());
    }

    let path = parse_bip32_path(&data[..20])?;

    // Derive key pair
    let (private_key, public_key) = derive_key_pair(algorithm, &path)?;

    // Format Keeta address
    let address = format_keeta_address(algorithm, &public_key)?;

    // If display requested, show on screen and wait for confirmation
    if display {
        if !display_address(&address, algorithm) {
            // User rejected
            return Err(StatusWords::UserCancelled.into());
        }
    }

    // Build response
    // Public key length
    comm.append(&[public_key.len() as u8]);
    // Public key bytes
    comm.append(&public_key);
    // Address length
    comm.append(&[address.len() as u8]);
    // Address string
    comm.append(address.as_bytes());

    Ok(())
}
