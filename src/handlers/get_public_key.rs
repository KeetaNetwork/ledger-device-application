//! GET_PUBLIC_KEY handler (INS 0x01)
//!
//! Request: P1=display, P2=algorithm, Data=[index:4BE]
//! Response: [pubkey_len:1][pubkey][address_len:1][address]

use crate::crypto::{
	derive_keeta_seed, derive_private_key, generate_address, parse_index, Algorithm, MAX_ADDRESS_LEN,
};
use ledger_device_sdk::ecc::{Ed25519, Secp256k1, Secp256r1};
use ledger_device_sdk::io::{Comm, Reply, StatusWords};
use ledger_device_sdk::nbgl::NbglAddressReview;

pub fn handler_get_public_key(comm: &mut Comm, display: bool) -> Result<(), Reply> {
	let header = comm.get_apdu_metadata();
	let p2 = header.p2;
	let data = comm.get_data()?;

	// Parse algorithm from P2
	let algorithm = Algorithm::try_from(p2).map_err(|_| StatusWords::BadP1P2)?;

	// Parse index from data
	let index = parse_index(data)?;

	// Derive Keeta seed from Ledger master seed
	let seed = derive_keeta_seed()?;

	// Derive private key using HKDF
	let private_key = derive_private_key(&seed, index, algorithm).map_err(|_| StatusWords::Unknown)?;

	// Get public key based on algorithm (use stack allocation, no heap)
	let mut pubkey_bytes = [0u8; 33];
	let pubkey_len = match algorithm {
		Algorithm::Secp256k1 => {
			let secret = Secp256k1::from(&private_key);
			let pubkey = secret.public_key().map_err(|_| StatusWords::Unknown)?;
			compress_secp_pubkey(&pubkey.pubkey, &mut pubkey_bytes);
			33
		}
		Algorithm::Ed25519 => {
			let secret = Ed25519::from(&private_key);
			let pubkey = secret.public_key().map_err(|_| StatusWords::Unknown)?;
			pubkey_bytes[..32].copy_from_slice(&pubkey.pubkey[..32]);
			32
		}
		Algorithm::Secp256r1 => {
			let secret = Secp256r1::from(&private_key);
			let pubkey = secret.public_key().map_err(|_| StatusWords::Unknown)?;
			compress_secp_pubkey(&pubkey.pubkey, &mut pubkey_bytes);
			33
		}
	};

	// Generate address
	let mut address_buf = [0u8; MAX_ADDRESS_LEN];
	let pubkey_slice = &pubkey_bytes[..pubkey_len];
	let address_len = generate_address(pubkey_slice, algorithm, &mut address_buf);

	// Display on device if requested
	if display {
		// Convert address bytes to string slice for display
		let address_str =
			core::str::from_utf8(&address_buf[..address_len]).map_err(|_| StatusWords::Unknown)?;

		// Show address review screen and wait for user confirmation
		let approved = NbglAddressReview::new()
			.review_title("Verify Keeta Address")
			.show(address_str);

		if !approved {
			return Err(StatusWords::UserCancelled.into());
		}
	}

	// Build response: pubkey_len || pubkey || address_len || address
	comm.append(&[pubkey_len as u8]);
	comm.append(&pubkey_bytes[..pubkey_len]);
	comm.append(&[address_len as u8]);
	comm.append(&address_buf[..address_len]);

	Ok(())
}

fn compress_secp_pubkey(uncompressed: &[u8], compressed: &mut [u8; 33]) {
	if uncompressed.len() == 65 && uncompressed[0] == 0x04 {
		compressed[1..33].copy_from_slice(&uncompressed[1..33]);
		compressed[0] = if uncompressed[64] & 0x01 == 1 {
			0x03
		} else {
			0x02
		};
	} else if uncompressed.len() == 33 {
		compressed.copy_from_slice(uncompressed);
	} else {
		let len = uncompressed.len().min(33);
		compressed[..len].copy_from_slice(&uncompressed[..len]);
	}
}
