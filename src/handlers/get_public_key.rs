//! GET_PUBLIC_KEY handler (INS 0x01)
//!
//! Request: P1=display, P2=algorithm, Data=[index:4BE]
//! Response: [pubkey_len:1][pubkey][address_len:1][address]

use super::common::derive_pubkey_and_address;
use crate::crypto::{parse_index, Algorithm, MAX_ADDRESS_LEN};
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

	// Derive public key and address
	let mut address_buf = [0u8; MAX_ADDRESS_LEN];
	let (pubkey_bytes, pubkey_len, address_len) =
		derive_pubkey_and_address(index, algorithm, &mut address_buf)?;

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
