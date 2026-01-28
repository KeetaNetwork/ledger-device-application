//! Keeta address encoding: `keeta_{base32(key_type || pubkey || checksum[0..5])}`

use super::kdf::sha3_impl::Sha3Hasher;
use super::params::Algorithm;
use base32ct::{Base32Unpadded, Encoding};

pub const MAX_ADDRESS_LEN: usize = 72;

/// Returns the length of the generated address.
pub fn generate_address(pubkey: &[u8], algorithm: Algorithm, output: &mut [u8]) -> usize {
	// Key type for address encoding matches Algorithm discriminant values
	let key_type = algorithm as u8;

	// Build data to encode: key_type || pubkey || checksum[0..5]
	let mut data = [0u8; 64];
	data[0] = key_type;
	let pubkey_len = pubkey.len();
	data[1..1 + pubkey_len].copy_from_slice(pubkey);

	// Calculate checksum: SHA3-256(key_type || pubkey)
	let checksum = Sha3Hasher::hash(&data[..1 + pubkey_len]);

	// Append first 5 bytes of checksum
	let data_len = 1 + pubkey_len + 5;
	data[1 + pubkey_len..data_len].copy_from_slice(&checksum[..5]);

	// Write prefix
	let prefix = b"keeta_";
	output[..6].copy_from_slice(prefix);

	// Base32 encode the data (RFC4648 lowercase, no padding)
	let encoded = Base32Unpadded::encode(&data[..data_len], &mut output[6..]).unwrap();

	6 + encoded.len()
}

/// Compress secp pubkey to 33-byte format.
/// Handles 65-byte uncompressed (0x04 prefix) or already-compressed 33-byte keys.
pub fn compress_pubkey(uncompressed: &[u8], compressed: &mut [u8; 33]) {
	if uncompressed.len() == 65 && uncompressed[0] == 0x04 {
		compressed[1..33].copy_from_slice(&uncompressed[1..33]);
		compressed[0] = if uncompressed[64] & 0x01 == 1 {
			0x03
		} else {
			0x02
		};
	} else if uncompressed.len() == 33 {
		compressed.copy_from_slice(uncompressed);
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use hex_literal::hex;

	#[test]
	fn test_compress_pubkey() {
		let mut compressed = [0u8; 33];

		// Even y -> prefix 0x02
		let mut uncompressed = [0x04u8; 65];
		uncompressed[64] = 0x40;
		compress_pubkey(&uncompressed, &mut compressed);
		assert_eq!(compressed[0], 0x02);
		assert_eq!(&compressed[1..], &uncompressed[1..33]);

		// Odd y -> prefix 0x03
		uncompressed[64] = 0x41;
		compress_pubkey(&uncompressed, &mut compressed);
		assert_eq!(compressed[0], 0x03);
	}

	#[test]
	fn test_generate_address() {
		let pubkey = hex!("02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
		let mut output = [0u8; MAX_ADDRESS_LEN];

		let len = generate_address(&pubkey, Algorithm::Secp256k1, &mut output);
		let address = core::str::from_utf8(&output[..len]).unwrap();

		// Format: keeta_ prefix + base32
		assert!(address.starts_with("keeta_"));
		assert!(address
			.chars()
			.skip(6)
			.all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c)));

		// Different algorithms produce different addresses
		let mut output_r1 = [0u8; MAX_ADDRESS_LEN];
		let len_r1 = generate_address(&pubkey, Algorithm::Secp256r1, &mut output_r1);
		assert_ne!(&output[..len], &output_r1[..len_r1]);
	}

	#[test]
	fn test_generate_address_ed25519() {
		let pubkey = [0x03u8; 32];
		let mut output = [0u8; MAX_ADDRESS_LEN];

		let len = generate_address(&pubkey, Algorithm::Ed25519, &mut output);

		assert!(output[..len].starts_with(b"keeta_"));
		// Ed25519 (32-byte key) produces shorter address than secp (33-byte)
		assert!(len >= 58 && len <= 70);
	}
}
