//! Keeta address encoding: `keeta_{base32(key_type || raw_key || checksum)}`.
//! Mirrors node-rs `format_public_key_string(key_data, key_type)`.

use super::kdf::sha3_impl::Sha3Hasher;
use base32ct::{Base32Unpadded, Encoding};

pub const ADDRESS_PREFIX: &[u8] = b"keeta_";
pub const CHECKSUM_LEN: usize = 5;
pub const MAX_ADDRESS_LEN: usize = 72;

/// Returns the length of the generated address.
pub fn generate_address(raw_key: &[u8], key_type: u8, output: &mut [u8]) -> usize {
	// Build data to encode: key_type || raw_key || checksum[0..CHECKSUM_LEN]
	let mut data = [0u8; 64];
	data[0] = key_type;

	let key_len = raw_key.len();
	data[1..1 + key_len].copy_from_slice(raw_key);

	// Calculate checksum: SHA3-256(key_type || raw_key)
	let checksum = Sha3Hasher::hash(&data[..1 + key_len]);

	// Append the truncated checksum
	let data_len = 1 + key_len + CHECKSUM_LEN;
	data[1 + key_len..data_len].copy_from_slice(&checksum[..CHECKSUM_LEN]);

	// Write prefix
	let prefix_len = ADDRESS_PREFIX.len();
	output[..prefix_len].copy_from_slice(ADDRESS_PREFIX);

	// Base32 encode the data (RFC4648 lowercase, no padding)
	let encoded = Base32Unpadded::encode(&data[..data_len], &mut output[prefix_len..]).unwrap();
	prefix_len + encoded.len()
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

		let len = generate_address(&pubkey, 0x00, &mut output);
		let address = core::str::from_utf8(&output[..len]).unwrap();

		// Format: keeta_ prefix + base32
		assert!(address.starts_with("keeta_"));
		assert!(address
			.chars()
			.skip(6)
			.all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c)));

		// Different key types produce different addresses
		let mut output_r1 = [0u8; MAX_ADDRESS_LEN];
		let len_r1 = generate_address(&pubkey, 0x06, &mut output_r1);
		assert_ne!(&output[..len], &output_r1[..len_r1]);
	}

	#[test]
	fn test_generate_address_ed25519() {
		let pubkey = [0x03u8; 32];
		let mut output = [0u8; MAX_ADDRESS_LEN];

		let len = generate_address(&pubkey, 0x01, &mut output);

		assert!(output[..len].starts_with(b"keeta_"));
		// Ed25519 (32-byte key) produces shorter address than secp (33-byte)
		assert!(len >= 58 && len <= 70);
	}
}
