//! Key derivation using HKDF-SHA3-256 (Secp256k1/r1) or SHA3-256 hash (Ed25519).

// SHA3-256: Ledger SDK on device, RustCrypto for tests
#[cfg(feature = "device")]
mod sha3_impl {
	use ledger_device_sdk::hash::{sha3::Sha3_256 as LedgerSha3_256, HashInit};

	pub struct Sha3Hasher {
		inner: LedgerSha3_256,
		output: [u8; 32],
	}

	impl Sha3Hasher {
		pub fn new() -> Self {
			Self { inner: LedgerSha3_256::new(), output: [0u8; 32] }
		}

		pub fn update(&mut self, data: &[u8]) {
			let _ = self.inner.update(data);
		}

		pub fn finalize(mut self) -> [u8; 32] {
			let _ = self.inner.finalize(&mut self.output);
			self.output
		}

		pub fn hash(data: &[u8]) -> [u8; 32] {
			let mut hasher = Self::new();
			hasher.update(data);
			hasher.finalize()
		}
	}
}

#[cfg(not(feature = "device"))]
mod sha3_impl {
	use sha3::Digest;

	pub struct Sha3Hasher(sha3::Sha3_256);

	impl Sha3Hasher {
		pub fn new() -> Self {
			Self(sha3::Sha3_256::new())
		}

		pub fn update(&mut self, data: &[u8]) {
			Digest::update(&mut self.0, data);
		}

		pub fn finalize(self) -> [u8; 32] {
			let result = self.0.finalize();
			let mut arr = [0u8; 32];
			arr.copy_from_slice(&result);
			arr
		}

		pub fn hash(data: &[u8]) -> [u8; 32] {
			let mut hasher = Self::new();
			hasher.update(data);
			hasher.finalize()
		}
	}
}

use sha3_impl::Sha3Hasher;

#[derive(Debug, Clone, Copy, PartialEq, Default)]
#[repr(u8)]
pub enum Algorithm {
	#[default]
	Secp256k1 = 0x00,
	Ed25519 = 0x01,
	Secp256r1 = 0x06,
}

impl TryFrom<u8> for Algorithm {
	type Error = ();

	fn try_from(value: u8) -> Result<Self, Self::Error> {
		match value {
			0x00 => Ok(Algorithm::Secp256k1),
			0x01 => Ok(Algorithm::Ed25519),
			0x06 => Ok(Algorithm::Secp256r1),
			_ => Err(()),
		}
	}
}

// Curve orders for key validation
const SECP256K1_ORDER: [u8; 32] = [
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
	0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

const SECP256R1_ORDER: [u8; 32] = [
	0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

#[cfg(feature = "device")]
use ledger_device_sdk::ecc::{Secp256k1, SeedDerive};
#[cfg(feature = "device")]
use ledger_device_sdk::io::StatusWords;

/// BIP32 path: m/44'/12345'/0'/0'/0'
#[cfg(feature = "device")]
pub const KEETA_SEED_PATH: [u32; 5] = [
	0x8000002C, // 44'
	0x80003039, // 12345'
	0x80000000, // 0'
	0x80000000, // 0'
	0x80000000, // 0'
];

const HMAC_BLOCK_SIZE: usize = 136; // SHA3-256 rate
const MAX_DERIVATION_ATTEMPTS: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum KdfError {
	InvalidKeyMaterial,
}

/// Derive Keeta seed from Ledger master seed via BIP32 path.
#[cfg(feature = "device")]
pub fn derive_keeta_seed() -> [u8; 32] {
	let key = Secp256k1::derive_from_path(&KEETA_SEED_PATH);
	let mut seed = [0u8; 32];
	seed.copy_from_slice(&key.as_ref()[1..33]);
	seed
}

/// Parse 4-byte big-endian index from APDU data.
#[cfg(feature = "device")]
pub fn parse_index(data: &[u8]) -> Result<u32, StatusWords> {
	if data.len() < 4 {
		return Err(StatusWords::BadLen);
	}
	Ok(u32::from_be_bytes([data[0], data[1], data[2], data[3]]))
}

/// Combine seed (32 bytes) with index (4 bytes BE) into 36-byte input.
pub fn combine_seed_and_index(seed: &[u8; 32], index: u32) -> [u8; 36] {
	let mut combined = [0u8; 36];
	combined[..32].copy_from_slice(seed);
	combined[32..36].copy_from_slice(&index.to_be_bytes());
	combined
}

/// HMAC-SHA3-256 per RFC 2104.
fn hmac_sha3_256(key: &[u8], message: &[u8]) -> [u8; 32] {
	let mut k_prime = [0u8; HMAC_BLOCK_SIZE];
	if key.len() > HMAC_BLOCK_SIZE {
		let hash = Sha3Hasher::hash(key);
		k_prime[..32].copy_from_slice(&hash);
	} else {
		k_prime[..key.len()].copy_from_slice(key);
	}

	let mut ipad_key = [0x36u8; HMAC_BLOCK_SIZE];
	let mut opad_key = [0x5cu8; HMAC_BLOCK_SIZE];
	for i in 0..HMAC_BLOCK_SIZE {
		ipad_key[i] ^= k_prime[i];
		opad_key[i] ^= k_prime[i];
	}

	let mut inner = Sha3Hasher::new();
	inner.update(&ipad_key);
	inner.update(message);
	let inner_hash = inner.finalize();

	let mut outer = Sha3Hasher::new();
	outer.update(&opad_key);
	outer.update(&inner_hash);
	outer.finalize()
}

/// HKDF-Expand (RFC 5869) for 32 bytes output.
fn hkdf_sha3_expand_only(prk: &[u8], info: &[u8], output: &mut [u8; 32]) {
	if info.is_empty() {
		let t1 = hmac_sha3_256(prk, &[0x01]);
		output.copy_from_slice(&t1);
	} else {
		let mut msg_buf = [0u8; 128];
		assert!(info.len() < 128);
		msg_buf[..info.len()].copy_from_slice(info);
		msg_buf[info.len()] = 0x01;
		let t1 = hmac_sha3_256(prk, &msg_buf[..info.len() + 1]);
		output.copy_from_slice(&t1);
	}
}

fn is_nonzero(bytes: &[u8; 32]) -> bool {
	bytes.iter().any(|&b| b != 0)
}

fn bytes_less_than(a: &[u8; 32], b: &[u8; 32]) -> bool {
	for i in 0..32 {
		if a[i] < b[i] { return true; }
		if a[i] > b[i] { return false; }
	}
	false
}

fn is_valid_key(bytes: &[u8; 32], algorithm: Algorithm) -> bool {
	match algorithm {
		Algorithm::Secp256k1 => is_nonzero(bytes) && bytes_less_than(bytes, &SECP256K1_ORDER),
		Algorithm::Secp256r1 => is_nonzero(bytes) && bytes_less_than(bytes, &SECP256R1_ORDER),
		Algorithm::Ed25519 => true,
	}
}

fn apply_ed25519_clamping(key: &mut [u8; 32]) {
	key[0] &= 248;
	key[31] &= 127;
	key[31] |= 64;
}

/// Derive private key from seed and index.
/// - Secp256k1/r1: HKDF-SHA3-256 expand, validate < curve order, retry if needed
/// - Ed25519: SHA3-256 hash + clamping
pub fn derive_private_key(
	seed: &[u8; 32],
	index: u32,
	algorithm: Algorithm,
) -> Result<[u8; 32], KdfError> {
	let combined = combine_seed_and_index(seed, index);

	match algorithm {
		Algorithm::Ed25519 => {
			let mut key_bytes = Sha3Hasher::hash(&combined);
			apply_ed25519_clamping(&mut key_bytes);
			Ok(key_bytes)
		}
		Algorithm::Secp256k1 | Algorithm::Secp256r1 => {
			let mut key_bytes = [0u8; 32];
			hkdf_sha3_expand_only(&combined, &[], &mut key_bytes);

			if is_valid_key(&key_bytes, algorithm) {
				return Ok(key_bytes);
			}

			for attempt in 1..MAX_DERIVATION_ATTEMPTS {
				let mut attempt_input = [0u8; 40];
				attempt_input[..36].copy_from_slice(&combined);
				attempt_input[36..40].copy_from_slice(&attempt.to_be_bytes());

				hkdf_sha3_expand_only(&attempt_input, &[], &mut key_bytes);

				if is_valid_key(&key_bytes, algorithm) {
					return Ok(key_bytes);
				}
			}

			Err(KdfError::InvalidKeyMaterial)
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use hex_literal::hex;

	#[test]
	fn test_combine_seed_and_index() {
		let seed = [0x01u8; 32];
		let combined = combine_seed_and_index(&seed, 0x12345678);
		assert_eq!(&combined[..32], &seed);
		assert_eq!(&combined[32..], &[0x12, 0x34, 0x56, 0x78]);
	}

	#[test]
	fn test_combine_seed_and_index_zero() {
		let combined = combine_seed_and_index(&[0xFFu8; 32], 0);
		assert_eq!(&combined[32..], &[0, 0, 0, 0]);
	}

	#[test]
	fn test_combine_seed_and_index_max() {
		let combined = combine_seed_and_index(&[0xAAu8; 32], u32::MAX);
		assert_eq!(&combined[32..], &[0xFF, 0xFF, 0xFF, 0xFF]);
	}

	#[test]
	fn test_is_nonzero() {
		assert!(!is_nonzero(&[0u8; 32]));
		let mut one = [0u8; 32];
		one[31] = 1;
		assert!(is_nonzero(&one));
	}

	#[test]
	fn test_bytes_less_than() {
		let a = [0x00u8; 32];
		let b = [0x01u8; 32];
		assert!(bytes_less_than(&a, &b));
		assert!(!bytes_less_than(&b, &a));
		assert!(!bytes_less_than(&a, &a));
	}

	#[test]
	fn test_is_valid_key_secp256k1() {
		assert!(!is_valid_key(&[0u8; 32], Algorithm::Secp256k1));
		let mut valid = [0u8; 32];
		valid[31] = 1;
		assert!(is_valid_key(&valid, Algorithm::Secp256k1));
		assert!(!is_valid_key(&SECP256K1_ORDER, Algorithm::Secp256k1));
	}

	#[test]
	fn test_is_valid_key_secp256r1() {
		assert!(!is_valid_key(&[0u8; 32], Algorithm::Secp256r1));
		assert!(!is_valid_key(&SECP256R1_ORDER, Algorithm::Secp256r1));
	}

	#[test]
	fn test_is_valid_key_ed25519() {
		assert!(is_valid_key(&[0u8; 32], Algorithm::Ed25519));
		assert!(is_valid_key(&[0xFFu8; 32], Algorithm::Ed25519));
	}

	#[test]
	fn test_ed25519_clamping() {
		let mut zero = [0u8; 32];
		apply_ed25519_clamping(&mut zero);
		assert_eq!(zero[0] & 0x07, 0);
		assert_eq!(zero[31] & 0x80, 0);
		assert_eq!(zero[31] & 0x40, 64);

		let mut ones = [0xFFu8; 32];
		apply_ed25519_clamping(&mut ones);
		assert_eq!(ones[0], 0xF8);
		assert_eq!(ones[31], 0x7F);
	}

	#[test]
	fn test_derive_private_key_deterministic() {
		let seed = [0x42u8; 32];
		let key1 = derive_private_key(&seed, 0, Algorithm::Secp256k1).unwrap();
		let key2 = derive_private_key(&seed, 0, Algorithm::Secp256k1).unwrap();
		assert_eq!(key1, key2);
		assert_ne!(key1, derive_private_key(&seed, 1, Algorithm::Secp256k1).unwrap());
	}

	#[test]
	fn test_derive_private_key_different_seeds() {
		let key1 = derive_private_key(&[0x01u8; 32], 0, Algorithm::Secp256k1).unwrap();
		let key2 = derive_private_key(&[0x02u8; 32], 0, Algorithm::Secp256k1).unwrap();
		assert_ne!(key1, key2);
	}

	#[test]
	fn test_derive_private_key_all_algorithms() {
		let seed = [0x42u8; 32];
		let k1 = derive_private_key(&seed, 0, Algorithm::Secp256k1).unwrap();
		let ed = derive_private_key(&seed, 0, Algorithm::Ed25519).unwrap();
		let r1 = derive_private_key(&seed, 0, Algorithm::Secp256r1).unwrap();

		assert!(is_nonzero(&k1));
		assert!(is_nonzero(&ed));
		assert!(is_nonzero(&r1));
		assert_eq!(k1, r1); // Same HKDF output
		assert_ne!(ed, k1); // Ed25519 uses hash, not HKDF

		// Ed25519 clamped
		assert_eq!(ed[0] & 0x07, 0);
		assert_eq!(ed[31] & 0x80, 0);
		assert_eq!(ed[31] & 0x40, 64);
	}

	// HMAC-SHA3-256 test vectors
	#[test]
	fn test_hmac_sha3_256_nist_vector_1() {
		let result = hmac_sha3_256(&[0x0bu8; 20], b"Hi There");
		assert_eq!(result, hex!("ba851923 10dffa96 e2a3a40e 69774351 140bb718 5e1202cd cc917589 f95e16bb"));
	}

	#[test]
	fn test_hmac_sha3_256_nist_vector_2() {
		let result = hmac_sha3_256(b"Jefe", b"what do ya want for nothing?");
		assert_eq!(result, hex!("c7d4072e 788877ae 3596bbb0 da73b887 c9171f93 095b294a e857fbe2 645e1ba5"));
	}

	#[test]
	fn test_hmac_sha3_256_nist_vector_3() {
		let result = hmac_sha3_256(&[0xaau8; 20], &[0xddu8; 50]);
		assert_eq!(result, hex!("84ec7912 4a271078 65cedd8b d82da996 5e5ed8c3 7b0ac980 05a7f39e d58a4207"));
	}

	#[test]
	fn test_hmac_sha3_256_nist_keylen_less_than_blocklen() {
		let key = hex!("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
		let result = hmac_sha3_256(&key, b"Sample message for keylen<blocklen");
		assert_eq!(result, hex!("4fe8e202c4f058e8dddc23d8c34e467343e23555e24fc2f025d598f558f67205"));
	}

	#[test]
	fn test_hmac_sha3_256_consistency() {
		let h1 = hmac_sha3_256(&[0x0bu8; 20], b"Hi There");
		let h2 = hmac_sha3_256(&[0x0bu8; 20], b"Hi There");
		assert_eq!(h1, h2);
	}

	// Wycheproof vectors (subset)
	fn wycheproof(key: &[u8], msg: &[u8], expected: &[u8; 32]) {
		assert_eq!(&hmac_sha3_256(key, msg), expected);
	}

	#[test]
	fn test_hmac_sha3_256_wycheproof_all() {
		// Empty message
		wycheproof(
			&hex!("1e225cafb90339bba1b24076d4206c3e79c355805d851682bc818baa4f5a7779"),
			&[],
			&hex!("a3c58470afa8835d6e2357fb7b1cd07f8c4bc4c7874ca59d83163f046a9e227e"),
		);
		// 1-byte
		wycheproof(
			&hex!("8159fd15133cd964c9a6964c94f0ea269a806fd9f43f0da58b6cd1b33d189b2a"),
			&hex!("77"),
			&hex!("f709a35d41e82e36955512bf5fc1af0c1a9c580ff8fc3199bcb7454027029282"),
		);
		// 16-byte
		wycheproof(
			&hex!("6fa353868c82e5deeedac7f09471a61bf749ab5498239e947e012eee3c82d7c4"),
			&hex!("aeed3e4d4cb9bbb60d482e98c126c0f5"),
			&hex!("4c5198e69a42db2d77aae9975c96429970a4bc64dd906d8cb16883a216a3f304"),
		);
		// 32-byte
		wycheproof(
			&hex!("186e248ad824e1eb93329a7fdcd565b6cb4eaf3f85b90b910777128d8c538d27"),
			&hex!("92ef9ff52f46eccc7e38b9ee19fd2de3b37726c8e6ce9e1b96db5dda4c317902"),
			&hex!("d565faa179be14d8c6679e00235fda9db5b4bc13c00b876be62cf61c30dd8392"),
		);
		// 128-bit key
		wycheproof(
			&hex!("a349ac0a9f9f74e48e099cc3dbf9a9c9"),
			&[],
			&hex!("ee8234ca22b6cbd87cc2ba492ecea39aebc634032998965689d393e2d4f88653"),
		);
		// 520-bit key (> block size)
		wycheproof(
			&hex!("8a0c46eb8a2959e39865330079763341e7439dab149694ee57e0d61ec73d947e1d5301cd974e18a5e0d1cf0d2c37e8aadd9fd589d57ef32e47024a99bc3f70c077"),
			&[],
			&hex!("7a1ea05873f754f9993062243474d3874f4fffa823ce16a804b22cb101a5b100"),
		);
	}

	// HKDF tests
	#[test]
	fn test_hkdf_expand_only_deterministic() {
		let mut o1 = [0u8; 32];
		let mut o2 = [0u8; 32];
		hkdf_sha3_expand_only(&[0x42u8; 36], &[], &mut o1);
		hkdf_sha3_expand_only(&[0x42u8; 36], &[], &mut o2);
		assert_eq!(o1, o2);
	}

	#[test]
	fn test_hkdf_different_prk() {
		let mut o1 = [0u8; 32];
		let mut o2 = [0u8; 32];
		hkdf_sha3_expand_only(&[0x01u8; 36], &[], &mut o1);
		hkdf_sha3_expand_only(&[0x02u8; 36], &[], &mut o2);
		assert_ne!(o1, o2);
	}

	#[test]
	fn test_hmac_sha3_256_long_key() {
		// Test HMAC with key > block_size (136 bytes) - key gets hashed per RFC 2104
		// Expected value verified against Python's standard hmac library
		let key = [0xab; 150]; // 150 > 136 byte block size
		let msg = b"test message";
		let result = hmac_sha3_256(&key, msg);
		assert_eq!(result, hex!("5e1fcaa4db0d985a79980ffe9bc8b11ba0c0540d5c2d7aecf45fd107c8992ea0"));
	}

	// node-rs compatibility
	#[test]
	fn test_derive_secp256k1_matches_node_rs() {
		use keetanetwork_crypto::kdf::KdfAlgorithm;
		let seed = hex!("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
		let our_key = derive_private_key(&seed, 0, Algorithm::Secp256k1).unwrap();
		let node_key: [u8; 32] = KdfAlgorithm::HkdfSha3_256.expand_only_array(&combine_seed_and_index(&seed, 0), &[]).unwrap();
		assert_eq!(our_key, node_key);
	}

	#[test]
	fn test_derive_secp256k1_matches_node_rs_various_indices() {
		use keetanetwork_crypto::kdf::KdfAlgorithm;
		let seed = hex!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
		for index in [0u32, 1, 100, 1000, u32::MAX] {
			let our_key = derive_private_key(&seed, index, Algorithm::Secp256k1).unwrap();
			let node_key: [u8; 32] = KdfAlgorithm::HkdfSha3_256.expand_only_array(&combine_seed_and_index(&seed, index), &[]).unwrap();
			assert_eq!(our_key, node_key);
		}
	}

	#[test]
	fn test_derive_secp256r1_matches_node_rs() {
		use keetanetwork_crypto::kdf::KdfAlgorithm;
		let seed = hex!("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210");
		let our_key = derive_private_key(&seed, 42, Algorithm::Secp256r1).unwrap();
		let node_key: [u8; 32] = KdfAlgorithm::HkdfSha3_256.expand_only_array(&combine_seed_and_index(&seed, 42), &[]).unwrap();
		assert_eq!(our_key, node_key);
	}

	#[test]
	fn test_derive_ed25519_matches_node_rs() {
		use keetanetwork_crypto::hash::hash_array;
		let seed = hex!("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
		let our_key = derive_private_key(&seed, 0, Algorithm::Ed25519).unwrap();
		let mut node_key: [u8; 32] = hash_array(&combine_seed_and_index(&seed, 0), None).unwrap();
		node_key[0] &= 248;
		node_key[31] &= 127;
		node_key[31] |= 64;
		assert_eq!(our_key, node_key);
	}

	#[test]
	fn test_derive_ed25519_matches_node_rs_various_indices() {
		use keetanetwork_crypto::hash::hash_array;
		let seed = hex!("cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe");
		for index in [0u32, 1, 100, 1000, u32::MAX] {
			let our_key = derive_private_key(&seed, index, Algorithm::Ed25519).unwrap();
			let mut node_key: [u8; 32] = hash_array(&combine_seed_and_index(&seed, index), None).unwrap();
			node_key[0] &= 248;
			node_key[31] &= 127;
			node_key[31] |= 64;
			assert_eq!(our_key, node_key);
		}
	}

	#[test]
	fn test_derive_all_algorithms_match_node_rs() {
		use keetanetwork_crypto::hash::hash_array;
		use keetanetwork_crypto::kdf::KdfAlgorithm;
		let seeds = [
			hex!("0000000000000000000000000000000000000000000000000000000000000001"),
			hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
			hex!("a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
		];
		for seed in &seeds {
			for index in [0u32, 1, 255, 65535] {
				let combined = combine_seed_and_index(seed, index);
				let node_k1: [u8; 32] = KdfAlgorithm::HkdfSha3_256.expand_only_array(&combined, &[]).unwrap();
				assert_eq!(derive_private_key(seed, index, Algorithm::Secp256k1).unwrap(), node_k1);
				assert_eq!(derive_private_key(seed, index, Algorithm::Secp256r1).unwrap(), node_k1);
				let mut node_ed: [u8; 32] = hash_array(&combined, None).unwrap();
				node_ed[0] &= 248;
				node_ed[31] &= 127;
				node_ed[31] |= 64;
				assert_eq!(derive_private_key(seed, index, Algorithm::Ed25519).unwrap(), node_ed);
			}
		}
	}
}
