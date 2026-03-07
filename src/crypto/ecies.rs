//! ECIES-secp256k1 decryption (ecies-geth compatible).
//!
//! Wire format: [ephemeral_pk (65)] [iv (16)] [ciphertext (N)] [hmac (32)]

use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;

pub const ECIES_OVERHEAD: usize = 113;
pub const MAX_ECIES_BUFFER: usize = 512;

type Aes128Ctr = Ctr128BE<Aes128>;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum EciesError {
	InputTooShort,
	EcdhFailed,
	HmacMismatch,
	DecryptionFailed,
}

fn aes128_ctr_decrypt(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) -> Result<(), EciesError> {
	let mut cipher = Aes128Ctr::new_from_slices(key, iv).map_err(|_| EciesError::DecryptionFailed)?;
	cipher.apply_keystream(data);
	Ok(())
}

fn ct_eq(a: &[u8; 32], b: &[u8]) -> bool {
	if b.len() != 32 {
		return false;
	}
	let mut diff = 0u8;
	for i in 0..32 {
		diff |= a[i] ^ b[i];
	}
	diff == 0
}

fn sha256(data: &[u8]) -> [u8; 32] {
	use sha2::Digest;
	let mut hasher = sha2::Sha256::new();
	hasher.update(data);
	let result = hasher.finalize();
	let mut arr = [0u8; 32];
	arr.copy_from_slice(&result);
	arr
}

fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
	use sha2::Digest;
	const BLOCK_SIZE: usize = 64;
	let mut k_ipad = [0x36u8; BLOCK_SIZE];
	let mut k_opad = [0x5cu8; BLOCK_SIZE];
	for i in 0..32 {
		k_ipad[i] ^= key[i];
		k_opad[i] ^= key[i];
	}

	let mut inner = sha2::Sha256::new();
	inner.update(&k_ipad);
	inner.update(data);
	let inner_hash = inner.finalize();

	let mut outer = sha2::Sha256::new();
	outer.update(&k_opad);
	outer.update(&inner_hash);
	let result = outer.finalize();

	let mut arr = [0u8; 32];
	arr.copy_from_slice(&result);
	arr
}

/// Counter-based KDF: SHA-256(0x00000001 || shared_secret)
fn kdf(shared_secret: &[u8; 32]) -> ([u8; 16], [u8; 32]) {
	let mut input = [0u8; 36];
	input[3] = 1;
	input[4..36].copy_from_slice(shared_secret);

	let kdf_output = sha256(&input);

	let mut encryption_key = [0u8; 16];
	encryption_key.copy_from_slice(&kdf_output[0..16]);
	let mac_key = sha256(&kdf_output[16..32]);

	(encryption_key, mac_key)
}

fn decrypt_with_shared_secret(
	shared_secret: &[u8; 32],
	input: &[u8],
	output: &mut [u8],
) -> Result<usize, EciesError> {
	if input.len() < ECIES_OVERHEAD {
		return Err(EciesError::InputTooShort);
	}

	let plaintext_len = input.len() - ECIES_OVERHEAD;
	if output.len() < plaintext_len {
		return Err(EciesError::DecryptionFailed);
	}

	let hmac_start = input.len() - 32;
	let iv_and_ciphertext = &input[65..hmac_start];
	let received_hmac = &input[hmac_start..];
	let iv = &iv_and_ciphertext[0..16];
	let ciphertext = &iv_and_ciphertext[16..];

	let (encryption_key, mac_key) = kdf(shared_secret);

	let computed_hmac = hmac_sha256(&mac_key, iv_and_ciphertext);
	if !ct_eq(&computed_hmac, received_hmac) {
		return Err(EciesError::HmacMismatch);
	}

	let mut iv_arr = [0u8; 16];
	iv_arr.copy_from_slice(iv);
	output[..plaintext_len].copy_from_slice(ciphertext);
	aes128_ctr_decrypt(&encryption_key, &iv_arr, &mut output[..plaintext_len])?;

	Ok(plaintext_len)
}

#[cfg(feature = "device")]
pub fn ecies_decrypt(
	private_key: &[u8; 32],
	input: &[u8],
	output: &mut [u8],
) -> Result<usize, EciesError> {
	use ledger_device_sdk::ecc::Secp256k1;

	if input.len() < ECIES_OVERHEAD {
		return Err(EciesError::InputTooShort);
	}

	let ephemeral_pk = &input[0..65];
	let secret = Secp256k1::from(private_key);
	let shared_secret = secret.ecdh(ephemeral_pk).map_err(|_| EciesError::EcdhFailed)?;

	decrypt_with_shared_secret(&shared_secret, input, output)
}

#[cfg(test)]
mod tests {
	use super::*;
	use hex_literal::hex;

	#[test]
	fn test_ecdh_shared_secret() {
		use keetanetwork_crypto::algorithms::secp256k1::Secp256k1PrivateKey;
		use keetanetwork_crypto::algorithms::PrivateKey;
		use keetanetwork_crypto::operations::encryption::KeyExchange;

		let key_a = Secp256k1PrivateKey::try_from(
			hex!("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef").as_slice(),
		)
		.unwrap();
		let key_b = Secp256k1PrivateKey::try_from(
			hex!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef").as_slice(),
		)
		.unwrap();

		let pub_a = key_a.as_public_key();
		let pub_b = key_b.as_public_key();

		let shared_ab = key_a.ecdh(&pub_b).unwrap();
		let shared_ba = key_b.ecdh(&pub_a).unwrap();

		assert_eq!(shared_ab.len(), 32);
		assert_eq!(shared_ab, shared_ba, "ECDH must be symmetric");

		let shared_ab_2 = key_a.ecdh(&pub_b).unwrap();
		assert_eq!(shared_ab, shared_ab_2, "ECDH must be deterministic");

		assert!(shared_ab.iter().any(|&b| b != 0), "shared secret must be non-zero");
	}

	#[test]
	fn test_input_too_short() {
		let mut output = [0u8; 256];
		let short_input = [0u8; 112];
		let result = decrypt_with_shared_secret(&[0u8; 32], &short_input, &mut output);
		assert_eq!(result, Err(EciesError::InputTooShort));
	}

	#[test]
	fn test_decrypt_various_sizes() {
		use keetanetwork_crypto::algorithms::ecies::{Ecies, EciesSecp256k1};
		use keetanetwork_crypto::algorithms::secp256k1::Secp256k1PrivateKey;
		use keetanetwork_crypto::algorithms::PrivateKey;
		use keetanetwork_crypto::operations::encryption::KeyExchange;

		let private_key = Secp256k1PrivateKey::try_from(
			hex!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef").as_slice(),
		)
		.unwrap();
		let public_key = private_key.as_public_key();

		let test_messages: &[&[u8]] = &[
			b"",
			b"a",
			b"Hello World!",
			&[0x42u8; 100],
			&[0xFFu8; 399],
		];

		for msg in test_messages {
			let ciphertext = EciesSecp256k1::encrypt(&public_key, *msg).unwrap();

			let ephemeral_pk = keetanetwork_crypto::algorithms::secp256k1::Secp256k1PublicKey::try_from(
				&ciphertext[0..65],
			)
			.unwrap();
			let shared_secret_vec = private_key.ecdh(&ephemeral_pk).unwrap();
			let mut shared_secret = [0u8; 32];
			shared_secret.copy_from_slice(&shared_secret_vec);

			let mut output = [0u8; 512];
			let len =
				decrypt_with_shared_secret(&shared_secret, &ciphertext, &mut output).unwrap();
			assert_eq!(&output[..len], *msg);
		}
	}

	#[test]
	fn test_tampered_ciphertext_rejected() {
		use keetanetwork_crypto::algorithms::ecies::{Ecies, EciesSecp256k1};
		use keetanetwork_crypto::algorithms::secp256k1::Secp256k1PrivateKey;
		use keetanetwork_crypto::algorithms::PrivateKey;
		use keetanetwork_crypto::operations::encryption::KeyExchange;

		let private_key = Secp256k1PrivateKey::try_from(
			hex!("abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd").as_slice(),
		)
		.unwrap();
		let public_key = private_key.as_public_key();

		let plaintext = b"Do not tamper with me";
		let mut ciphertext = EciesSecp256k1::encrypt(&public_key, plaintext).unwrap();

		let ephemeral_pk = keetanetwork_crypto::algorithms::secp256k1::Secp256k1PublicKey::try_from(
			&ciphertext[0..65],
		)
		.unwrap();
		let shared_secret_vec = private_key.ecdh(&ephemeral_pk).unwrap();
		let mut shared_secret = [0u8; 32];
		shared_secret.copy_from_slice(&shared_secret_vec);

		let mid = 65 + 16 + 5;
		ciphertext[mid] ^= 0xFF;

		let mut output = [0u8; 256];
		let result = decrypt_with_shared_secret(&shared_secret, &ciphertext, &mut output);
		assert_eq!(result, Err(EciesError::HmacMismatch));
	}
}
