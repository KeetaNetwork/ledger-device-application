//! Shared utilities for signing handlers

use crate::crypto::{
	compress_pubkey, derive_keeta_seed, derive_private_key, generate_address, Algorithm, MAX_ADDRESS_LEN,
	MAX_DER_SIG_LEN,
};
use ledger_device_sdk::ecc::{Ed25519, Secp256k1, Secp256r1};
use ledger_device_sdk::io::{Reply, StatusWords};
use ledger_device_sdk::sys::{cx_edwards_compress_point_no_throw, CX_CURVE_Ed25519, CX_OK};

/// Static buffer for signer address string
static mut SIGNER_ADDR_BUF: [u8; MAX_ADDRESS_LEN] = [0; MAX_ADDRESS_LEN];
/// Length of the signer address in the buffer
static mut SIGNER_ADDR_LEN: usize = 0;

/// Derive public key and address from index and algorithm.
/// Returns (pubkey_bytes, pubkey_len, address_len).
/// The address is written to the provided address_buf.
pub fn derive_pubkey_and_address(
	index: u32,
	algorithm: Algorithm,
	address_buf: &mut [u8; MAX_ADDRESS_LEN],
) -> Result<([u8; 33], usize, usize), Reply> {
	// Derive Keeta seed from Ledger master seed
	let seed = derive_keeta_seed()?;

	// Derive private key using HKDF
	let private_key = derive_private_key(&seed, index, algorithm).map_err(|_| StatusWords::Unknown)?;

	// Get public key based on algorithm
	let mut pubkey_bytes = [0u8; 33];
	let pubkey_len = match algorithm {
		Algorithm::Secp256k1 => {
			let secret = Secp256k1::from(&*private_key);
			let pubkey = secret.public_key().map_err(|_| StatusWords::Unknown)?;
			compress_pubkey(&pubkey.pubkey, &mut pubkey_bytes);
			33
		}
		Algorithm::Ed25519 => {
			let secret = Ed25519::from(&*private_key);
			let mut pubkey = secret.public_key().map_err(|_| StatusWords::Unknown)?;
			/*
			 * The `public_key()` method yields the uncompressed point `04 || X || Y`, RFC 8032
			 * however, we want the compressed Edwards point, which lands at bytes 1..33.
			 *
			 * Point encoding: https://datatracker.ietf.org/doc/html/rfc8032#section-5.1.2
			 * Key generation: https://datatracker.ietf.org/doc/html/rfc8032#section-5.1.5
			 */
			let err = unsafe {
				let pubkey_ptr = pubkey.pubkey.as_mut_ptr();
				let pubkey_len = pubkey.pubkey.len();
				cx_edwards_compress_point_no_throw(CX_CURVE_Ed25519, pubkey_ptr, pubkey_len)
			};
			if err != CX_OK {
				return Err(StatusWords::Unknown.into());
			}

			pubkey_bytes[..32].copy_from_slice(&pubkey.pubkey[1..33]);
			32
		}
		Algorithm::Secp256r1 => {
			let secret = Secp256r1::from(&*private_key);
			let pubkey = secret.public_key().map_err(|_| StatusWords::Unknown)?;
			compress_pubkey(&pubkey.pubkey, &mut pubkey_bytes);
			33
		}
	};

	// Generate address (key type = algorithm discriminant)
	let address_len = generate_address(&pubkey_bytes[..pubkey_len], algorithm as u8, address_buf);
	Ok((pubkey_bytes, pubkey_len, address_len))
}

/// Derive the signer's address from index and algorithm, storing it in a static buffer.
/// Must be called before any review screens are shown.
pub fn derive_signer_address(index: u32, algorithm: Algorithm) -> Result<(), Reply> {
	unsafe {
		let (_, _, address_len) = derive_pubkey_and_address(index, algorithm, &mut *(&raw mut SIGNER_ADDR_BUF))?;
		*(&raw mut SIGNER_ADDR_LEN) = address_len;
	}
	Ok(())
}

/// Get the signer address as a string reference.
/// Must be called after derive_signer_address().
pub fn get_signer_address_str() -> &'static str {
	unsafe {
		let buf: &[u8; MAX_ADDRESS_LEN] = &*(&raw const SIGNER_ADDR_BUF);
		let len = *(&raw const SIGNER_ADDR_LEN);
		core::str::from_utf8_unchecked(&buf[..len])
	}
}

/// Signing phase from P1
#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum SignPhase {
	First = 0x00,
	Add = 0x01,
	Last = 0x02,
}

impl TryFrom<u8> for SignPhase {
	type Error = StatusWords;

	fn try_from(value: u8) -> Result<Self, Self::Error> {
		match value {
			0x00 => Ok(SignPhase::First),
			0x01 => Ok(SignPhase::Add),
			0x02 => Ok(SignPhase::Last),
			_ => Err(StatusWords::BadP1P2),
		}
	}
}

/// Sign hash with the appropriate algorithm
pub fn sign_hash(
	hash: &[u8],
	private_key: &[u8; 32],
	algorithm: Algorithm,
) -> Result<([u8; MAX_DER_SIG_LEN], usize), Reply> {
	let mut sig_buf = [0u8; MAX_DER_SIG_LEN];

	match algorithm {
		Algorithm::Secp256k1 => {
			let secret = Secp256k1::from(private_key as &[u8; 32]);
			let (sig, len, _parity) = secret.sign(hash).map_err(|_| StatusWords::Unknown)?;
			let len = len as usize;
			sig_buf[..len].copy_from_slice(&sig[..len]);
			Ok((sig_buf, len))
		}
		Algorithm::Ed25519 => {
			let secret = Ed25519::from(private_key as &[u8; 32]);
			let (sig, _parity) = secret.sign(hash).map_err(|_| StatusWords::Unknown)?;
			sig_buf[..64].copy_from_slice(&sig);
			Ok((sig_buf, 64))
		}
		Algorithm::Secp256r1 => {
			let secret = Secp256r1::from(private_key as &[u8; 32]);
			let (sig, len, _parity) = secret.sign(hash).map_err(|_| StatusWords::Unknown)?;
			let len = len as usize;
			sig_buf[..len].copy_from_slice(&sig[..len]);
			Ok((sig_buf, len))
		}
	}
}

/// Format bytes as human readable (e.g., "123 B" or "4 KB")
pub fn format_bytes(bytes: u32, buf: &mut [u8]) -> usize {
	if bytes < 1024 {
		let len = format_u128(bytes as u128, buf);
		buf[len] = b' ';
		buf[len + 1] = b'B';
		len + 2
	} else {
		let kb = bytes / 1024;
		let len = format_u128(kb as u128, buf);
		buf[len] = b' ';
		buf[len + 1] = b'K';
		buf[len + 2] = b'B';
		len + 3
	}
}

/// Format a u128 number as decimal string
pub fn format_u128(n: u128, buf: &mut [u8]) -> usize {
	if n == 0 {
		buf[0] = b'0';
		return 1;
	}

	// Write backwards then reverse (simpler than counting digits)
	let mut pos = 0;
	let mut num = n;
	while num > 0 && pos < buf.len() {
		buf[pos] = b'0' + (num % 10) as u8;
		num /= 10;
		pos += 1;
	}

	buf[..pos].reverse();
	pos
}
