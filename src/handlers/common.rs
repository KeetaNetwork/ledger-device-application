//! Shared utilities for signing handlers

use crate::crypto::{Algorithm, MAX_DER_SIG_LEN};
use ledger_device_sdk::ecc::{Ed25519, Secp256k1, Secp256r1};
use ledger_device_sdk::io::{Reply, StatusWords};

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
			let secret = Secp256k1::from(private_key);
			let (sig, len, _parity) = secret.sign(hash).map_err(|_| StatusWords::Unknown)?;
			let len = len as usize;
			sig_buf[..len].copy_from_slice(&sig[..len]);
			Ok((sig_buf, len))
		}
		Algorithm::Ed25519 => {
			let secret = Ed25519::from(private_key);
			let (sig, _parity) = secret.sign(hash).map_err(|_| StatusWords::Unknown)?;
			sig_buf[..64].copy_from_slice(&sig);
			Ok((sig_buf, 64))
		}
		Algorithm::Secp256r1 => {
			let secret = Secp256r1::from(private_key);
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
