//! ECDSA signature utilities: DER-to-raw conversion and low-S normalization.

use der::{asn1::UintRef, Reader, SliceReader};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SignatureError {
	InvalidDer,
	InvalidLength,
}

/// Convert DER signature to raw 64-byte format (r || s, zero-padded BE).
pub fn der_to_raw_signature(der_sig: &[u8], sig_len: usize) -> Result<[u8; 64], SignatureError> {
	let mut raw = [0u8; 64];
	let data = &der_sig[..sig_len];

	let mut reader = SliceReader::new(data).map_err(|_| SignatureError::InvalidDer)?;

	// Parse SEQUENCE and decode r, s integers inside
	reader
		.sequence(|seq| {
			let r: UintRef = seq.decode()?;
			let s: UintRef = seq.decode()?;

			copy_uint_to_fixed(r.as_bytes(), &mut raw[0..32]).map_err(|_| der::Tag::Integer.value_error())?;
			copy_uint_to_fixed(s.as_bytes(), &mut raw[32..64]).map_err(|_| der::Tag::Integer.value_error())?;

			Ok(())
		})
		.map_err(|_| SignatureError::InvalidDer)?;

	Ok(raw)
}

fn copy_uint_to_fixed(src: &[u8], dst: &mut [u8]) -> Result<(), SignatureError> {
	if src.len() > dst.len() {
		return Err(SignatureError::InvalidLength);
	}
	let offset = dst.len() - src.len();
	dst[..offset].fill(0);
	dst[offset..].copy_from_slice(src);
	Ok(())
}

use super::params::{Algorithm, SECP256K1_HALF_ORDER, SECP256K1_ORDER, SECP256R1_HALF_ORDER, SECP256R1_ORDER};
use crypto_bigint::subtle::ConstantTimeGreater;
use crypto_bigint::{Encoding, U256};

/// Normalize to low-S form (BIP-62): if s > n/2, replace with n - s. Constant-time.
pub fn normalize_low_s(sig: &mut [u8; 64], algorithm: Algorithm) {
	let (curve_order, half_order) = match algorithm {
		Algorithm::Secp256k1 => (&SECP256K1_ORDER, &SECP256K1_HALF_ORDER),
		Algorithm::Secp256r1 => (&SECP256R1_ORDER, &SECP256R1_HALF_ORDER),
		Algorithm::Ed25519 => return, // Ed25519 doesn't need low-S normalization
	};

	let s = U256::from_be_slice(&sig[32..64]);
	let half_n = U256::from_be_slice(half_order);

	// Constant-time comparison: check if s > n/2
	if bool::from(s.ct_gt(&half_n)) {
		let n = U256::from_be_slice(curve_order);
		let new_s = n.wrapping_sub(&s);
		sig[32..64].copy_from_slice(&new_s.to_be_bytes());
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn test_der_to_raw() {
		// Standard 32/32 byte r/s
		let der_32_32: [u8; 70] = [
			0x30, 0x44, 0x02, 0x20, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
			0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
			0x02, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
			0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
		];
		let raw = der_to_raw_signature(&der_32_32, 70).unwrap();
		assert_eq!(raw[0], 0x01);
		assert_eq!(raw[31], 0x20);
		assert_eq!(raw[32], 0x21);
		assert_eq!(raw[63], 0x40);

		// Both with DER leading zero padding (33/33 -> 32/32)
		let der_33_33: [u8; 72] = [
			0x30, 0x46, 0x02, 0x21, 0x00, 0xFF, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
			0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
			0x20, 0x02, 0x21, 0x00, 0xFE, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e,
			0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
		];
		let raw = der_to_raw_signature(&der_33_33, 72).unwrap();
		assert_eq!(raw[0], 0xFF);
		assert_eq!(raw[32], 0xFE);
	}

	#[test]
	fn test_der_to_raw_short_values() {
		// Short r (1 byte) -> zero-padded to 32
		let der_short: [u8; 39] = [
			0x30, 0x25, 0x02, 0x01, 0x42, 0x02, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b,
			0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d,
			0x3e, 0x3f, 0x40,
		];
		let raw = der_to_raw_signature(&der_short, 39).unwrap();
		assert!(raw[..31].iter().all(|&b| b == 0));
		assert_eq!(raw[31], 0x42);
	}

	#[test]
	fn test_der_to_raw_errors() {
		// Invalid tag (SET instead of SEQUENCE)
		let invalid_tag: [u8; 6] = [0x31, 0x04, 0x02, 0x01, 0x01, 0x02];
		assert_eq!(der_to_raw_signature(&invalid_tag, 6), Err(SignatureError::InvalidDer));

		// Truncated
		let truncated: [u8; 4] = [0x30, 0x44, 0x02, 0x20];
		assert_eq!(der_to_raw_signature(&truncated, 4), Err(SignatureError::InvalidDer));
	}

	fn is_low_s(s: &[u8], half_order: &[u8; 32]) -> bool {
		!bool::from(U256::from_be_slice(s).ct_gt(&U256::from_be_slice(half_order)))
	}

	#[test]
	fn test_low_s_already_low() {
		// s=1 unchanged for both curves
		for alg in [Algorithm::Secp256k1, Algorithm::Secp256r1] {
			let mut sig = [0u8; 64];
			sig[63] = 1;
			let original = sig;
			normalize_low_s(&mut sig, alg);
			assert_eq!(sig, original);
		}

		// s=n/2 unchanged (boundary)
		let mut sig = [0u8; 64];
		sig[32..64].copy_from_slice(&SECP256K1_HALF_ORDER);
		let original = sig;
		normalize_low_s(&mut sig, Algorithm::Secp256k1);
		assert_eq!(sig, original);
	}

	#[test]
	fn test_low_s_normalization() {
		// s=n-1 -> normalized to 1
		for (alg, order) in [(Algorithm::Secp256k1, &SECP256K1_ORDER), (Algorithm::Secp256r1, &SECP256R1_ORDER)] {
			let n = U256::from_be_slice(order);
			let mut sig = [0u8; 64];
			sig[32..64].copy_from_slice(&n.wrapping_sub(&U256::ONE).to_be_bytes());

			normalize_low_s(&mut sig, alg);

			assert_eq!(sig[63], 1);
			assert!(sig[32..63].iter().all(|&b| b == 0));
		}

		// High s (0x80...) normalized to low
		let mut sig = [0u8; 64];
		sig[32] = 0x80;
		normalize_low_s(&mut sig, Algorithm::Secp256k1);
		assert!(is_low_s(&sig[32..64], &SECP256K1_HALF_ORDER));
	}

	#[test]
	fn test_low_s_r_preserved() {
		let mut sig = [0u8; 64];
		for i in 0..32 {
			sig[i] = (i + 1) as u8;
		}
		sig[32..64].copy_from_slice(
			&U256::from_be_slice(&SECP256K1_ORDER)
				.wrapping_sub(&U256::ONE)
				.to_be_bytes(),
		);

		let original_r: [u8; 32] = sig[..32].try_into().unwrap();
		normalize_low_s(&mut sig, Algorithm::Secp256k1);
		assert_eq!(&sig[..32], &original_r);
	}

	#[test]
	fn test_ed25519_no_normalization() {
		let mut sig = [0u8; 64];
		sig[32] = 0xFF;
		let original = sig;
		normalize_low_s(&mut sig, Algorithm::Ed25519);
		assert_eq!(sig, original);
	}
}
