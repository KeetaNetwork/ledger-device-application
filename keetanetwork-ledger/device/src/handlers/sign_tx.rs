//! SIGN_BLOCK / SIGN_MESSAGE command handler (INS 0x03, 0x04)
//!
//! Signs transaction data using the derived key.
//! Implements clear signing by parsing and displaying transaction details.

use crate::crypto::{der_to_raw_signature, normalize_low_s};
use crate::parser::{DisplayFormatter, KeetaBlock};
use crate::{Algorithm, TxContext};
use ledger_device_sdk::ecc::{Ed25519, Secp256k1, Secp256r1, SeedDerive};
use ledger_device_sdk::hash::{sha2::Sha2_256, sha3::Keccak256, HashInit};
use ledger_device_sdk::io::{Comm, Reply, StatusWords};
use ledger_device_sdk::ui::bitmaps::{CROSSMARK, EYE, VALIDATE_14};
use ledger_device_sdk::ui::gadgets::{Field, MultiFieldReview};

/// Hash mode for signing operations (selected via P2 parameter)
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum HashMode {
	/// SHA3-256 (Keccak256) - default for Keeta transactions
	#[default]
	Sha3_256 = 0x00,
	/// Raw mode - input is already a 32-byte hash
	Raw = 0x01,
	/// SHA2-256 - for certificate signing
	Sha2_256 = 0x02,
}

impl TryFrom<u8> for HashMode {
	type Error = StatusWords;

	fn try_from(value: u8) -> Result<Self, Self::Error> {
		match value {
			0x00 => Ok(HashMode::Sha3_256),
			0x01 => Ok(HashMode::Raw),
			0x02 => Ok(HashMode::Sha2_256),
			_ => Err(StatusWords::BadP1P2),
		}
	}
}

/// Maximum transaction size
const MAX_TX_SIZE: usize = 510;

/// Handle SIGN_TX command
pub fn handler_sign_tx(comm: &mut Comm, tx_ctx: &mut TxContext) -> Result<(), Reply> {
	let header = comm.get_apdu_metadata();
	let p1 = header.p1;
	let p2 = header.p2;
	let data = comm.get_data()?;

	// Validate P2 (hash mode) on all chunks - reject invalid values early
	let hash_mode = HashMode::try_from(p2)?;

	// P1 indicates chunk type:
	// 0x00 = first chunk (includes path)
	// 0x01 = continuation
	// 0x02 = final chunk

	match p1 {
		0x00 => {
			// First chunk - parse path and start accumulating data
			if data.len() < 21 {
				return Err(StatusWords::BadLen.into());
			}

			// Parse path
			let path_len = data[0] as usize;
			if path_len != 5 {
				return Err(StatusWords::BadLen.into());
			}

			for i in 0..5 {
				let offset = 1 + i * 4;
				tx_ctx.path[i] =
					u32::from_be_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]]);
			}

			// Store transaction data after path
			let tx_data = &data[21..];
			if tx_data.len() > MAX_TX_SIZE {
				return Err(StatusWords::BadLen.into());
			}

			tx_ctx.raw_tx[..tx_data.len()].copy_from_slice(tx_data);
			tx_ctx.raw_tx_len = tx_data.len();

			Ok(())
		}
		0x01 => {
			// Continuation chunk
			let new_len = tx_ctx.raw_tx_len + data.len();
			if new_len > MAX_TX_SIZE {
				return Err(StatusWords::BadLen.into());
			}

			tx_ctx.raw_tx[tx_ctx.raw_tx_len..new_len].copy_from_slice(data);
			tx_ctx.raw_tx_len = new_len;

			Ok(())
		}
		0x02 => {
			// Final chunk - append any remaining data and sign
			if !data.is_empty() {
				let new_len = tx_ctx.raw_tx_len + data.len();
				if new_len > MAX_TX_SIZE {
					return Err(StatusWords::BadLen.into());
				}

				tx_ctx.raw_tx[tx_ctx.raw_tx_len..new_len].copy_from_slice(data);
				tx_ctx.raw_tx_len = new_len;
			}

			// Parse and display transaction for clear signing
			let tx_data = &tx_ctx.raw_tx[..tx_ctx.raw_tx_len];

			// Try to parse as Keeta block for clear signing
			let user_approved = match KeetaBlock::parse(tx_data) {
				Ok(block) => {
					// Clear signing: display each operation
					show_clear_signing_review(&block)?
				}
				Err(_) => {
					// Blind signing: show warning and raw hash
					show_blind_signing_review(tx_data)?
				}
			};

			if !user_approved {
				tx_ctx.raw_tx_len = 0;
				return Err(StatusWords::UserCancelled.into());
			}

			// Compute message hash based on hash mode
			let message_hash: [u8; 32] = match hash_mode {
				HashMode::Sha3_256 => {
					let mut hash = [0u8; 32];
					let mut keccak = Keccak256::new();
					let _ = keccak.hash(&tx_ctx.raw_tx[..tx_ctx.raw_tx_len], &mut hash);
					hash
				}
				HashMode::Sha2_256 => {
					let mut hash = [0u8; 32];
					let mut sha2 = Sha2_256::new();
					let _ = sha2.hash(&tx_ctx.raw_tx[..tx_ctx.raw_tx_len], &mut hash);
					hash
				}
				HashMode::Raw => {
					// Input must be exactly 32 bytes
					if tx_ctx.raw_tx_len != 32 {
						tx_ctx.raw_tx_len = 0;
						return Err(StatusWords::BadLen.into());
					}
					let mut hash = [0u8; 32];
					hash.copy_from_slice(&tx_ctx.raw_tx[..32]);
					hash
				}
			};

			// Sign based on algorithm
			let (raw_sig, parity) = match tx_ctx.algorithm {
				Algorithm::Secp256k1 => {
					let key = Secp256k1::derive_from_path(&tx_ctx.path);
					let (der_sig, parity, sig_len) = match key.deterministic_sign(&message_hash) {
						Ok(result) => result,
						Err(_) => {
							tx_ctx.raw_tx_len = 0;
							return Err(StatusWords::Unknown.into());
						}
					};

					// Convert DER to raw 64-byte format
					let mut raw_sig = match der_to_raw_signature(&der_sig, sig_len as usize) {
						Ok(sig) => sig,
						Err(_) => {
							tx_ctx.raw_tx_len = 0;
							return Err(StatusWords::Unknown.into());
						}
					};

					// Apply low-S normalization (BIP-62)
					normalize_low_s(&mut raw_sig, Algorithm::Secp256k1);

					(raw_sig, parity as u8)
				}
				Algorithm::Secp256r1 => {
					let key = Secp256r1::derive_from_path(&tx_ctx.path);
					let (der_sig, parity, sig_len) = match key.deterministic_sign(&message_hash) {
						Ok(result) => result,
						Err(_) => {
							tx_ctx.raw_tx_len = 0;
							return Err(StatusWords::Unknown.into());
						}
					};

					// Convert DER to raw 64-byte format
					let mut raw_sig = match der_to_raw_signature(&der_sig, sig_len as usize) {
						Ok(sig) => sig,
						Err(_) => {
							tx_ctx.raw_tx_len = 0;
							return Err(StatusWords::Unknown.into());
						}
					};

					// Apply low-S normalization
					normalize_low_s(&mut raw_sig, Algorithm::Secp256r1);

					(raw_sig, parity as u8)
				}
				Algorithm::Ed25519 => {
					let key = Ed25519::derive_from_path(&tx_ctx.path);
					let (sig, _sig_len) = match key.sign(&message_hash) {
						Ok(result) => result,
						Err(_) => {
							tx_ctx.raw_tx_len = 0;
							return Err(StatusWords::Unknown.into());
						}
					};

					// Ed25519 signatures are already 64 bytes (no DER, no low-S needed)
					(sig, 0u8) // No parity for Ed25519
				}
			};

			// Build response: sig_len (always 64) || signature || parity
			comm.append(&[64u8]);
			comm.append(&raw_sig);
			comm.append(&[parity]);

			// Reset context
			tx_ctx.raw_tx_len = 0;

			Ok(())
		}
		_ => Err(StatusWords::BadP1P2.into()),
	}
}

/// Show clear signing review with parsed transaction details
fn show_clear_signing_review(block: &KeetaBlock) -> Result<bool, Reply> {
	// Build review fields from parsed operations
	let mut fields_buf: [[u8; 64]; 16] = [[0u8; 64]; 16];
	let mut labels_buf: [[u8; 16]; 16] = [[0u8; 16]; 16];
	let mut field_count = 0;

	// Add operation count header
	labels_buf[field_count][..9].copy_from_slice(b"Ops Count");
	let ops_str = format_u8(block.operation_count as u8, &mut fields_buf[field_count]);
	field_count += 1;

	// Format each operation
	for op in block.iter_operations() {
		if field_count >= 14 {
			break; // Leave room for approve/reject
		}

		let display = DisplayFormatter::format_operation(op);

		for i in 0..display.screen_count {
			if field_count >= 14 {
				break;
			}

			let screen = &display.screens[i];
			labels_buf[field_count][..screen.label_len].copy_from_slice(&screen.label[..screen.label_len]);
			fields_buf[field_count][..screen.value_len].copy_from_slice(&screen.value[..screen.value_len]);
			field_count += 1;
		}
	}

	// Build Field array for review
	let mut fields: [Field; 16] = core::array::from_fn(|_| Field { name: "", value: "" });

	for i in 0..field_count {
		// Safety: we only use ASCII in display formatting
		let label_len = labels_buf[i].iter().position(|&b| b == 0).unwrap_or(16);
		let value_len = fields_buf[i].iter().position(|&b| b == 0).unwrap_or(64);

		fields[i] = Field {
			name: core::str::from_utf8(&labels_buf[i][..label_len]).unwrap_or("?"),
			value: core::str::from_utf8(&fields_buf[i][..value_len]).unwrap_or("?"),
		};
	}

	// Show multi-field review
	let review = MultiFieldReview::new(
		&fields[..field_count],
		&["Sign Transaction?"],
		Some(&EYE),
		"Approve",
		Some(&VALIDATE_14),
		"Reject",
		Some(&CROSSMARK),
	);

	Ok(review.show())
}

/// Show blind signing review with warning
fn show_blind_signing_review(tx_data: &[u8]) -> Result<bool, Reply> {
	// Hash the data for display
	let mut hash = [0u8; 32];
	let mut keccak = Keccak256::new();
	let _ = keccak.hash(tx_data, &mut hash);

	// Format hash as hex (first 8 bytes)
	let mut hash_hex = [0u8; 19]; // "0x" + 16 hex chars + "..."
	hash_hex[0] = b'0';
	hash_hex[1] = b'x';
	const HEX: &[u8] = b"0123456789abcdef";
	for i in 0..8 {
		hash_hex[2 + i * 2] = HEX[(hash[i] >> 4) as usize];
		hash_hex[2 + i * 2 + 1] = HEX[(hash[i] & 0x0F) as usize];
	}
	hash_hex[18] = b'.';

	let hash_str = core::str::from_utf8(&hash_hex).unwrap_or("?");

	let fields = [Field { name: "WARNING", value: "Blind Signing" }, Field { name: "Hash", value: hash_str }];

	let review = MultiFieldReview::new(
		&fields,
		&["Blind Sign?"],
		Some(&EYE),
		"Approve",
		Some(&VALIDATE_14),
		"Reject",
		Some(&CROSSMARK),
	);

	Ok(review.show())
}

/// Format u8 as decimal string
fn format_u8(value: u8, buf: &mut [u8; 64]) -> usize {
	if value == 0 {
		buf[0] = b'0';
		return 1;
	}

	let mut temp = [0u8; 3];
	let mut len = 0;
	let mut v = value;

	while v > 0 {
		temp[len] = b'0' + (v % 10);
		v /= 10;
		len += 1;
	}

	for i in 0..len {
		buf[i] = temp[len - 1 - i];
	}

	len
}

#[cfg(test)]
mod tests {
	use super::*;

	// ============================================================================
	// HashMode Tests
	// ============================================================================

	mod hash_mode {
		use super::*;

		#[test]
		fn test_sha3_256_is_default() {
			let mode = HashMode::default();
			assert_eq!(mode, HashMode::Sha3_256);
		}

		#[test]
		fn test_try_from_valid_values() {
			assert_eq!(HashMode::try_from(0x00), Ok(HashMode::Sha3_256));
			assert_eq!(HashMode::try_from(0x01), Ok(HashMode::Raw));
			assert_eq!(HashMode::try_from(0x02), Ok(HashMode::Sha2_256));
		}

		#[test]
		fn test_try_from_invalid_values() {
			assert!(HashMode::try_from(0x03).is_err());
			assert!(HashMode::try_from(0xFF).is_err());
			assert!(HashMode::try_from(0x10).is_err());
		}

		#[test]
		fn test_hash_mode_repr() {
			// Verify the repr values match expected P2 parameter values
			assert_eq!(HashMode::Sha3_256 as u8, 0x00);
			assert_eq!(HashMode::Raw as u8, 0x01);
			assert_eq!(HashMode::Sha2_256 as u8, 0x02);
		}
	}

	// ============================================================================
	// Format U8 Tests
	// ============================================================================

	mod format_u8_tests {
		use super::*;

		#[test]
		fn test_zero() {
			let mut buf = [0u8; 64];
			let len = format_u8(0, &mut buf);
			assert_eq!(len, 1);
			assert_eq!(buf[0], b'0');
		}

		#[test]
		fn test_single_digit() {
			let mut buf = [0u8; 64];
			let len = format_u8(5, &mut buf);
			assert_eq!(len, 1);
			assert_eq!(buf[0], b'5');
		}

		#[test]
		fn test_double_digit() {
			let mut buf = [0u8; 64];
			let len = format_u8(42, &mut buf);
			assert_eq!(len, 2);
			assert_eq!(&buf[0..2], b"42");
		}

		#[test]
		fn test_triple_digit() {
			let mut buf = [0u8; 64];
			let len = format_u8(123, &mut buf);
			assert_eq!(len, 3);
			assert_eq!(&buf[0..3], b"123");
		}

		#[test]
		fn test_max_u8() {
			let mut buf = [0u8; 64];
			let len = format_u8(255, &mut buf);
			assert_eq!(len, 3);
			assert_eq!(&buf[0..3], b"255");
		}

		#[test]
		fn test_boundary_values() {
			let mut buf = [0u8; 64];

			// 9 -> 10 boundary
			let len = format_u8(9, &mut buf);
			assert_eq!(len, 1);
			assert_eq!(buf[0], b'9');

			let len = format_u8(10, &mut buf);
			assert_eq!(len, 2);
			assert_eq!(&buf[0..2], b"10");

			// 99 -> 100 boundary
			let len = format_u8(99, &mut buf);
			assert_eq!(len, 2);
			assert_eq!(&buf[0..2], b"99");

			let len = format_u8(100, &mut buf);
			assert_eq!(len, 3);
			assert_eq!(&buf[0..3], b"100");
		}
	}

	// ============================================================================
	// Path Parsing Tests
	// ============================================================================

	mod path_parsing {
		/// BIP44 path: m/44'/9000'/0'/0/0
		const VALID_PATH_DATA: [u8; 21] = [
			0x05, // path length (5 components)
			0x80, 0x00, 0x00, 0x2C, // 44' (hardened)
			0x80, 0x00, 0x23, 0x28, // 9000' (hardened)
			0x80, 0x00, 0x00, 0x00, // 0' (hardened)
			0x00, 0x00, 0x00, 0x00, // 0
			0x00, 0x00, 0x00, 0x00, // 0
		];

		#[test]
		fn test_path_length_byte() {
			// First byte must be 5 (for 5-component BIP44 path)
			assert_eq!(VALID_PATH_DATA[0], 5);
		}

		#[test]
		fn test_path_component_parsing() {
			// Parse path components as big-endian u32
			let c0 = u32::from_be_bytes([
				VALID_PATH_DATA[1],
				VALID_PATH_DATA[2],
				VALID_PATH_DATA[3],
				VALID_PATH_DATA[4],
			]);
			let c1 = u32::from_be_bytes([
				VALID_PATH_DATA[5],
				VALID_PATH_DATA[6],
				VALID_PATH_DATA[7],
				VALID_PATH_DATA[8],
			]);

			assert_eq!(c0, 0x8000002C); // 44'
			assert_eq!(c1, 0x80002328); // 9000'
		}

		#[test]
		fn test_hardened_bit() {
			// Hardened derivation has bit 31 set (0x80000000)
			let c0 = u32::from_be_bytes([
				VALID_PATH_DATA[1],
				VALID_PATH_DATA[2],
				VALID_PATH_DATA[3],
				VALID_PATH_DATA[4],
			]);

			assert!(c0 & 0x80000000 != 0, "first component should be hardened");
			assert_eq!(c0 & 0x7FFFFFFF, 44, "first component value should be 44");
		}
	}

	// ============================================================================
	// Constants Tests
	// ============================================================================

	mod constants {
		use super::*;

		#[test]
		fn test_max_tx_size() {
			// MAX_TX_SIZE should accommodate typical transactions
			// while fitting in device memory constraints
			assert!(MAX_TX_SIZE >= 256, "should handle medium transactions");
			assert!(MAX_TX_SIZE <= 1024, "should not exceed memory limits");
			assert_eq!(MAX_TX_SIZE, 510, "expected value");
		}
	}
}
