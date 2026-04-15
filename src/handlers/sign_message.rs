//! SIGN_MESSAGE handler (INS 0x03)
//!
//! Signs an arbitrary message using streaming protocol.
//!
//! Protocol:
//! - P1=0x00 FIRST: index (4 bytes) + message data start
//! - P1=0x01 ADD: more message data
//! - P1=0x02 LAST: final data, triggers signing
//!
//! The device displays the full message with automatic pagination (clear signing)
//! or a warning for very large/binary messages (blind signing).
//! Blind signing requires the user to enable it in app settings.

use super::common::{derive_signer_address, format_bytes, get_signer_address_str, sign_hash, SignPhase};
use crate::crypto::{der_to_raw_signature, derive_keeta_seed, derive_private_key, parse_index, Algorithm, Sha3Hasher};
use crate::settings::is_blind_signing_enabled;
use der::{Header, Reader, SliceReader};
use ledger_device_sdk::io::{Comm, Reply, StatusWords};
use ledger_device_sdk::nbgl::{Field, NbglReview, NbglStatus};

/// Maximum message length to buffer for display (NBGL handles pagination automatically)
/// Messages larger than this trigger blind signing
const MAX_DISPLAY_LEN: usize = 512;

/// Signing context maintained across APDUs
pub struct SignMessageContext {
	/// Key derivation index
	pub index: u32,
	/// Signing algorithm
	pub algorithm: Algorithm,
	/// Total bytes received
	pub bytes_received: u32,
	/// Whether context is initialized
	pub active: bool,
	/// Message buffer for display (NBGL paginates automatically)
	pub display_buf: [u8; MAX_DISPLAY_LEN],
	/// Bytes stored in display buffer
	pub display_len: usize,
}

impl SignMessageContext {
	pub const fn new() -> Self {
		Self {
			index: 0,
			algorithm: Algorithm::Secp256k1,
			bytes_received: 0,
			active: false,
			display_buf: [0u8; MAX_DISPLAY_LEN],
			display_len: 0,
		}
	}

	pub fn reset(&mut self) {
		self.index = 0;
		self.algorithm = Algorithm::Secp256k1;
		self.bytes_received = 0;
		self.active = false;
		self.display_buf = [0u8; MAX_DISPLAY_LEN];
		self.display_len = 0;
	}
}

/// Global signing context (single signing session at a time)
static mut SIGN_MSG_CTX: core::mem::MaybeUninit<SignMessageContext> = core::mem::MaybeUninit::uninit();

/// Global SHA3-256 hasher for streaming
static mut MSG_HASHER: Option<Sha3Hasher> = None;

/// Get mutable reference to signing context
fn get_ctx() -> &'static mut SignMessageContext {
	unsafe {
		// Initialize on first access
		static mut INITIALIZED: bool = false;
		if !*(&raw const INITIALIZED) {
			(*(&raw mut SIGN_MSG_CTX)).write(SignMessageContext::new());
			*(&raw mut INITIALIZED) = true;
		}
		(*(&raw mut SIGN_MSG_CTX)).assume_init_mut()
	}
}

/// Get mutable reference to hasher
fn get_hasher() -> &'static mut Option<Sha3Hasher> {
	unsafe { &mut *(&raw mut MSG_HASHER) }
}

pub fn handler_sign_message(comm: &mut Comm) -> Result<(), Reply> {
	let header = comm.get_apdu_metadata();
	let p1 = header.p1;
	let p2 = header.p2;

	let phase = SignPhase::try_from(p1)?;
	let algorithm = Algorithm::try_from(p2).map_err(|_| StatusWords::BadP1P2)?;

	match phase {
		SignPhase::First => handle_first(comm.get_data()?, algorithm),
		SignPhase::Add => handle_add(comm.get_data()?),
		SignPhase::Last => handle_last(comm),
	}
}

/// Detect whether data has the DER shape of a Keeta block.
/// V1: SEQUENCE > INTEGER(value=0, version marker) > INTEGER(network).
/// V2: [1] EXPLICIT > SEQUENCE > INTEGER(network).
fn is_block(data: &[u8]) -> bool {
	if data.len() < 8 {
		return false;
	}
	let mut reader = match SliceReader::new(data) {
		Ok(r) => r,
		Err(_) => return false,
	};
	let outer = match Header::decode(&mut reader) {
		Ok(h) => h,
		Err(_) => return false,
	};
	let outer_tag: u8 = outer.tag.into();
	match outer_tag {
		// V1: SEQUENCE > INTEGER(value=0) > INTEGER
		0x30 => {
			let first = match Header::decode(&mut reader) {
				Ok(h) => h,
				Err(_) => return false,
			};
			if u8::from(first.tag) != 0x02 {
				return false;
			}
			let version = match reader.read_slice(first.length) {
				Ok(v) => v,
				Err(_) => return false,
			};
			if version.len() != 1 || version[0] != 0x00 {
				return false;
			}
			match Header::decode(&mut reader) {
				Ok(h) => u8::from(h.tag) == 0x02,
				Err(_) => false,
			}
		}
		// V2: [1] EXPLICIT > SEQUENCE > INTEGER
		0xA1 => {
			let inner = match Header::decode(&mut reader) {
				Ok(h) => h,
				Err(_) => return false,
			};
			if u8::from(inner.tag) != 0x30 {
				return false;
			}
			match Header::decode(&mut reader) {
				Ok(h) => u8::from(h.tag) == 0x02,
				Err(_) => false,
			}
		}
		_ => false,
	}
}

fn handle_first(data: &[u8], algorithm: Algorithm) -> Result<(), Reply> {
	let ctx = get_ctx();

	// Reset any previous session
	ctx.reset();
	*get_hasher() = Some(Sha3Hasher::new());

	// Need at least 4 bytes for index
	if data.len() < 4 {
		return Err(Reply(0x6700)); // Wrong length
	}

	// Parse index (first 4 bytes)
	ctx.index = parse_index(&data[..4])?;
	ctx.algorithm = algorithm;
	ctx.active = true;

	// Derive and cache the signer's address for review screens
	derive_signer_address(ctx.index, ctx.algorithm)?;

	// Get message data (after index)
	let msg_data = &data[4..];

	if is_block(msg_data) {
		NbglStatus::new()
			.text("Use Sign Block for\nblock operations")
			.show(false);

		ctx.reset();

		*get_hasher() = None;

		return Err(Reply(0x6985));
	}

	// Store beginning for display
	let copy_len = msg_data.len().min(MAX_DISPLAY_LEN);
	ctx.display_buf[..copy_len].copy_from_slice(&msg_data[..copy_len]);
	ctx.display_len = copy_len;

	// Hash the message data
	if let Some(hasher) = get_hasher() {
		hasher.update(msg_data);
	}
	ctx.bytes_received = msg_data.len() as u32;

	Ok(())
}

fn handle_add(data: &[u8]) -> Result<(), Reply> {
	let ctx = get_ctx();

	if !ctx.active {
		return Err(Reply(0x6985)); // Conditions not satisfied
	}

	// Stream hash the data
	if let Some(hasher) = get_hasher() {
		hasher.update(data);
	}
	ctx.bytes_received += data.len() as u32;

	// Continue filling display buffer if not full
	if ctx.display_len < MAX_DISPLAY_LEN {
		let remaining = MAX_DISPLAY_LEN - ctx.display_len;
		let copy_len = data.len().min(remaining);
		ctx.display_buf[ctx.display_len..ctx.display_len + copy_len].copy_from_slice(&data[..copy_len]);
		ctx.display_len += copy_len;
	}

	Ok(())
}

fn handle_last(comm: &mut Comm) -> Result<(), Reply> {
	let data = comm.get_data()?;
	let ctx = get_ctx();

	if !ctx.active {
		return Err(Reply(0x6985)); // Conditions not satisfied
	}

	// Hash final chunk
	if let Some(hasher) = get_hasher() {
		hasher.update(data);
	}
	ctx.bytes_received += data.len() as u32;

	// Continue filling display buffer if not full
	if ctx.display_len < MAX_DISPLAY_LEN {
		let remaining = MAX_DISPLAY_LEN - ctx.display_len;
		let copy_len = data.len().min(remaining);
		ctx.display_buf[ctx.display_len..ctx.display_len + copy_len].copy_from_slice(&data[..copy_len]);
		ctx.display_len += copy_len;
	}

	let algorithm = ctx.algorithm;
	let index = ctx.index;

	// Show confirmation screen
	if !show_signing_confirmation(ctx)? {
		ctx.reset();
		*get_hasher() = None;
		return Err(StatusWords::UserCancelled.into());
	}

	// Finalize hash
	let hash = match get_hasher().take() {
		Some(hasher) => hasher.finalize(),
		None => {
			ctx.reset();
			return Err(Reply(0x6985)); // Conditions not satisfied
		}
	};

	// Helper to clean up on error
	let cleanup_and_fail = || {
		get_ctx().reset();
		*get_hasher() = None;
	};

	// Derive private key
	let seed = derive_keeta_seed().map_err(|e| {
		cleanup_and_fail();
		e
	})?;
	let private_key = derive_private_key(&seed, index, algorithm).map_err(|_| {
		cleanup_and_fail();
		StatusWords::Unknown
	})?;

	// Sign the hash
	let (signature, sig_len) = sign_hash(&hash, &*private_key, algorithm).map_err(|e| {
		cleanup_and_fail();
		e
	})?;

	// Convert to raw format
	// Ed25519 is already raw 64 bytes, ECDSA needs DER-to-raw conversion
	let raw_sig = if algorithm == Algorithm::Ed25519 {
		let mut raw = [0u8; 64];
		raw.copy_from_slice(&signature[..64]);
		raw
	} else {
		der_to_raw_signature(&signature, sig_len).map_err(|_| {
			cleanup_and_fail();
			StatusWords::Unknown
		})?
	};

	// Build response: raw signature (64 bytes)
	comm.append(&raw_sig);

	// Clean up
	ctx.reset();

	Ok(())
}

/// Show signing confirmation screen
fn show_signing_confirmation(ctx: &SignMessageContext) -> Result<bool, Reply> {
	// Format byte count for display
	static mut SIZE_BUF: [u8; 16] = [0u8; 16];
	let signer_str = get_signer_address_str();
	let size_str = unsafe {
		let buf = &mut *(&raw mut SIZE_BUF);
		let len = format_bytes(ctx.bytes_received, buf);
		core::str::from_utf8_unchecked(&buf[..len])
	};

	// Try to display message content if short, complete, and valid UTF-8
	let message_preview =
		if ctx.bytes_received as usize <= MAX_DISPLAY_LEN && ctx.bytes_received as usize == ctx.display_len {
			core::str::from_utf8(&ctx.display_buf[..ctx.display_len]).ok()
		} else {
			None
		};

	// Sign message has no domain-separation prefix, so any payload could be
	// a transaction or block. Always require blind signing to protect users.
	if !is_blind_signing_enabled() {
		use ledger_device_sdk::nbgl::NbglStatus;
		NbglStatus::new()
			.text("Blind signing must be\nenabled in Settings")
			.show(false);
		return Ok(false);
	}

	// Show review screen with message preview when available
	let approved = if let Some(msg) = message_preview {
		NbglReview::new()
			.blind()
			.titles("Review", "Sign Message", "Confirm signing?")
			.show(&[
				Field { name: "Account", value: signer_str },
				Field { name: "Message", value: msg },
				Field { name: "Size", value: size_str },
			])
	} else {
		NbglReview::new()
			.blind()
			.titles("Review", "Sign Message", "Confirm signing?")
			.show(&[Field { name: "Account", value: signer_str }, Field { name: "Size", value: size_str }])
	};

	Ok(approved)
}
