//! SIGN_BLOCK handler (INS 0x02)
//!
//! Signs a Keeta block using streaming protocol with clear signing.
//!
//! Protocol:
//! - P1=0x00 FIRST: index (4 bytes) + block data start
//! - P1=0x01 ADD: more block data
//! - P1=0x02 LAST: final data, triggers signing
//!
//! The device parses the block's first operation and displays relevant fields
//! (To, Amount, Token for Send operations). Falls back to blind signing if
//! parsing fails or operation is unsupported.

use super::common::{format_bytes, format_u128, sign_hash, SignPhase};
use crate::crypto::{
	derive_keeta_seed, derive_private_key, der_to_raw_signature, generate_address, parse_index, Algorithm,
	MAX_ADDRESS_LEN,
};
use der::{Decode, Header, Reader, SliceReader, Tag, TagNumber};
use keetanetwork_block::Operation;
use ledger_device_sdk::io::{Comm, Reply, StatusWords};
use ledger_device_sdk::nbgl::{Field, NbglReview};
use sha3::{Digest, Sha3_256};

/// Buffer size for storing block data for parsing (header + first operation)
const PARSE_BUF_SIZE: usize = 512;

/// Signing context maintained across APDUs
pub struct SignBlockContext {
	/// Key derivation index
	pub index: u32,
	/// Signing algorithm
	pub algorithm: Algorithm,
	/// Total bytes received
	pub bytes_received: u32,
	/// Whether context is initialized
	pub active: bool,
	/// Buffer for block data (for parsing)
	pub parse_buf: [u8; PARSE_BUF_SIZE],
	/// Bytes stored in parse buffer
	pub parse_len: usize,
}

impl SignBlockContext {
	pub const fn new() -> Self {
		Self {
			index: 0,
			algorithm: Algorithm::Secp256k1,
			bytes_received: 0,
			active: false,
			parse_buf: [0u8; PARSE_BUF_SIZE],
			parse_len: 0,
		}
	}

	pub fn reset(&mut self) {
		self.index = 0;
		self.algorithm = Algorithm::Secp256k1;
		self.bytes_received = 0;
		self.active = false;
		self.parse_buf = [0u8; PARSE_BUF_SIZE];
		self.parse_len = 0;
	}
}

/// Global signing context (single signing session at a time)
static mut SIGN_CTX: SignBlockContext = SignBlockContext::new();

/// Global SHA3-256 hasher for streaming (separate to allow const init of context)
static mut BLOCK_HASHER: Option<Sha3_256> = None;

/// Get mutable reference to signing context
fn get_ctx() -> &'static mut SignBlockContext {
	unsafe { &mut SIGN_CTX }
}

/// Get mutable reference to hasher
fn get_hasher() -> &'static mut Option<Sha3_256> {
	unsafe { &mut BLOCK_HASHER }
}

pub fn handler_sign_block(comm: &mut Comm) -> Result<(), Reply> {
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

fn handle_first(data: &[u8], algorithm: Algorithm) -> Result<(), Reply> {
	let ctx = get_ctx();

	// Reset any previous session
	ctx.reset();
	*get_hasher() = Some(Sha3_256::new());

	// Need at least 4 bytes for index
	if data.len() < 4 {
		return Err(Reply(0x6700)); // Wrong length
	}

	// Parse index (first 4 bytes)
	ctx.index = parse_index(&data[..4])?;
	ctx.algorithm = algorithm;
	ctx.active = true;

	// Hash the block data (after index)
	let block_data = &data[4..];
	if let Some(hasher) = get_hasher() {
		hasher.update(block_data);
	}
	ctx.bytes_received = block_data.len() as u32;

	// Store block data for parsing (up to buffer size)
	let copy_len = block_data.len().min(PARSE_BUF_SIZE);
	ctx.parse_buf[..copy_len].copy_from_slice(&block_data[..copy_len]);
	ctx.parse_len = copy_len;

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

	// Continue filling parse buffer if not full
	if ctx.parse_len < PARSE_BUF_SIZE {
		let remaining = PARSE_BUF_SIZE - ctx.parse_len;
		let copy_len = data.len().min(remaining);
		ctx.parse_buf[ctx.parse_len..ctx.parse_len + copy_len].copy_from_slice(&data[..copy_len]);
		ctx.parse_len += copy_len;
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

	// Continue filling parse buffer if not full
	if ctx.parse_len < PARSE_BUF_SIZE {
		let remaining = PARSE_BUF_SIZE - ctx.parse_len;
		let copy_len = data.len().min(remaining);
		ctx.parse_buf[ctx.parse_len..ctx.parse_len + copy_len].copy_from_slice(&data[..copy_len]);
		ctx.parse_len += copy_len;
	}

	let algorithm = ctx.algorithm;
	let index = ctx.index;

	// Show confirmation screen with parsed block details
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

	// Helper to clean up and return error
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
	let (signature, sig_len) = sign_hash(&hash, &private_key, algorithm).map_err(|e| {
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

/// Show signing confirmation screen with parsed block details
fn show_signing_confirmation(ctx: &SignBlockContext) -> Result<bool, Reply> {
	// Static buffers for formatted strings
	static mut TO_ADDR_BUF: [u8; MAX_ADDRESS_LEN] = [0u8; MAX_ADDRESS_LEN];
	static mut TOKEN_ADDR_BUF: [u8; MAX_ADDRESS_LEN] = [0u8; MAX_ADDRESS_LEN];
	static mut AMOUNT_BUF: [u8; 32] = [0u8; 32];

	// Try to parse first operation from block
	let ops_data = parse_to_operations(&ctx.parse_buf[..ctx.parse_len]);

	let op = ops_data.and_then(|data| {
		let mut reader = SliceReader::new(data).ok()?;
		Operation::decode(&mut reader).ok()
	});

	match op {
		Some(Operation::Send(send)) => {
			let to = send.to.as_bytes();
			let amount = send.amount.as_bytes();
			let token = send.token.as_bytes();

			// Format destination address
			let to_str = unsafe {
				let len = generate_address(to, Algorithm::from_pubkey_prefix(to), &mut TO_ADDR_BUF);
				core::str::from_utf8_unchecked(&TO_ADDR_BUF[..len])
			};

			// Format amount (big-endian integer bytes to decimal string)
			let amount_str = unsafe {
				let len = format_amount(amount, &mut AMOUNT_BUF);
				core::str::from_utf8_unchecked(&AMOUNT_BUF[..len])
			};

			// Format token address
			let token_str = unsafe {
				let len = generate_address(token, Algorithm::from_pubkey_prefix(token), &mut TOKEN_ADDR_BUF);
				core::str::from_utf8_unchecked(&TOKEN_ADDR_BUF[..len])
			};

			let approved = NbglReview::new()
				.titles("Review", "Send", "Confirm transaction?")
				.show(&[
					Field { name: "To", value: to_str },
					Field { name: "Amount", value: amount_str },
					Field { name: "Token", value: token_str },
				]);

			Ok(approved)
		}
		Some(Operation::Receive(recv)) => {
			let from = recv.from.as_bytes();
			let amount = recv.amount.as_bytes();
			let token = recv.token.as_bytes();

			// Format source address
			let from_str = unsafe {
				let len = generate_address(from, Algorithm::from_pubkey_prefix(from), &mut TO_ADDR_BUF);
				core::str::from_utf8_unchecked(&TO_ADDR_BUF[..len])
			};

			// Format amount
			let amount_str = unsafe {
				let len = format_amount(amount, &mut AMOUNT_BUF);
				core::str::from_utf8_unchecked(&AMOUNT_BUF[..len])
			};

			// Format token address
			let token_str = unsafe {
				let len = generate_address(token, Algorithm::from_pubkey_prefix(token), &mut TOKEN_ADDR_BUF);
				core::str::from_utf8_unchecked(&TOKEN_ADDR_BUF[..len])
			};

			let approved = NbglReview::new()
				.titles("Review", "Receive", "Confirm transaction?")
				.show(&[
					Field { name: "From", value: from_str },
					Field { name: "Amount", value: amount_str },
					Field { name: "Token", value: token_str },
				]);

			Ok(approved)
		}
		Some(Operation::SetRep(rep)) => {
			let to = rep.to.as_bytes();

			// Format representative address
			let rep_str = unsafe {
				let len = generate_address(to, Algorithm::from_pubkey_prefix(to), &mut TO_ADDR_BUF);
				core::str::from_utf8_unchecked(&TO_ADDR_BUF[..len])
			};

			let approved = NbglReview::new()
				.titles("Review", "Set Rep", "Confirm transaction?")
				.show(&[Field { name: "Representative", value: rep_str }]);

			Ok(approved)
		}
		Some(op) => {
			// Known but unsupported operation - show blind signing with operation name
			let op_name = match op {
				Operation::SetInfo(_) => "Set Info",
				Operation::ModifyPermissions(_) => "Modify Perms",
				Operation::CreateIdentifier(_) => "Create ID",
				Operation::TokenAdminSupply(_) => "Token Supply",
				Operation::TokenAdminModifyBalance(_) => "Token Balance",
				Operation::ManageCertificate(_) => "Certificate",
				Operation::MatchSwap(_) => "Match Swap",
				Operation::CancelSwap(_) => "Cancel Swap",
				_ => "Unknown",
			};
			show_blind_signing(ctx, op_name)
		}
		None => {
			// Parse failed - show generic blind signing
			show_blind_signing(ctx, "Block")
		}
	}
}

/// Show blind signing screen
fn show_blind_signing(ctx: &SignBlockContext, op_name: &str) -> Result<bool, Reply> {
	static mut SIZE_BUF: [u8; 16] = [0u8; 16];
	let size_str = unsafe {
		let len = format_bytes(ctx.bytes_received, &mut SIZE_BUF);
		core::str::from_utf8_unchecked(&SIZE_BUF[..len])
	};

	let approved = NbglReview::new()
		.blind()
		.titles("Review", op_name, "Confirm signing?")
		.show(&[Field { name: "Block size", value: size_str }]);

	Ok(approved)
}

/// Parse block data to get operations SEQUENCE content
fn parse_to_operations(data: &[u8]) -> Option<&[u8]> {
	if data.is_empty() {
		return None;
	}

	let mut reader = SliceReader::new(data).ok()?;
	let tag = reader.peek_tag().ok()?;

	if tag == Tag::Sequence {
		// V1 block
		skip_to_operations_v1(&mut reader)
	} else if tag.is_context_specific() && tag.number() == TagNumber::new(1) {
		// V2 block
		skip_to_operations_v2(&mut reader)
	} else {
		None
	}
}

/// Skip V1 block header fields and return operations SEQUENCE content
fn skip_to_operations_v1<'a>(reader: &mut SliceReader<'a>) -> Option<&'a [u8]> {
	let header = Header::decode(reader).ok()?;
	let content = reader.read_slice(header.length).ok()?;
	let mut inner = SliceReader::new(content).ok()?;

	// Skip V1 header fields: version, network, subnet, date, account, signer, previous
	for _ in 0..7 {
		skip_any(&mut inner).ok()?;
	}

	// Read operations SEQUENCE
	let ops_header = Header::decode(&mut inner).ok()?;
	if ops_header.tag != Tag::Sequence {
		return None;
	}
	inner.read_slice(ops_header.length).ok()
}

/// Skip V2 block header fields and return operations SEQUENCE content
fn skip_to_operations_v2<'a>(reader: &mut SliceReader<'a>) -> Option<&'a [u8]> {
	let header = Header::decode(reader).ok()?;
	let inner_content = reader.read_slice(header.length).ok()?;
	let mut inner = SliceReader::new(inner_content).ok()?;

	let seq_header = Header::decode(&mut inner).ok()?;
	let seq_content = inner.read_slice(seq_header.length).ok()?;
	let mut seq_reader = SliceReader::new(seq_content).ok()?;

	// Skip V2 header fields: network, date, purpose, account, signer, previous
	for _ in 0..6 {
		skip_any(&mut seq_reader).ok()?;
	}

	// Read operations SEQUENCE
	let ops_header = Header::decode(&mut seq_reader).ok()?;
	if ops_header.tag != Tag::Sequence {
		return None;
	}
	seq_reader.read_slice(ops_header.length).ok()
}

/// Skip any DER element
fn skip_any<'a>(reader: &mut SliceReader<'a>) -> der::Result<()> {
	let header = Header::decode(reader)?;
	reader.read_slice(header.length)?;
	Ok(())
}

/// Format DER integer bytes as decimal string
fn format_amount(bytes: &[u8], buf: &mut [u8]) -> usize {
	let bytes = der::asn1::UintRef::new(bytes).map(|u| u.as_bytes()).unwrap_or(bytes);

	let mut padded = [0u8; 16];
	let start = 16usize.saturating_sub(bytes.len());
	padded[start..].copy_from_slice(&bytes[..bytes.len().min(16)]);
	let value = u128::from_be_bytes(padded);

	format_u128(value, buf)
}
