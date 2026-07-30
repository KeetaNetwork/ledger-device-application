//! SIGN_BLOCK handler (INS 0x02).
//! Streaming protocol: FIRST (index + data), ADD (more data), LAST (final + sign).
//! Parses operations incrementally for clear signing, falls back to blind signing on failure.
//! Blind signing requires the user to enable it in app settings.

use super::common::{derive_signer_address, format_bytes, format_u128, get_signer_address_str, sign_hash, SignPhase};
use crate::crypto::{
	der_to_raw_signature, derive_keeta_seed, derive_private_key, generate_address, parse_index, Algorithm, Sha3Hasher,
	MAX_ADDRESS_LEN,
};
use crate::settings::is_blind_signing_enabled;
use der::{Decode, Header, Reader, SliceReader};
use keetanetwork_block::permissions::BASE_PERMISSIONS;
use keetanetwork_block::{
	AdjustMethod, AdjustMethodRelative, CancelSwapOp, CreateIdentifierArgs, CreateIdentifierOp, ManageCertificateOp,
	MatchSwapOp, ModifyPermissionsOp, NullOr, Operation, ReceiveOp, SendOp, SetInfoOp, SetRepOp,
	TokenAdminModifyBalanceOp, TokenAdminSupplyOp,
};
use ledger_device_sdk::io::{Comm, Reply, StatusWords};
use ledger_device_sdk::nbgl::{Field, NbglReview};

const OP_BUF_SIZE: usize = 512;
const HEADER_BUF_SIZE: usize = 6; // max DER header: 1 tag + up to 4 length bytes + margin
const MAX_PUBKEY_LEN: usize = 34; // 1 byte algo prefix + 33 bytes key

/// DER tag constants
const TAG_SEQUENCE: u8 = 0x30; // SEQUENCE tag
const TAG_CONTEXT_1: u8 = 0xA1; // [1] context-specific tag

/// Number of header fields to skip before the operations SEQUENCE.
const V1_HEADER_FIELDS: u8 = 7; // version, network, subnet, date, account, signer, previous
const V2_HEADER_FIELDS: u8 = 6; // network, date, purpose, account, signer, previous

/// State machine phase for incremental DER parsing.
#[derive(Debug, Clone, Copy, PartialEq)]
enum ParsePhase {
	/// Detecting block version from the first tag byte(s).
	DetectVersion,
	/// Skipping N block header fields before the operations SEQUENCE.
	SkipHeaderFields,
	/// Reading the operations SEQUENCE header to learn total ops byte length.
	ReadOpsHeader,
	/// Accumulating bytes for the current operation into op_buf.
	BufferOp,
	/// Skipping content of an oversized operation (already blind-signed).
	SkipOversizedOp,
	/// All operations consumed; just consuming trailing bytes.
	Trailing,
	/// Parse failed; will blind-sign whole block at the end.
	Failed,
}

/// Signing context maintained across APDUs.
pub struct SignBlockContext {
	pub index: u32,
	pub algorithm: Algorithm,
	pub bytes_received: u32,
	pub active: bool,
	// State machine
	phase: ParsePhase,
	block_version: u8,       // 0=unknown, 1=V1, 2=V2
	v2_inner_entered: bool,  // V2: inner SEQUENCE header consumed
	fields_to_skip: u8,      // header fields remaining
	skip_remaining: u32,     // bytes to skip in current element
	skip_needs_header: bool, // need to read DER header before skipping content
	header_buf: [u8; HEADER_BUF_SIZE],
	header_len: u8,
	ops_remaining: u32, // bytes remaining in ops SEQUENCE content
	op_buf: [u8; OP_BUF_SIZE],
	op_len: u16,   // valid bytes in op_buf
	op_total: u16, // expected total bytes for current op (0=reading header)
	op_index: u16, // 1-based operation counter
	user_rejected: bool,
	// Block account (token identifier for TokenAdminSupply operations)
	account: [u8; 34], // Up to 34 bytes for account address
	account_len: u8,   // Actual length of account data
}

impl SignBlockContext {
	pub const fn new() -> Self {
		Self {
			index: 0,
			algorithm: Algorithm::Secp256k1,
			bytes_received: 0,
			active: false,
			phase: ParsePhase::DetectVersion,
			block_version: 0,
			v2_inner_entered: false,
			fields_to_skip: 0,
			skip_remaining: 0,
			skip_needs_header: true,
			header_buf: [0u8; HEADER_BUF_SIZE],
			header_len: 0,
			ops_remaining: 0,
			op_buf: [0u8; OP_BUF_SIZE],
			op_len: 0,
			op_total: 0,
			op_index: 0,
			user_rejected: false,
			account: [0u8; 34],
			account_len: 0,
		}
	}

	pub fn reset(&mut self) {
		self.index = 0;
		self.algorithm = Algorithm::Secp256k1;
		self.bytes_received = 0;
		self.active = false;
		self.phase = ParsePhase::DetectVersion;
		self.block_version = 0;
		self.v2_inner_entered = false;
		self.fields_to_skip = 0;
		self.skip_remaining = 0;
		self.skip_needs_header = true;
		self.header_buf = [0u8; HEADER_BUF_SIZE];
		self.header_len = 0;
		self.ops_remaining = 0;
		self.op_buf = [0u8; OP_BUF_SIZE];
		self.op_len = 0;
		self.op_total = 0;
		self.op_index = 0;
		self.user_rejected = false;
		self.account = [0u8; 34];
		self.account_len = 0;
	}
}

static mut SIGN_CTX: core::mem::MaybeUninit<SignBlockContext> = core::mem::MaybeUninit::uninit();
static mut BLOCK_HASHER: Option<Sha3Hasher> = None;

fn get_ctx() -> &'static mut SignBlockContext {
	unsafe {
		// Initialize on first access
		static mut INITIALIZED: bool = false;
		if !*(&raw const INITIALIZED) {
			(*(&raw mut SIGN_CTX)).write(SignBlockContext::new());
			*(&raw mut INITIALIZED) = true;
		}
		(*(&raw mut SIGN_CTX)).assume_init_mut()
	}
}

fn get_hasher() -> &'static mut Option<Sha3Hasher> {
	unsafe { &mut *(&raw mut BLOCK_HASHER) }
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

fn cleanup() {
	get_ctx().reset();
	*get_hasher() = None;
}

fn handle_first(data: &[u8], algorithm: Algorithm) -> Result<(), Reply> {
	let ctx = get_ctx();

	ctx.reset();
	*get_hasher() = Some(Sha3Hasher::new());

	if data.len() < 4 {
		return Err(StatusWords::BadLen.into());
	}

	ctx.index = parse_index(&data[..4])?;
	ctx.algorithm = algorithm;
	ctx.active = true;

	// Derive and cache the signer's address for review screens
	derive_signer_address(ctx.index, ctx.algorithm)?;

	let block_data = &data[4..];
	if let Some(hasher) = get_hasher() {
		hasher.update(block_data);
	}
	ctx.bytes_received = block_data.len() as u32;

	feed_data(ctx, block_data).map_err(|e| {
		cleanup();
		e
	})
}

fn handle_add(data: &[u8]) -> Result<(), Reply> {
	let ctx = get_ctx();

	if !ctx.active {
		return Err(StatusWords::Unknown.into());
	}

	if let Some(hasher) = get_hasher() {
		hasher.update(data);
	}
	ctx.bytes_received += data.len() as u32;

	feed_data(ctx, data).map_err(|e| {
		cleanup();
		e
	})
}

fn handle_last(comm: &mut Comm) -> Result<(), Reply> {
	let data = comm.get_data()?;
	let ctx = get_ctx();

	if !ctx.active {
		return Err(StatusWords::Unknown.into());
	}

	if let Some(hasher) = get_hasher() {
		hasher.update(data);
	}
	ctx.bytes_received += data.len() as u32;

	if let Err(e) = feed_data(ctx, data) {
		cleanup();
		return Err(e);
	}

	// Check if user rejected any operation during review
	if ctx.user_rejected {
		cleanup();
		return Err(StatusWords::UserCancelled.into());
	}

	// If parsing failed or no operations were found, show whole-block blind signing
	if ctx.phase == ParsePhase::Failed || ctx.op_index == 0 {
		if !show_blind_signing(ctx, "Block", None)? {
			cleanup();
			return Err(StatusWords::UserCancelled.into());
		}
	}

	let algorithm = ctx.algorithm;
	let index = ctx.index;

	let block_hash = match get_hasher().take() {
		Some(hasher) => hasher.finalize(),
		None => {
			ctx.reset();
			return Err(StatusWords::Unknown.into());
		}
	};

	// The Keeta convention is to sign the block hash, not the block bytes:
	// `Account.verify(blockHash, sig)` re-hashes its input, so the signed digest
	// must be SHA3(blockHash) where blockHash = SHA3(block_bytes).
	let mut digest_hasher = Sha3Hasher::new();
	digest_hasher.update(&block_hash);
	let signing_digest = digest_hasher.finalize();

	let seed = derive_keeta_seed().map_err(|e| {
		cleanup();
		e
	})?;
	let private_key = derive_private_key(&seed, index, algorithm).map_err(|_| {
		cleanup();
		StatusWords::Unknown
	})?;

	let (signature, sig_len) = sign_hash(&signing_digest, &*private_key, algorithm).map_err(|e| {
		cleanup();
		e
	})?;

	// Ed25519 is already raw, ECDSA needs DER-to-raw
	let raw_sig = match algorithm {
		Algorithm::Ed25519 => {
			let mut raw = [0u8; 64];
			raw.copy_from_slice(&signature[..64]);
			raw
		}
		_ => der_to_raw_signature(&signature, sig_len).map_err(|_| {
			cleanup();
			StatusWords::Unknown
		})?,
	};

	comm.append(&raw_sig);
	ctx.reset();

	Ok(())
}

// ============================================================================
// DER header helpers
// ============================================================================

/// Try to parse a complete DER tag+length from the accumulated header bytes.
/// Returns Ok(Some((tag, content_len, header_size))) if complete and valid,
/// Ok(None) if more bytes are needed, or Err(()) if invalid/unsupported.
fn try_parse_header(buf: &[u8; HEADER_BUF_SIZE], len: u8) -> Result<Option<(u8, usize, usize)>, ()> {
	let n = len as usize;
	if n < 2 {
		return Ok(None);
	}

	let mut reader = SliceReader::new(&buf[..n]).map_err(|_| ())?;
	match Header::decode(&mut reader) {
		Ok(header) => {
			let tag_byte: u8 = header.tag.into();
			let content_len = u32::from(header.length) as usize;
			let header_size = u32::from(reader.position()) as usize;
			Ok(Some((tag_byte, content_len, header_size)))
		}
		Err(_) => {
			// If buffer isn't full, assume we need more bytes; otherwise invalid
			if n < HEADER_BUF_SIZE {
				Ok(None)
			} else {
				Err(())
			}
		}
	}
}

/// Accumulate bytes into ctx.header_buf until the header can be parsed.
/// Returns number of bytes consumed from data.
fn accumulate_header(ctx: &mut SignBlockContext, data: &[u8]) -> usize {
	let mut consumed = 0;
	while consumed < data.len() && (ctx.header_len as usize) < HEADER_BUF_SIZE {
		ctx.header_buf[ctx.header_len as usize] = data[consumed];
		ctx.header_len += 1;
		consumed += 1;

		// Stop once we can determine the result
		match try_parse_header(&ctx.header_buf, ctx.header_len) {
			Ok(Some(_)) | Err(()) => break,
			Ok(None) => {} // need more bytes
		}
	}
	consumed
}

// ============================================================================
// State machine
// ============================================================================

/// Feed incoming block data to the incremental parser.
/// May trigger blocking NbglReview::show() calls when an operation is complete.
fn feed_data(ctx: &mut SignBlockContext, data: &[u8]) -> Result<(), Reply> {
	let mut pos = 0;

	while pos < data.len() {
		let consumed = match ctx.phase {
			ParsePhase::DetectVersion => feed_detect_version(ctx, &data[pos..])?,
			ParsePhase::SkipHeaderFields => feed_skip_header_fields(ctx, &data[pos..])?,
			ParsePhase::ReadOpsHeader => feed_read_ops_header(ctx, &data[pos..])?,
			ParsePhase::BufferOp => feed_buffer_op(ctx, &data[pos..])?,
			ParsePhase::SkipOversizedOp => feed_skip_oversized(ctx, &data[pos..]),
			ParsePhase::Trailing | ParsePhase::Failed => data.len() - pos,
		};
		pos += consumed;
	}

	Ok(())
}

fn feed_detect_version(ctx: &mut SignBlockContext, data: &[u8]) -> Result<usize, Reply> {
	let consumed = accumulate_header(ctx, data);

	match try_parse_header(&ctx.header_buf, ctx.header_len) {
		Ok(Some((tag, _content_len, _header_size))) => {
			match (ctx.block_version, ctx.v2_inner_entered, tag) {
				// V1: SEQUENCE at start
				(0, _, TAG_SEQUENCE) => {
					ctx.block_version = 1;
					ctx.fields_to_skip = V1_HEADER_FIELDS;
					ctx.skip_needs_header = true;
					ctx.header_len = 0;
					ctx.phase = ParsePhase::SkipHeaderFields;
				}
				// V2: [1] context tag at start
				(0, _, TAG_CONTEXT_1) => {
					ctx.block_version = 2;
					ctx.header_len = 0;
					// Stay in DetectVersion to read inner SEQUENCE
				}
				// V2: inner SEQUENCE after [1]
				(2, false, TAG_SEQUENCE) => {
					ctx.v2_inner_entered = true;
					ctx.fields_to_skip = V2_HEADER_FIELDS;
					ctx.skip_needs_header = true;
					ctx.header_len = 0;
					ctx.phase = ParsePhase::SkipHeaderFields;
				}
				// Any other combination is invalid
				_ => {
					ctx.phase = ParsePhase::Failed;
				}
			}
		}
		Err(()) => {
			ctx.phase = ParsePhase::Failed;
		}
		Ok(None) => {} // need more data
	}

	Ok(consumed)
}

fn feed_skip_header_fields(ctx: &mut SignBlockContext, data: &[u8]) -> Result<usize, Reply> {
	let mut pos = 0;

	while pos < data.len() && ctx.fields_to_skip > 0 {
		if ctx.skip_needs_header {
			let consumed = accumulate_header(ctx, &data[pos..]);
			pos += consumed;

			match try_parse_header(&ctx.header_buf, ctx.header_len) {
				Ok(Some((_tag, content_len, _header_size))) => {
					ctx.skip_remaining = content_len as u32;
					ctx.skip_needs_header = false;
					ctx.header_len = 0;

					// Capture account field (field 5 in V1, field 4 in V2)
					// When fields_to_skip == 3, we're processing the account field
					if ctx.fields_to_skip == 3 && content_len <= 34 {
						ctx.account_len = 0; // Reset for capturing
					}
				}
				Err(()) => {
					ctx.phase = ParsePhase::Failed;
					break;
				}
				Ok(None) => break, // need more data
			}
		} else {
			// Capture account field data if we're on the account field
			let is_account_field = ctx.fields_to_skip == 3;

			let available = data.len() - pos;
			let to_process = (ctx.skip_remaining as usize).min(available);

			if is_account_field && (ctx.account_len as usize) + to_process <= 34 {
				// Copy account data
				let start = ctx.account_len as usize;
				ctx.account[start..start + to_process].copy_from_slice(&data[pos..pos + to_process]);
				ctx.account_len += to_process as u8;
			}

			pos += to_process;
			ctx.skip_remaining -= to_process as u32;

			if ctx.skip_remaining == 0 {
				ctx.fields_to_skip -= 1;
				ctx.skip_needs_header = true;

				if ctx.fields_to_skip == 0 {
					ctx.phase = ParsePhase::ReadOpsHeader;
					break;
				}
			}
		}
	}

	Ok(pos)
}

fn feed_read_ops_header(ctx: &mut SignBlockContext, data: &[u8]) -> Result<usize, Reply> {
	let consumed = accumulate_header(ctx, data);

	match try_parse_header(&ctx.header_buf, ctx.header_len) {
		Ok(Some((TAG_SEQUENCE, content_len, _header_size))) => {
			ctx.header_len = 0;
			ctx.ops_remaining = content_len as u32;
			ctx.phase = if ctx.ops_remaining == 0 {
				ParsePhase::Trailing
			} else {
				ParsePhase::BufferOp
			};
		}
		Ok(Some(_)) => {
			// Wrong tag - expected SEQUENCE
			ctx.phase = ParsePhase::Failed;
		}
		Err(()) => {
			ctx.phase = ParsePhase::Failed;
		}
		Ok(None) => {} // need more data
	}

	Ok(consumed)
}

fn feed_buffer_op(ctx: &mut SignBlockContext, data: &[u8]) -> Result<usize, Reply> {
	let mut pos = 0;

	// Safety check: if ops_remaining is 0 and we're not buffering an operation,
	// transition to Trailing phase instead of trying to parse a new operation
	if ctx.ops_remaining == 0 && ctx.op_total == 0 {
		ctx.phase = ParsePhase::Trailing;
		return Ok(0); // Let Trailing phase handler consume the data
	}

	// Sub-phase 1: read the operation's DER header
	if ctx.op_total == 0 {
		let consumed = accumulate_header(ctx, &data[pos..]);
		pos += consumed;

		match try_parse_header(&ctx.header_buf, ctx.header_len) {
			Ok(Some((_tag, content_len, header_size))) => {
				let total_tlv = header_size + content_len;

				// Check bounds against ops_remaining
				if total_tlv as u32 > ctx.ops_remaining {
					ctx.phase = ParsePhase::Failed;
					return Ok(pos);
				}

				ctx.ops_remaining -= total_tlv as u32;

				if total_tlv > OP_BUF_SIZE {
					// Operation too large for buffer — blind-sign it individually
					ctx.op_index += 1;
					let op_ctx = OpContext { current: ctx.op_index as usize };
					if !show_blind_signing(ctx, "Operation", Some(&op_ctx))? {
						ctx.user_rejected = true;
					}

					// Skip the remaining content bytes
					ctx.skip_remaining = content_len as u32;
					ctx.header_len = 0;
					ctx.phase = ParsePhase::SkipOversizedOp;
					return Ok(pos);
				}

				// Copy header bytes into op_buf
				ctx.op_buf[..header_size].copy_from_slice(&ctx.header_buf[..header_size]);
				ctx.op_len = header_size as u16;
				ctx.op_total = total_tlv as u16;
				ctx.header_len = 0;
			}
			Err(()) => {
				ctx.phase = ParsePhase::Failed;
				return Ok(pos);
			}
			Ok(None) => return Ok(pos), // need more data for header
		}
	}

	// Sub-phase 2: buffer remaining operation bytes
	if ctx.op_total > 0 && ctx.op_len < ctx.op_total {
		let need = (ctx.op_total - ctx.op_len) as usize;
		let available = data.len() - pos;
		let to_copy = need.min(available);

		ctx.op_buf[ctx.op_len as usize..ctx.op_len as usize + to_copy].copy_from_slice(&data[pos..pos + to_copy]);
		ctx.op_len += to_copy as u16;
		pos += to_copy;
	}

	// Operation complete — parse and review
	if ctx.op_total > 0 && ctx.op_len == ctx.op_total {
		ctx.op_index += 1;

		let approved = review_single_operation(ctx)?;
		if !approved {
			ctx.user_rejected = true;
		}

		// Reset for next operation (even if rejected)
		ctx.op_total = 0;
		ctx.op_len = 0;

		if ctx.ops_remaining == 0 {
			ctx.phase = ParsePhase::Trailing;
		}
	}

	Ok(pos)
}

fn feed_skip_oversized(ctx: &mut SignBlockContext, data: &[u8]) -> usize {
	let available = data.len();
	let to_skip = (ctx.skip_remaining as usize).min(available);
	ctx.skip_remaining -= to_skip as u32;

	if ctx.skip_remaining == 0 {
		ctx.phase = if ctx.ops_remaining == 0 {
			ParsePhase::Trailing
		} else {
			ParsePhase::BufferOp
		};
	}

	to_skip
}

/// Parse a single buffered operation and show its review screen.
fn review_single_operation(ctx: &SignBlockContext) -> Result<bool, Reply> {
	let op_bytes = &ctx.op_buf[..ctx.op_len as usize];

	// Only show numbering when there are multiple operations.
	// op_index == 1 && ops_remaining == 0 means this is the sole operation.
	let op_ctx_val = OpContext { current: ctx.op_index as usize };
	let op_ctx = match (ctx.op_index, ctx.ops_remaining) {
		(1, 0) => None,         // Single operation - no numbering
		_ => Some(&op_ctx_val), // Multiple operations - show numbering
	};

	let op = match SliceReader::new(op_bytes)
		.ok()
		.and_then(|mut r| Operation::decode(&mut r).ok())
	{
		Some(op) => op,
		None => {
			return show_blind_signing(ctx, "Operation", op_ctx);
		}
	};

	match op {
		Operation::Send(send) => review_send(&send, ctx, op_ctx),
		Operation::Receive(recv) => review_receive(&recv, ctx, op_ctx),
		Operation::SetRep(rep) => review_set_rep(&rep, op_ctx),
		Operation::SetInfo(info) => review_set_info(&info, op_ctx),
		Operation::ModifyPermissions(perms) => review_modify_permissions(&perms, ctx, op_ctx),
		Operation::CreateIdentifier(create) => review_create_identifier(&create, ctx, op_ctx),
		Operation::TokenAdminSupply(supply) => review_token_supply(&supply, ctx, op_ctx),
		Operation::TokenAdminModifyBalance(balance) => review_token_balance(&balance, ctx, op_ctx),
		Operation::ManageCertificate(cert) => review_manage_certificate(&cert, ctx, op_ctx),
		Operation::MatchSwap(swap) => review_match_swap(&swap, ctx, op_ctx),
		Operation::CancelSwap(cancel) => review_cancel_swap(&cancel, ctx, op_ctx),
	}
}

// Shared static buffers for formatting review fields
static mut ADDR_BUF_1: [u8; MAX_ADDRESS_LEN] = [0; MAX_ADDRESS_LEN];
static mut ADDR_BUF_2: [u8; MAX_ADDRESS_LEN] = [0; MAX_ADDRESS_LEN];
static mut AMOUNT_BUF_1: [u8; 40] = [0; 40];
static mut AMOUNT_BUF_2: [u8; 40] = [0; 40];
static mut AMOUNT_BUF_3: [u8; 40] = [0; 40];
static mut PERM_BUF: [u8; 128] = [0; 128];
static mut PERM_EXT_BUF: [u8; 128] = [0; 128];
static mut SIGNER_BUF_1: [u8; MAX_ADDRESS_LEN] = [0; MAX_ADDRESS_LEN];
static mut SIGNER_BUF_2: [u8; MAX_ADDRESS_LEN] = [0; MAX_ADDRESS_LEN];
static mut OP_COUNT_BUF: [u8; 32] = [0u8; 32];

/// Operation numbering (e.g. "Send #3").
struct OpContext {
	current: usize, // 1-based
}

impl OpContext {
	fn format_title(&self, op_name: &str) -> &'static str {
		unsafe {
			let buf = &mut *(&raw mut OP_COUNT_BUF);
			let mut pos = 0;
			let name_bytes = op_name.as_bytes();
			let name_len = name_bytes.len().min(buf.len() - 10); // Reserve space for " #N"
			buf[..name_len].copy_from_slice(&name_bytes[..name_len]);
			pos += name_len;
			buf[pos] = b' ';
			pos += 1;
			buf[pos] = b'#';
			pos += 1;
			pos += format_u128(self.current as u128, &mut buf[pos..]);
			core::str::from_utf8_unchecked(&buf[..pos])
		}
	}
}

fn review_send(send: &SendOp, ctx: &SignBlockContext, op_ctx: Option<&OpContext>) -> Result<bool, Reply> {
	let to = send.to.as_bytes();
	let amount = send.amount.as_bytes();
	let token = send.token.as_bytes();

	if to.len() > MAX_PUBKEY_LEN || token.len() > MAX_PUBKEY_LEN {
		return show_blind_signing(ctx, "Send", op_ctx);
	}

	let signer_str = get_signer_address_str();
	let to_str = unsafe { format_address_to_str(to, &mut *(&raw mut ADDR_BUF_1)) };
	let amount_str = unsafe { format_token_amount_to_str(amount, token, &mut *(&raw mut AMOUNT_BUF_1)) };

	// Check if token is in cache (to decide if we need separate Token field)
	// Handle both 33-byte and 34-byte token formats
	let lookup_bytes = if token.len() == 34 {
		&token[1..]
	} else if token.len() == 33 {
		token
	} else {
		&[][..]
	};

	let token_in_cache = if lookup_bytes.len() == 33 {
		if let Ok(token_arr) = <[u8; 33]>::try_from(lookup_bytes) {
			let cache = crate::handlers::provide_token_info::get_token_cache();
			cache.lookup(&token_arr).is_some()
		} else {
			false
		}
	} else {
		false
	};

	let mut fields = [
		Field { name: "From", value: signer_str },
		Field { name: "To", value: to_str },
		Field { name: "Amount", value: amount_str },
		Field { name: "", value: "" },
		Field { name: "", value: "" },
	];
	let mut count = 3;

	// Only show separate Token field if token NOT in cache
	if !token_in_cache {
		let token_str = unsafe { format_token_to_str(token, &mut *(&raw mut ADDR_BUF_2)) };
		fields[count] = Field { name: "Token", value: token_str };
		count += 1;
	}

	// Memo is security-critical for exchange deposits
	if let Some(ext) = &send.external {
		let ext_str = ext.as_str();
		if !ext_str.is_empty() {
			fields[count] = Field { name: "Memo", value: ext_str };
			count += 1;
		}
	}

	let title = op_ctx.map_or("Send", |c| c.format_title("Send"));
	let approved = NbglReview::new()
		.titles("Review", title, "Confirm transaction?")
		.show(&fields[..count]);

	Ok(approved)
}

fn review_receive(recv: &ReceiveOp, ctx: &SignBlockContext, op_ctx: Option<&OpContext>) -> Result<bool, Reply> {
	let from = recv.from.as_bytes();
	let amount = recv.amount.as_bytes();
	let token = recv.token.as_bytes();

	if from.len() > MAX_PUBKEY_LEN || token.len() > MAX_PUBKEY_LEN {
		return show_blind_signing(ctx, "Receive", op_ctx);
	}

	let signer_str = get_signer_address_str();
	let from_str = unsafe { format_address_to_str(from, &mut *(&raw mut ADDR_BUF_1)) };
	let amount_str = unsafe { format_token_amount_to_str(amount, token, &mut *(&raw mut AMOUNT_BUF_1)) };

	// Check if token is in cache (to decide if we need separate Token field)
	// Handle both 33-byte and 34-byte token formats
	let lookup_bytes = if token.len() == 34 {
		&token[1..]
	} else if token.len() == 33 {
		token
	} else {
		&[][..]
	};

	let token_in_cache = if lookup_bytes.len() == 33 {
		if let Ok(token_arr) = <[u8; 33]>::try_from(lookup_bytes) {
			let cache = crate::handlers::provide_token_info::get_token_cache();
			cache.lookup(&token_arr).is_some()
		} else {
			false
		}
	} else {
		false
	};

	let exact_str = if recv.exact {
		"Yes"
	} else {
		"No"
	};

	let mut fields = [
		Field { name: "Account", value: signer_str },
		Field { name: "From", value: from_str },
		Field { name: "Amount", value: amount_str },
		Field { name: "", value: "" },
		Field { name: "", value: "" },
		Field { name: "", value: "" },
	];
	let mut count = 3;

	// Only show separate Token field if token NOT in cache
	if !token_in_cache {
		let token_str = unsafe { format_token_to_str(token, &mut *(&raw mut ADDR_BUF_2)) };
		fields[count] = Field { name: "Token", value: token_str };
		count += 1;
	}

	// Add Exact Match field
	fields[count] = Field { name: "Exact Match", value: exact_str };
	count += 1;

	if let Some(fwd) = &recv.forward {
		let fwd_bytes = fwd.as_bytes();
		if fwd_bytes.len() <= MAX_PUBKEY_LEN {
			static mut FWD_BUF: [u8; MAX_ADDRESS_LEN] = [0; MAX_ADDRESS_LEN];
			let fwd_str = unsafe { format_address_to_str(fwd_bytes, &mut *(&raw mut FWD_BUF)) };
			fields[count] = Field { name: "Forward To", value: fwd_str };
			count += 1;
		}
	}

	let title = op_ctx.map_or("Receive", |c| c.format_title("Receive"));
	let approved = NbglReview::new()
		.titles("Review", title, "Confirm transaction?")
		.show(&fields[..count]);

	Ok(approved)
}

fn review_set_rep(rep: &SetRepOp, op_ctx: Option<&OpContext>) -> Result<bool, Reply> {
	let to = rep.to.as_bytes();

	let signer_str = get_signer_address_str();
	let rep_str = unsafe { format_address_to_str(to, &mut *(&raw mut ADDR_BUF_1)) };

	let title = op_ctx.map_or("Set Rep", |c| c.format_title("Set Rep"));
	let approved = NbglReview::new()
		.titles("Review", title, "Confirm transaction?")
		.show(&[Field { name: "Account", value: signer_str }, Field { name: "Representative", value: rep_str }]);

	Ok(approved)
}

static mut META_DECODE_BUF: [u8; 512] = [0u8; 512];

fn review_set_info(info: &SetInfoOp, op_ctx: Option<&OpContext>) -> Result<bool, Reply> {
	use keetanetwork_block::metadata::{decode_metadata, MetadataDisplay};
	let title = op_ctx.map_or("Set Info", |c| c.format_title("Set Info"));

	let signer_str = get_signer_address_str();
	let name = info.name.as_str();
	let desc = info.description.as_str();
	let metadata_raw = info.metadata.as_str();

	let default_perm_str: Option<&str> = info.default_permission.as_ref().map(|p| unsafe {
		let len = format_base_permissions(p.base, &mut *(&raw mut PERM_BUF));
		if len == 0 {
			"None"
		} else {
			core::str::from_utf8_unchecked({
				let b: &[u8; 128] = &*(&raw const PERM_BUF);
				&b[..len]
			})
		}
	});

	let ext_perm_str: Option<&str> = info.default_permission.as_ref().and_then(|p| {
		if p.external == 0 {
			None
		} else {
			unsafe {
				let len = format_external_permissions(p.external, &mut *(&raw mut PERM_EXT_BUF));
				Some(core::str::from_utf8_unchecked({
					let b: &[u8; 128] = &*(&raw const PERM_EXT_BUF);
					&b[..len]
				}))
			}
		}
	});

	let meta_result = unsafe { decode_metadata(metadata_raw, &mut *(&raw mut META_DECODE_BUF)) };

	match meta_result {
		MetadataDisplay::Empty => {
			let mut fields = [
				Field { name: "Account", value: signer_str },
				Field { name: "Name", value: name },
				Field { name: "Description", value: desc },
				Field { name: "", value: "" },
				Field { name: "", value: "" },
			];
			let mut count = 3;

			if let Some(perm_str) = default_perm_str {
				fields[count] = Field { name: "Default Permissions", value: perm_str };
				count += 1;
			}

			if let Some(ext_str) = ext_perm_str {
				fields[count] = Field { name: "External Perms", value: ext_str };
				count += 1;
			}

			let approved = NbglReview::new()
				.titles("Review", title, "Confirm transaction?")
				.show(&fields[..count]);
			Ok(approved)
		}
		MetadataDisplay::Decoded(meta) => {
			let mut fields = [
				Field { name: "Account", value: signer_str },
				Field { name: "Name", value: name },
				Field { name: "Description", value: desc },
				Field { name: "", value: "" },
				Field { name: "", value: "" },
				Field { name: "", value: "" },
				Field { name: "", value: "" },
				Field { name: "", value: "" },
			];
			let mut count = 3;

			if let Some(symbol) = meta.symbol_str() {
				fields[count] = Field { name: "Symbol", value: symbol };
				count += 1;
			}

			if let Some(asset_id) = meta.asset_id_str() {
				fields[count] = Field { name: "Asset ID", value: asset_id };
				count += 1;
			}

			if let Some(authority) = meta.authority_str() {
				fields[count] = Field { name: "Authority", value: authority };
				count += 1;
			}

			if let Some(perm_str) = default_perm_str {
				fields[count] = Field { name: "Default Permissions", value: perm_str };
				count += 1;
			}

			if let Some(ext_str) = ext_perm_str {
				fields[count] = Field { name: "External Perms", value: ext_str };
				count += 1;
			}

			let approved = NbglReview::new()
				.titles("Review", title, "Confirm transaction?")
				.show(&fields[..count]);
			Ok(approved)
		}
		MetadataDisplay::Unknown | MetadataDisplay::Invalid => {
			// Check if blind signing is enabled in settings
			if !is_blind_signing_enabled() {
				// Blind signing is disabled - show error and reject
				use ledger_device_sdk::nbgl::NbglStatus;
				NbglStatus::new()
					.text("Blind signing must be\nenabled in Settings")
					.show(false);
				return Ok(false);
			}

			let mut fields = [
				Field { name: "Account", value: signer_str },
				Field { name: "Name", value: name },
				Field { name: "Description", value: desc },
				Field { name: "", value: "" },
				Field { name: "", value: "" },
			];
			let mut count = 3;

			if let Some(perm_str) = default_perm_str {
				fields[count] = Field { name: "Default Permissions", value: perm_str };
				count += 1;
			}

			if let Some(ext_str) = ext_perm_str {
				fields[count] = Field { name: "External Perms", value: ext_str };
				count += 1;
			}

			let approved = NbglReview::new()
				.blind()
				.titles("Review", title, "Confirm transaction?")
				.show(&fields[..count]);
			Ok(approved)
		}
	}
}

fn review_modify_permissions(
	perms: &ModifyPermissionsOp,
	ctx: &SignBlockContext,
	op_ctx: Option<&OpContext>,
) -> Result<bool, Reply> {
	let principal = perms.principal.as_bytes();

	if principal.len() > MAX_PUBKEY_LEN {
		return show_blind_signing(ctx, "Modify Perms", op_ctx);
	}

	let signer_str = get_signer_address_str();
	let principal_str = unsafe { format_address_to_str(principal, &mut *(&raw mut ADDR_BUF_1)) };

	let action_str = match perms.method {
		AdjustMethod::Add => "Add",
		AdjustMethod::Subtract => "Remove",
		AdjustMethod::Set => "Set",
	};

	let perm_str = match perms.permissions.value() {
		Some(p) => unsafe {
			let len = format_base_permissions(p.base, &mut *(&raw mut PERM_BUF));
			if len == 0 {
				"None"
			} else {
				core::str::from_utf8_unchecked({
					let b: &[u8; 128] = &*(&raw const PERM_BUF);
					&b[..len]
				})
			}
		},
		None => "Clear",
	};

	let ext_perm_str: Option<&str> = perms.permissions.value().and_then(|p| {
		if p.external == 0 {
			None
		} else {
			unsafe {
				let len = format_external_permissions(p.external, &mut *(&raw mut PERM_EXT_BUF));
				Some(core::str::from_utf8_unchecked({
					let b: &[u8; 128] = &*(&raw const PERM_EXT_BUF);
					&b[..len]
				}))
			}
		}
	});

	let mut fields = [
		Field { name: "Account", value: signer_str },
		Field { name: "Principal", value: principal_str },
		Field { name: "Action", value: action_str },
		Field { name: "Permissions", value: perm_str },
		Field { name: "", value: "" },
		Field { name: "", value: "" },
	];
	let mut count = 4;

	if let Some(ext_str) = ext_perm_str {
		fields[count] = Field { name: "External Perms", value: ext_str };
		count += 1;
	}

	if let Some(target) = &perms.target {
		let target_bytes = target.as_bytes();
		if target_bytes.len() <= MAX_PUBKEY_LEN {
			let target_str = unsafe { format_address_to_str(target_bytes, &mut *(&raw mut ADDR_BUF_2)) };
			fields[count] = Field { name: "Target", value: target_str };
			count += 1;
		}
	}

	let title = op_ctx.map_or("Modify Perms", |c| c.format_title("Modify Perms"));
	let approved = NbglReview::new()
		.titles("Review", title, "Confirm transaction?")
		.show(&fields[..count]);

	Ok(approved)
}

fn review_create_identifier(
	create: &CreateIdentifierOp,
	ctx: &SignBlockContext,
	op_ctx: Option<&OpContext>,
) -> Result<bool, Reply> {
	let id = create.identifier.as_bytes();

	let type_name = match &create.create_arguments {
		Some(CreateIdentifierArgs::Multisig(_)) => "Create Multisig",
		Some(CreateIdentifierArgs::Swap(_)) => "Create Swap",
		None => "Create Token",
	};

	if id.len() > MAX_PUBKEY_LEN {
		return show_blind_signing(ctx, type_name, op_ctx);
	}

	let title = op_ctx.map_or(type_name, |c| c.format_title(type_name));

	let signer_str = get_signer_address_str();
	let id_str = unsafe { format_address_to_str(id, &mut *(&raw mut ADDR_BUF_1)) };

	match &create.create_arguments {
		Some(CreateIdentifierArgs::Multisig(m)) => {
			let signer_count = m.signer_count().unwrap_or(0);

			let quorum_str = unsafe {
				let buf = &mut *(&raw mut AMOUNT_BUF_1);
				let mut pos = 0;
				pos += format_u128(m.quorum as u128, &mut buf[pos..]);
				buf[pos..pos + 4].copy_from_slice(b" of ");
				pos += 4;
				pos += format_u128(signer_count as u128, &mut buf[pos..]);
				core::str::from_utf8_unchecked(&buf[..pos])
			};

			if signer_count > 3 {
				return show_blind_signing(ctx, "Create Multisig", op_ctx);
			}

			let mut signer_strs: [&str; 3] = ["", "", ""];
			let mut signer_idx = 0;

			for signer_result in m.iter_signers() {
				let signer_key = match signer_result {
					Ok(key) => key,
					Err(_) => return show_blind_signing(ctx, "Create Multisig", op_ctx),
				};

				if signer_key.len() > MAX_PUBKEY_LEN {
					return show_blind_signing(ctx, "Create Multisig", op_ctx);
				}

				if signer_idx < 3 {
					let ms_signer_str = unsafe {
						match signer_idx {
							0 => format_address_to_str(signer_key, &mut *(&raw mut SIGNER_BUF_1)),
							1 => format_address_to_str(signer_key, &mut *(&raw mut SIGNER_BUF_2)),
							_ => format_address_to_str(signer_key, &mut *(&raw mut ADDR_BUF_2)),
						}
					};
					signer_strs[signer_idx] = ms_signer_str;
					signer_idx += 1;
				}
			}

			let mut fields = [
				Field { name: "Account", value: signer_str },
				Field { name: "Identifier", value: id_str },
				Field { name: "Quorum", value: quorum_str },
				Field { name: "", value: "" },
				Field { name: "", value: "" },
				Field { name: "", value: "" },
			];
			let mut count = 3;

			if signer_count >= 1 {
				fields[count] = Field { name: "Signer 1", value: signer_strs[0] };
				count += 1;
			}
			if signer_count >= 2 {
				fields[count] = Field { name: "Signer 2", value: signer_strs[1] };
				count += 1;
			}
			if signer_count >= 3 {
				fields[count] = Field { name: "Signer 3", value: signer_strs[2] };
				count += 1;
			}

			let approved = NbglReview::new()
				.titles("Review", title, "Confirm transaction?")
				.show(&fields[..count]);

			Ok(approved)
		}
		Some(CreateIdentifierArgs::Swap(s)) => {
			let sell_token = s.sell_token_rate.token.as_bytes();
			let buy_token = s.buy_token_rate.token.as_bytes();

			if sell_token.len() > MAX_PUBKEY_LEN || buy_token.len() > MAX_PUBKEY_LEN {
				return show_blind_signing(ctx, "Create Swap", op_ctx);
			}

			// Format tokens with symbol lookup (fallback to full address if not cached)
			let sell_token_str = unsafe { format_token_to_str(sell_token, &mut *(&raw mut ADDR_BUF_2)) };
			let buy_token_str = unsafe { format_token_to_str(buy_token, &mut *(&raw mut SIGNER_BUF_2)) };

			let sell_rate_str =
				unsafe { format_amount_to_str(s.sell_token_rate.rate.as_bytes(), &mut *(&raw mut AMOUNT_BUF_1)) };
			let buy_rate_str =
				unsafe { format_amount_to_str(s.buy_token_rate.rate.as_bytes(), &mut *(&raw mut AMOUNT_BUF_2)) };
			let quantity_str = unsafe { format_amount_to_str(s.quantity.as_bytes(), &mut *(&raw mut AMOUNT_BUF_3)) };

			let approved = NbglReview::new()
				.titles("Review", title, "Confirm transaction?")
				.show(&[
					Field { name: "Account", value: signer_str },
					Field { name: "Identifier", value: id_str },
					Field { name: "Sell Token", value: sell_token_str },
					Field { name: "Sell Rate", value: sell_rate_str },
					Field { name: "Buy Token", value: buy_token_str },
					Field { name: "Buy Rate", value: buy_rate_str },
					Field { name: "Quantity", value: quantity_str },
				]);

			Ok(approved)
		}
		None => {
			let approved = NbglReview::new()
				.titles("Review", title, "Confirm transaction?")
				.show(&[
					Field { name: "Account", value: signer_str },
					Field { name: "Identifier", value: id_str },
					Field { name: "Type", value: "Token/Account" },
				]);

			Ok(approved)
		}
	}
}

fn review_token_supply(
	supply: &TokenAdminSupplyOp,
	ctx: &SignBlockContext,
	op_ctx: Option<&OpContext>,
) -> Result<bool, Reply> {
	let amount = supply.amount.as_bytes();

	// Try to get token address from block account (skip first byte for algorithm)
	let token_address = if ctx.account_len == 34 {
		&ctx.account[1..34]
	} else {
		&[]
	};

	let signer_str = get_signer_address_str();

	// Format amount with token symbol if available
	let amount_str = unsafe { format_token_amount_to_str(amount, token_address, &mut *(&raw mut AMOUNT_BUF_1)) };

	let action_str = match supply.method {
		AdjustMethodRelative::Add => "Mint",
		AdjustMethodRelative::Subtract => "Burn",
	};

	let title = op_ctx.map_or("Token Supply", |c| c.format_title("Token Supply"));
	let approved = NbglReview::new()
		.titles("Review", title, "Confirm transaction?")
		.show(&[
			Field { name: "Account", value: signer_str },
			Field { name: "Action", value: action_str },
			Field { name: "Amount", value: amount_str },
		]);

	Ok(approved)
}

fn review_token_balance(
	balance: &TokenAdminModifyBalanceOp,
	ctx: &SignBlockContext,
	op_ctx: Option<&OpContext>,
) -> Result<bool, Reply> {
	let token = balance.token.as_bytes();
	let amount = balance.amount.as_bytes();

	if token.len() > MAX_PUBKEY_LEN {
		return show_blind_signing(ctx, "Token Balance", op_ctx);
	}

	let signer_str = get_signer_address_str();
	let amount_str = unsafe { format_token_amount_to_str(amount, token, &mut *(&raw mut AMOUNT_BUF_1)) };

	// Check if token is in cache (to decide if we need separate Token field)
	// Handle both 33-byte and 34-byte token formats
	let lookup_bytes = if token.len() == 34 {
		&token[1..]
	} else if token.len() == 33 {
		token
	} else {
		&[][..]
	};

	let token_in_cache = if lookup_bytes.len() == 33 {
		if let Ok(token_arr) = <[u8; 33]>::try_from(lookup_bytes) {
			let cache = crate::handlers::provide_token_info::get_token_cache();
			cache.lookup(&token_arr).is_some()
		} else {
			false
		}
	} else {
		false
	};

	let action_str = match balance.method {
		AdjustMethod::Add => "Add",
		AdjustMethod::Subtract => "Subtract",
		AdjustMethod::Set => "Set",
	};

	let mut fields = [
		Field { name: "Account", value: signer_str },
		Field { name: "", value: "" },
		Field { name: "Action", value: action_str },
		Field { name: "Amount", value: amount_str },
	];
	let mut count = 1;

	// Only show separate Token field if token NOT in cache
	if !token_in_cache {
		let token_str = unsafe { format_token_to_str(token, &mut *(&raw mut ADDR_BUF_1)) };
		fields[count] = Field { name: "Token", value: token_str };
		count += 1;
	}

	// Add Action and Amount (already in array)
	count += 2;

	let title = op_ctx.map_or("Token Balance", |c| c.format_title("Token Balance"));
	let approved = NbglReview::new()
		.titles("Review", title, "Confirm transaction?")
		.show(&fields[..count]);

	Ok(approved)
}

fn review_manage_certificate(
	cert: &ManageCertificateOp,
	ctx: &SignBlockContext,
	op_ctx: Option<&OpContext>,
) -> Result<bool, Reply> {
	let action_str = match cert.method {
		AdjustMethodRelative::Add => "Add Certificate",
		AdjustMethodRelative::Subtract => "Remove Certificate",
	};

	show_blind_signing(ctx, action_str, op_ctx)
}

fn review_match_swap(swap: &MatchSwapOp, ctx: &SignBlockContext, op_ctx: Option<&OpContext>) -> Result<bool, Reply> {
	let swap_id = swap.swap.as_bytes();
	let other_id = swap.other.as_bytes();

	if swap_id.len() > MAX_PUBKEY_LEN || other_id.len() > MAX_PUBKEY_LEN {
		return show_blind_signing(ctx, "Match Swap", op_ctx);
	}

	let signer_str = get_signer_address_str();
	let swap_str = unsafe { format_address_to_str(swap_id, &mut *(&raw mut ADDR_BUF_1)) };
	let other_str = unsafe { format_address_to_str(other_id, &mut *(&raw mut ADDR_BUF_2)) };

	// Format Sell and Buy amounts with token symbols (if cached)
	let sell_token = swap.sell.token.as_bytes();
	let buy_token = swap.buy.token.as_bytes();
	let sell_amount_str =
		unsafe { format_token_amount_to_str(swap.sell.value.as_bytes(), sell_token, &mut *(&raw mut AMOUNT_BUF_1)) };
	let buy_amount_str =
		unsafe { format_token_amount_to_str(swap.buy.value.as_bytes(), buy_token, &mut *(&raw mut AMOUNT_BUF_2)) };

	let mut fields = [
		Field { name: "Account", value: signer_str },
		Field { name: "Swap", value: swap_str },
		Field { name: "Match With", value: other_str },
		Field { name: "Sell", value: sell_amount_str },
		Field { name: "Buy", value: buy_amount_str },
		Field { name: "", value: "" },
		Field { name: "", value: "" },
		Field { name: "", value: "" },
	];
	let mut count = 5;

	if let NullOr::Value(fee) = &swap.fee {
		// Determine which token to use for fee decimals (if any)
		let fee_token_addr = if let NullOr::Value(fee_token) = &fee.token {
			fee_token.as_bytes()
		} else {
			&[] // No token specified, will use 0 decimals
		};

		let fee_amount_str =
			unsafe { format_token_amount_to_str(fee.value.as_bytes(), fee_token_addr, &mut *(&raw mut AMOUNT_BUF_3)) };
		fields[count] = Field { name: "Fee", value: fee_amount_str };
		count += 1;

		if let NullOr::Value(fee_token) = &fee.token {
			let fee_token_bytes = fee_token.as_bytes();
			if fee_token_bytes.len() <= MAX_PUBKEY_LEN {
				// Check if fee token is in cache
				let fee_token_in_cache = if fee_token_bytes.len() == 33 {
					if let Ok(token_arr) = <[u8; 33]>::try_from(fee_token_bytes) {
						let cache = crate::handlers::provide_token_info::get_token_cache();
						cache.lookup(&token_arr).is_some()
					} else {
						false
					}
				} else {
					false
				};

				// Only show separate Fee Token field if NOT in cache
				if !fee_token_in_cache {
					let fee_token_str = unsafe { format_token_to_str(fee_token_bytes, &mut *(&raw mut SIGNER_BUF_1)) };
					fields[count] = Field { name: "Fee Token", value: fee_token_str };
					count += 1;
				}
			}
		}

		let recipient_bytes = fee.recipient.as_bytes();
		if recipient_bytes.len() <= MAX_PUBKEY_LEN {
			let recipient_str = unsafe { format_address_to_str(recipient_bytes, &mut *(&raw mut SIGNER_BUF_2)) };
			fields[count] = Field { name: "Fee To", value: recipient_str };
			count += 1;
		}
	}

	let title = op_ctx.map_or("Match Swap", |c| c.format_title("Match Swap"));
	let approved = NbglReview::new()
		.titles("Review", title, "Confirm transaction?")
		.show(&fields[..count]);

	Ok(approved)
}

fn review_cancel_swap(
	cancel: &CancelSwapOp,
	ctx: &SignBlockContext,
	op_ctx: Option<&OpContext>,
) -> Result<bool, Reply> {
	let swap_id = cancel.swap.as_bytes();
	let token = cancel.sell.token.as_bytes();

	if swap_id.len() > MAX_PUBKEY_LEN || token.len() > MAX_PUBKEY_LEN {
		return show_blind_signing(ctx, "Cancel Swap", op_ctx);
	}

	let signer_str = get_signer_address_str();
	let swap_str = unsafe { format_address_to_str(swap_id, &mut *(&raw mut ADDR_BUF_1)) };
	let return_str =
		unsafe { format_token_amount_to_str(cancel.sell.value.as_bytes(), token, &mut *(&raw mut AMOUNT_BUF_1)) };

	// Check if token is in cache (to decide if we need separate Token field)
	// Handle both 33-byte and 34-byte token formats
	let lookup_bytes = if token.len() == 34 {
		&token[1..]
	} else if token.len() == 33 {
		token
	} else {
		&[][..]
	};

	let token_in_cache = if lookup_bytes.len() == 33 {
		if let Ok(token_arr) = <[u8; 33]>::try_from(lookup_bytes) {
			let cache = crate::handlers::provide_token_info::get_token_cache();
			cache.lookup(&token_arr).is_some()
		} else {
			false
		}
	} else {
		false
	};

	let mut fields = [
		Field { name: "Account", value: signer_str },
		Field { name: "Swap", value: swap_str },
		Field { name: "Return", value: return_str },
		Field { name: "", value: "" },
		Field { name: "", value: "" },
		Field { name: "", value: "" },
	];
	let mut count = 3;

	// Only show separate Token field if token NOT in cache
	if !token_in_cache {
		let token_str = unsafe { format_token_to_str(token, &mut *(&raw mut ADDR_BUF_2)) };
		fields[count] = Field { name: "Token", value: token_str };
		count += 1;
	}

	if let NullOr::Value(fee) = &cancel.fee {
		// Determine which token to use for fee decimals
		let fee_token_addr = if let NullOr::Value(fee_token) = &fee.token {
			fee_token.as_bytes()
		} else {
			token // Use main swap token if fee token not specified
		};

		let fee_amount_str =
			unsafe { format_token_amount_to_str(fee.value.as_bytes(), fee_token_addr, &mut *(&raw mut AMOUNT_BUF_2)) };
		fields[count] = Field { name: "Fee", value: fee_amount_str };
		count += 1;

		if let NullOr::Value(fee_token) = &fee.token {
			let fee_token_bytes = fee_token.as_bytes();
			if fee_token_bytes.len() <= MAX_PUBKEY_LEN {
				// Check if fee token is in cache
				let fee_token_in_cache = if fee_token_bytes.len() == 33 {
					if let Ok(token_arr) = <[u8; 33]>::try_from(fee_token_bytes) {
						let cache = crate::handlers::provide_token_info::get_token_cache();
						cache.lookup(&token_arr).is_some()
					} else {
						false
					}
				} else {
					false
				};

				// Only show separate Fee Token field if NOT in cache
				if !fee_token_in_cache {
					let fee_token_str = unsafe { format_token_to_str(fee_token_bytes, &mut *(&raw mut SIGNER_BUF_1)) };
					fields[count] = Field { name: "Fee Token", value: fee_token_str };
					count += 1;
				}
			}
		}
	}

	let title = op_ctx.map_or("Cancel Swap", |c| c.format_title("Cancel Swap"));
	let approved = NbglReview::new()
		.titles("Review", title, "Confirm transaction?")
		.show(&fields[..count]);

	Ok(approved)
}

/// Format base permission bits as comma-separated names, returns bytes written.
/// Appends "UNKNOWN" if unrecognized bits are present.
fn format_base_permissions(base: u64, buf: &mut [u8]) -> usize {
	let mut remaining = base;
	let mut pos = 0;
	let mut first = true;

	for &(mask, name) in &BASE_PERMISSIONS {
		if remaining & mask != 0 {
			if !first && pos + 2 < buf.len() {
				buf[pos] = b',';
				buf[pos + 1] = b' ';
				pos += 2;
			}
			first = false;
			remaining &= !mask;

			let name_bytes = name.as_bytes();
			let name_len = name_bytes.len();
			if pos + name_len <= buf.len() {
				buf[pos..pos + name_len].copy_from_slice(name_bytes);
				pos += name_len;
			}
		}
	}

	if remaining != 0 {
		if !first && pos + 2 < buf.len() {
			buf[pos] = b',';
			buf[pos + 1] = b' ';
			pos += 2;
		}
		let warn = b"UNKNOWN";
		let warn_len = warn.len().min(buf.len().saturating_sub(pos));
		buf[pos..pos + warn_len].copy_from_slice(&warn[..warn_len]);
		pos += warn_len;
	}

	pos
}

/// Format external permission bits as `value = [bit positions]`, returns bytes written.
fn format_external_permissions(external: u64, buf: &mut [u8]) -> usize {
	if external == 0 {
		return 0;
	}

	let mut pos = 0;
	pos += format_u128(external as u128, &mut buf[pos..]);

	let eq = b" = [";
	if pos + eq.len() <= buf.len() {
		buf[pos..pos + eq.len()].copy_from_slice(eq);
		pos += eq.len();
	}

	let mut first = true;
	for bit in 0..64u32 {
		if external & (1u64 << bit) != 0 {
			if !first && pos + 2 < buf.len() {
				buf[pos] = b',';
				buf[pos + 1] = b' ';
				pos += 2;
			}
			first = false;
			pos += format_u128(bit as u128, &mut buf[pos..]);
		}
	}

	if pos < buf.len() {
		buf[pos] = b']';
		pos += 1;
	}

	pos
}

/// Format a raw key + key type to an address string using a static buffer.
fn address_to_str<'a>(raw_key: &[u8], key_type: u8, buf: &'a mut [u8]) -> &'a str {
	let len = generate_address(raw_key, key_type, buf);
	unsafe { core::str::from_utf8_unchecked(&buf[..len]) }
}

/// Format an on-chain account value (`keyType || rawKey`) to an address
/// string, mirroring node-rs `to_public_key_string`.
fn format_address_to_str<'a>(account: &[u8], buf: &'a mut [u8]) -> &'a str {
	match account.split_first() {
		Some((key_type, raw_key)) => address_to_str(raw_key, *key_type, buf),
		None => "",
	}
}

/// Format a token address, using symbol from cache if available.
/// Falls back to full address if not in cache.
fn format_token_to_str<'a>(token_address: &[u8], buf: &'a mut [u8]) -> &'a str {
	// Try to lookup in token cache
	// Handle both 33-byte (compressed key only) and 34-byte (algo prefix + key) formats
	let lookup_bytes = if token_address.len() == 34 {
		// Skip algorithm prefix byte for 34-byte tokens (used in CreateSwap)
		&token_address[1..]
	} else if token_address.len() == 33 {
		// Use as-is for 33-byte tokens (used in Send/Receive)
		token_address
	} else {
		// Invalid length - fall back to full address
		return format_address_to_str(token_address, buf);
	};

	if let Ok(token_addr_arr) = <[u8; 33]>::try_from(lookup_bytes) {
		let cache = crate::handlers::provide_token_info::get_token_cache();

		if let Some(entry) = cache.lookup(&token_addr_arr) {
			// Found in cache - return symbol
			let symbol_len = entry.symbol_len as usize;
			buf[..symbol_len].copy_from_slice(&entry.symbol[..symbol_len]);
			return unsafe { core::str::from_utf8_unchecked(&buf[..symbol_len]) };
		}
	}

	// Not in cache - fall back to full address.
	// 33-byte tokens carry no key type; secp256k1 (0x00) is implied.
	if token_address.len() == 33 {
		return address_to_str(token_address, Algorithm::Secp256k1 as u8, buf);
	}

	format_address_to_str(token_address, buf)
}

/// Format an amount to a decimal string using a static buffer.
/// Returns a string reference to the formatted amount.
fn format_amount_to_str<'a>(bytes: &[u8], buf: &'a mut [u8]) -> &'a str {
	unsafe {
		let len = format_amount(bytes, buf);
		core::str::from_utf8_unchecked(&buf[..len])
	}
}

/// Format a token amount with decimal point and symbol (e.g., "1.0 SYMBOL").
/// If token is in cache, appends symbol after amount.
/// Falls back to plain amount if token not found in cache.
fn format_token_amount_to_str<'a>(amount_bytes: &[u8], token_address: &[u8], buf: &'a mut [u8]) -> &'a str {
	// Lookup token to get decimals and symbol
	// Handle both 33-byte (compressed key only) and 34-byte (algo prefix + key) formats
	let lookup_bytes = if token_address.len() == 34 {
		// Skip algorithm prefix byte for 34-byte tokens
		&token_address[1..]
	} else if token_address.len() == 33 {
		// Use as-is for 33-byte tokens
		token_address
	} else {
		// Invalid length - no token info
		&[][..]
	};

	let token_info = if lookup_bytes.len() == 33 {
		if let Ok(token_arr) = <[u8; 33]>::try_from(lookup_bytes) {
			let cache = crate::handlers::provide_token_info::get_token_cache();
			cache.lookup(&token_arr)
		} else {
			None
		}
	} else {
		None
	};

	unsafe {
		let mut len = if let Some(entry) = token_info {
			// Format with decimals
			format_amount_with_decimals(amount_bytes, entry.decimals, buf)
		} else {
			// No decimals if token not in cache
			format_amount_with_decimals(amount_bytes, 0, buf)
		};

		// Append symbol if token was in cache
		if let Some(entry) = token_info {
			let symbol_len = entry.symbol_len as usize;
			if len + 1 + symbol_len <= buf.len() {
				buf[len] = b' ';
				len += 1;
				buf[len..len + symbol_len].copy_from_slice(&entry.symbol[..symbol_len]);
				len += symbol_len;
			}
		}

		core::str::from_utf8_unchecked(&buf[..len])
	}
}

fn show_blind_signing(ctx: &SignBlockContext, op_name: &str, op_ctx: Option<&OpContext>) -> Result<bool, Reply> {
	// Check if blind signing is enabled in settings
	if !is_blind_signing_enabled() {
		// Blind signing is disabled - show error and reject
		use ledger_device_sdk::nbgl::NbglStatus;
		NbglStatus::new()
			.text("Blind signing must be\nenabled in Settings")
			.show(false);
		return Ok(false);
	}

	static mut SIZE_BUF: [u8; 16] = [0u8; 16];
	let signer_str = get_signer_address_str();
	let size_str = unsafe {
		let buf = &mut *(&raw mut SIZE_BUF);
		let len = format_bytes(ctx.bytes_received, buf);
		core::str::from_utf8_unchecked(&buf[..len])
	};

	let title = op_ctx.map_or(op_name, |c| c.format_title(op_name));
	let approved = NbglReview::new()
		.blind()
		.titles("Review", title, "Confirm signing?")
		.show(&[Field { name: "Account", value: signer_str }, Field { name: "Block size", value: size_str }]);

	Ok(approved)
}

fn format_amount(bytes: &[u8], buf: &mut [u8]) -> usize {
	let bytes = der::asn1::UintRef::new(bytes)
		.map(|u| u.as_bytes())
		.unwrap_or(bytes);

	let mut padded = [0u8; 16];
	let start = 16usize.saturating_sub(bytes.len());
	padded[start..].copy_from_slice(&bytes[..bytes.len().min(16)]);
	let value = u128::from_be_bytes(padded);

	format_u128(value, buf)
}

/// Format amount with decimal point based on decimals parameter.
/// Returns number of bytes written to buf.
/// Example: amount=1000000, decimals=6 -> "1.0" (trailing zeros trimmed)
fn format_amount_with_decimals(bytes: &[u8], decimals: u8, buf: &mut [u8]) -> usize {
	if decimals == 0 {
		return format_amount(bytes, buf);
	}

	// Convert to u128
	let bytes = der::asn1::UintRef::new(bytes)
		.map(|u| u.as_bytes())
		.unwrap_or(bytes);

	let mut padded = [0u8; 16];
	let start = 16usize.saturating_sub(bytes.len());
	padded[start..].copy_from_slice(&bytes[..bytes.len().min(16)]);
	let value = u128::from_be_bytes(padded);

	// Format as integer first (into temp buffer)
	let mut temp = [0u8; 40];
	let int_len = format_u128(value, &mut temp);

	let decimals = decimals as usize;

	// If number is smaller than decimal places, add leading zeros
	if int_len <= decimals {
		buf[0] = b'0';
		buf[1] = b'.';
		let mut pos = 2;

		// Add leading zeros after decimal point
		let leading_zeros = decimals - int_len;
		for _ in 0..leading_zeros {
			if pos < buf.len() {
				buf[pos] = b'0';
				pos += 1;
			}
		}

		// Add the actual digits
		let copy_len = int_len.min(buf.len() - pos);
		buf[pos..pos + copy_len].copy_from_slice(&temp[..copy_len]);
		pos += copy_len;

		// Trim trailing zeros (keep at least one decimal place)
		while pos > 3 && buf[pos - 1] == b'0' {
			pos -= 1;
		}

		return pos;
	}

	// Normal case: insert decimal point
	let integer_part_len = int_len - decimals;

	// Copy integer part
	let mut pos = 0;
	for i in 0..integer_part_len {
		if pos < buf.len() {
			buf[pos] = temp[i];
			pos += 1;
		}
	}

	// Add decimal point
	if pos < buf.len() {
		buf[pos] = b'.';
		pos += 1;
	}

	// Copy fractional part
	for i in integer_part_len..int_len {
		if pos < buf.len() {
			buf[pos] = temp[i];
			pos += 1;
		}
	}

	// Trim trailing zeros (keep at least one decimal place)
	let decimal_point_pos = integer_part_len;
	while pos > decimal_point_pos + 2 && buf[pos - 1] == b'0' {
		pos -= 1;
	}

	pos
}
