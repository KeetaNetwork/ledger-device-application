//! SIGN_BLOCK handler (INS 0x02).
//! Streaming protocol: FIRST (index + data), ADD (more data), LAST (final + sign).
//! Parses operations for clear signing, falls back to blind signing on failure.

use super::common::{format_bytes, format_u128, sign_hash, SignPhase};
use crate::crypto::{
	derive_keeta_seed, derive_private_key, der_to_raw_signature, generate_address, parse_index, Algorithm,
	MAX_ADDRESS_LEN,
};
use der::{Decode, Header, Reader, SliceReader, Tag, TagNumber};
use keetanetwork_block::{
	AdjustMethod, AdjustMethodRelative, CancelSwapOp, CreateIdentifierArgs, CreateIdentifierOp, ManageCertificateOp,
	MatchSwapOp, ModifyPermissionsOp, NullOr, Operation, Permission, ReceiveOp, SendOp, SetInfoOp, SetRepOp,
	TokenAdminModifyBalanceOp, TokenAdminSupplyOp,
};
use ledger_device_sdk::io::{Comm, Reply, StatusWords};
use ledger_device_sdk::nbgl::{Field, NbglReview};
use sha3::{Digest, Sha3_256};

const PARSE_BUF_SIZE: usize = 2048; // ~10-15 typical operations
const MAX_PUBKEY_LEN: usize = 34; // 1 byte algo prefix + 33 bytes key

/// Signing context maintained across APDUs.
pub struct SignBlockContext {
	pub index: u32,
	pub algorithm: Algorithm,
	pub bytes_received: u32,
	pub active: bool,
	pub parse_buf: [u8; PARSE_BUF_SIZE],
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

static mut SIGN_CTX: SignBlockContext = SignBlockContext::new();
static mut BLOCK_HASHER: Option<Sha3_256> = None; // separate from ctx for const init

fn get_ctx() -> &'static mut SignBlockContext {
	unsafe { &mut SIGN_CTX }
}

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

	ctx.reset();
	*get_hasher() = Some(Sha3_256::new());

	if data.len() < 4 {
		return Err(Reply(0x6700));
	}

	ctx.index = parse_index(&data[..4])?;
	ctx.algorithm = algorithm;
	ctx.active = true;

	let block_data = &data[4..];
	if let Some(hasher) = get_hasher() {
		hasher.update(block_data);
	}
	ctx.bytes_received = block_data.len() as u32;

	let copy_len = block_data.len().min(PARSE_BUF_SIZE);
	ctx.parse_buf[..copy_len].copy_from_slice(&block_data[..copy_len]);
	ctx.parse_len = copy_len;

	Ok(())
}

fn handle_add(data: &[u8]) -> Result<(), Reply> {
	let ctx = get_ctx();

	if !ctx.active {
		return Err(Reply(0x6985));
	}

	if let Some(hasher) = get_hasher() {
		hasher.update(data);
	}
	ctx.bytes_received += data.len() as u32;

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
		return Err(Reply(0x6985));
	}

	if let Some(hasher) = get_hasher() {
		hasher.update(data);
	}
	ctx.bytes_received += data.len() as u32;

	if ctx.parse_len < PARSE_BUF_SIZE {
		let remaining = PARSE_BUF_SIZE - ctx.parse_len;
		let copy_len = data.len().min(remaining);
		ctx.parse_buf[ctx.parse_len..ctx.parse_len + copy_len].copy_from_slice(&data[..copy_len]);
		ctx.parse_len += copy_len;
	}

	let algorithm = ctx.algorithm;
	let index = ctx.index;

	if !show_signing_confirmation(ctx)? {
		ctx.reset();
		*get_hasher() = None;
		return Err(StatusWords::UserCancelled.into());
	}

	let hash = match get_hasher().take() {
		Some(hasher) => hasher.finalize(),
		None => {
			ctx.reset();
			return Err(Reply(0x6985));
		}
	};

	let cleanup_and_fail = || {
		get_ctx().reset();
		*get_hasher() = None;
	};

	let seed = derive_keeta_seed().map_err(|e| {
		cleanup_and_fail();
		e
	})?;
	let private_key = derive_private_key(&seed, index, algorithm).map_err(|_| {
		cleanup_and_fail();
		StatusWords::Unknown
	})?;

	let (signature, sig_len) = sign_hash(&hash, &private_key, algorithm).map_err(|e| {
		cleanup_and_fail();
		e
	})?;

	// Ed25519 is already raw, ECDSA needs DER-to-raw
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

	comm.append(&raw_sig);
	ctx.reset();

	Ok(())
}

// Shared static buffers for formatting review fields
static mut ADDR_BUF_1: [u8; MAX_ADDRESS_LEN] = [0; MAX_ADDRESS_LEN];
static mut ADDR_BUF_2: [u8; MAX_ADDRESS_LEN] = [0; MAX_ADDRESS_LEN];
static mut AMOUNT_BUF_1: [u8; 40] = [0; 40];
static mut AMOUNT_BUF_2: [u8; 40] = [0; 40];
static mut AMOUNT_BUF_3: [u8; 40] = [0; 40];
static mut PERM_BUF: [u8; 128] = [0; 128];
static mut SIGNER_BUF_1: [u8; MAX_ADDRESS_LEN] = [0; MAX_ADDRESS_LEN];
static mut SIGNER_BUF_2: [u8; MAX_ADDRESS_LEN] = [0; MAX_ADDRESS_LEN];
static mut SIGNER_BUF_3: [u8; MAX_ADDRESS_LEN] = [0; MAX_ADDRESS_LEN];
static mut OP_COUNT_BUF: [u8; 32] = [0u8; 32];

/// Operation pagination (e.g. "Send 1/3").
struct OpContext {
	current: usize, // 1-based
	total: usize,
}

impl OpContext {
	fn format_title(&self, op_name: &str) -> &'static str {
		unsafe {
			let mut pos = 0;
			let name_bytes = op_name.as_bytes();
			let name_len = name_bytes.len().min(OP_COUNT_BUF.len() - 10); // Reserve space for " N/M"
			OP_COUNT_BUF[..name_len].copy_from_slice(&name_bytes[..name_len]);
			pos += name_len;
			OP_COUNT_BUF[pos] = b' ';
			pos += 1;
			pos += format_u128(self.current as u128, &mut OP_COUNT_BUF[pos..]);
			OP_COUNT_BUF[pos] = b'/';
			pos += 1;
			pos += format_u128(self.total as u128, &mut OP_COUNT_BUF[pos..]);
			core::str::from_utf8_unchecked(&OP_COUNT_BUF[..pos])
		}
	}
}

/// Review all operations sequentially, returning false if user rejects any.
fn show_signing_confirmation(ctx: &SignBlockContext) -> Result<bool, Reply> {
	let ops_data = match parse_to_operations(&ctx.parse_buf[..ctx.parse_len]) {
		Some(data) => data,
		None => return show_blind_signing(ctx, "Block", None),
	};

	let total_ops = count_operations(ops_data);

	if total_ops == 0 {
		return show_blind_signing(ctx, "Block", None);
	}

	let use_pagination = total_ops > 1;

	for op_idx in 0..total_ops {
		let op_ctx = if use_pagination {
			Some(OpContext {
				current: op_idx + 1,
				total: total_ops,
			})
		} else {
			None
		};

		let op_bytes = match get_operation_at_index(ops_data, op_idx) {
			Some(bytes) => bytes,
			None => return show_blind_signing(ctx, "Block", op_ctx.as_ref()),
		};

		let op = match SliceReader::new(op_bytes)
			.ok()
			.and_then(|mut r| Operation::decode(&mut r).ok())
		{
			Some(op) => op,
			None => return show_blind_signing(ctx, "Block", op_ctx.as_ref()),
		};

		let approved = match op {
			Operation::Send(send) => review_send(&send, ctx, op_ctx.as_ref())?,
			Operation::Receive(recv) => review_receive(&recv, ctx, op_ctx.as_ref())?,
			Operation::SetRep(rep) => review_set_rep(&rep, op_ctx.as_ref())?,
			Operation::SetInfo(info) => review_set_info(&info, op_ctx.as_ref())?,
			Operation::ModifyPermissions(perms) => review_modify_permissions(&perms, ctx, op_ctx.as_ref())?,
			Operation::CreateIdentifier(create) => review_create_identifier(&create, ctx, op_ctx.as_ref())?,
			Operation::TokenAdminSupply(supply) => review_token_supply(&supply, op_ctx.as_ref())?,
			Operation::TokenAdminModifyBalance(balance) => review_token_balance(&balance, ctx, op_ctx.as_ref())?,
			Operation::ManageCertificate(cert) => review_manage_certificate(&cert, ctx, op_ctx.as_ref())?,
			Operation::MatchSwap(swap) => review_match_swap(&swap, ctx, op_ctx.as_ref())?,
			Operation::CancelSwap(cancel) => review_cancel_swap(&cancel, ctx, op_ctx.as_ref())?,
		};

		if !approved {
			return Ok(false);
		}
	}

	Ok(true)
}

fn review_send(send: &SendOp, ctx: &SignBlockContext, op_ctx: Option<&OpContext>) -> Result<bool, Reply> {
	let to = send.to.as_bytes();
	let amount = send.amount.as_bytes();
	let token = send.token.as_bytes();

	if to.len() > MAX_PUBKEY_LEN || token.len() > MAX_PUBKEY_LEN {
		return show_blind_signing(ctx, "Send", op_ctx);
	}

	let to_str = unsafe {
		let len = generate_address(to, Algorithm::from_pubkey_prefix(to), &mut ADDR_BUF_1);
		core::str::from_utf8_unchecked(&ADDR_BUF_1[..len])
	};

	let amount_str = unsafe {
		let len = format_amount(amount, &mut AMOUNT_BUF_1);
		core::str::from_utf8_unchecked(&AMOUNT_BUF_1[..len])
	};

	let token_str = unsafe {
		let len = generate_address(token, Algorithm::from_pubkey_prefix(token), &mut ADDR_BUF_2);
		core::str::from_utf8_unchecked(&ADDR_BUF_2[..len])
	};

	let mut fields = [
		Field { name: "To", value: to_str },
		Field { name: "Amount", value: amount_str },
		Field { name: "Token", value: token_str },
		Field { name: "", value: "" },
	];
	let mut count = 3;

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

	let from_str = unsafe {
		let len = generate_address(from, Algorithm::from_pubkey_prefix(from), &mut ADDR_BUF_1);
		core::str::from_utf8_unchecked(&ADDR_BUF_1[..len])
	};

	let amount_str = unsafe {
		let len = format_amount(amount, &mut AMOUNT_BUF_1);
		core::str::from_utf8_unchecked(&AMOUNT_BUF_1[..len])
	};

	let token_str = unsafe {
		let len = generate_address(token, Algorithm::from_pubkey_prefix(token), &mut ADDR_BUF_2);
		core::str::from_utf8_unchecked(&ADDR_BUF_2[..len])
	};

	let exact_str = if recv.exact { "Yes" } else { "No" };

	let mut fields = [
		Field { name: "From", value: from_str },
		Field { name: "Amount", value: amount_str },
		Field { name: "Token", value: token_str },
		Field { name: "Exact Match", value: exact_str },
		Field { name: "", value: "" },
	];
	let mut count = 4;

	if let Some(fwd) = &recv.forward {
		let fwd_bytes = fwd.as_bytes();
		if fwd_bytes.len() <= MAX_PUBKEY_LEN {
			static mut FWD_BUF: [u8; MAX_ADDRESS_LEN] = [0; MAX_ADDRESS_LEN];
			let fwd_str = unsafe {
				let len = generate_address(fwd_bytes, Algorithm::from_pubkey_prefix(fwd_bytes), &mut FWD_BUF);
				core::str::from_utf8_unchecked(&FWD_BUF[..len])
			};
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

	let rep_str = unsafe {
		let len = generate_address(to, Algorithm::from_pubkey_prefix(to), &mut ADDR_BUF_1);
		core::str::from_utf8_unchecked(&ADDR_BUF_1[..len])
	};

	let title = op_ctx.map_or("Set Rep", |c| c.format_title("Set Rep"));
	let approved = NbglReview::new()
		.titles("Review", title, "Confirm transaction?")
		.show(&[Field { name: "Representative", value: rep_str }]);

	Ok(approved)
}

static mut META_DECODE_BUF: [u8; 512] = [0u8; 512];

fn review_set_info(info: &SetInfoOp, op_ctx: Option<&OpContext>) -> Result<bool, Reply> {
	use super::metadata::{decode_metadata, MetadataDisplay};
	let title = op_ctx.map_or("Set Info", |c| c.format_title("Set Info"));

	let name = info.name.as_str();
	let desc = info.description.as_str();
	let metadata_raw = info.metadata.as_str();

	let default_perm_str: Option<&str> = info.default_permission.as_ref().map(|p| unsafe {
		let len = format_base_permissions(p.base, &mut PERM_BUF);
		if len == 0 {
			"None"
		} else {
			core::str::from_utf8_unchecked(&PERM_BUF[..len])
		}
	});

	let meta_result = unsafe { decode_metadata(metadata_raw, &mut META_DECODE_BUF) };

	match meta_result {
		MetadataDisplay::Empty => {
			let mut fields = [
				Field { name: "Name", value: name },
				Field { name: "Description", value: desc },
				Field { name: "", value: "" },
			];
			let mut count = 2;

			if let Some(perm_str) = default_perm_str {
				fields[count] = Field { name: "Default Perm", value: perm_str };
				count += 1;
			}

			let approved = NbglReview::new()
				.titles("Review", title, "Confirm transaction?")
				.show(&fields[..count]);
			Ok(approved)
		}
		MetadataDisplay::Decoded(meta) => {
			let mut fields = [
				Field { name: "Name", value: name },
				Field { name: "Description", value: desc },
				Field { name: "", value: "" },
				Field { name: "", value: "" },
				Field { name: "", value: "" },
			];
			let mut count = 2;

			if let Some(asset_id) = meta.asset_id_str() {
				fields[count] = Field { name: "Asset ID", value: asset_id };
				count += 1;
			}

			if let Some(authority) = meta.authority_str() {
				fields[count] = Field { name: "Authority", value: authority };
				count += 1;
			}

			if let Some(perm_str) = default_perm_str {
				fields[count] = Field { name: "Default Perm", value: perm_str };
				count += 1;
			}

			let approved = NbglReview::new()
				.titles("Review", title, "Confirm transaction?")
				.show(&fields[..count]);
			Ok(approved)
		}
		MetadataDisplay::Unknown | MetadataDisplay::Invalid => {
			let mut fields = [
				Field { name: "Name", value: name },
				Field { name: "Description", value: desc },
				Field { name: "", value: "" },
			];
			let mut count = 2;

			if let Some(perm_str) = default_perm_str {
				fields[count] = Field { name: "Default Perm", value: perm_str };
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

fn review_modify_permissions(perms: &ModifyPermissionsOp, ctx: &SignBlockContext, op_ctx: Option<&OpContext>) -> Result<bool, Reply> {
	let principal = perms.principal.as_bytes();

	if principal.len() > MAX_PUBKEY_LEN {
		return show_blind_signing(ctx, "Modify Perms", op_ctx);
	}

	let principal_str = unsafe {
		let len = generate_address(principal, Algorithm::from_pubkey_prefix(principal), &mut ADDR_BUF_1);
		core::str::from_utf8_unchecked(&ADDR_BUF_1[..len])
	};

	let action_str = match perms.method {
		AdjustMethod::Add => "Add",
		AdjustMethod::Subtract => "Remove",
		AdjustMethod::Set => "Set",
	};

	let perm_str = match perms.permissions.value() {
		Some(p) => unsafe {
			let len = format_base_permissions(p.base, &mut PERM_BUF);
			if len == 0 {
				"None"
			} else {
				core::str::from_utf8_unchecked(&PERM_BUF[..len])
			}
		},
		None => "Clear",
	};

	let mut fields = [
		Field { name: "Principal", value: principal_str },
		Field { name: "Action", value: action_str },
		Field { name: "Permissions", value: perm_str },
		Field { name: "", value: "" },
	];
	let mut count = 3;

	if let Some(target) = &perms.target {
		let target_bytes = target.as_bytes();
		if target_bytes.len() <= MAX_PUBKEY_LEN {
			let target_str = unsafe {
				let len = generate_address(target_bytes, Algorithm::from_pubkey_prefix(target_bytes), &mut ADDR_BUF_2);
				core::str::from_utf8_unchecked(&ADDR_BUF_2[..len])
			};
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

fn review_create_identifier(create: &CreateIdentifierOp, ctx: &SignBlockContext, op_ctx: Option<&OpContext>) -> Result<bool, Reply> {
	let id = create.identifier.as_bytes();

	if id.len() > MAX_PUBKEY_LEN {
		return show_blind_signing(ctx, "Create ID", op_ctx);
	}

	let title = op_ctx.map_or("Create ID", |c| c.format_title("Create ID"));

	let id_str = unsafe {
		let len = generate_address(id, Algorithm::from_pubkey_prefix(id), &mut ADDR_BUF_1);
		core::str::from_utf8_unchecked(&ADDR_BUF_1[..len])
	};

	match &create.create_arguments {
		Some(CreateIdentifierArgs::Multisig(m)) => {
			let signer_count = m.signer_count().unwrap_or(0);

			let quorum_str = unsafe {
				let mut pos = 0;
				pos += format_u128(m.quorum as u128, &mut AMOUNT_BUF_1[pos..]);
				AMOUNT_BUF_1[pos..pos + 4].copy_from_slice(b" of ");
				pos += 4;
				pos += format_u128(signer_count as u128, &mut AMOUNT_BUF_1[pos..]);
				core::str::from_utf8_unchecked(&AMOUNT_BUF_1[..pos])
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
					let (buf, len) = unsafe {
						match signer_idx {
							0 => {
								let l = generate_address(signer_key, Algorithm::from_pubkey_prefix(signer_key), &mut SIGNER_BUF_1);
								(&SIGNER_BUF_1[..l], l)
							}
							1 => {
								let l = generate_address(signer_key, Algorithm::from_pubkey_prefix(signer_key), &mut SIGNER_BUF_2);
								(&SIGNER_BUF_2[..l], l)
							}
							_ => {
								let l = generate_address(signer_key, Algorithm::from_pubkey_prefix(signer_key), &mut SIGNER_BUF_3);
								(&SIGNER_BUF_3[..l], l)
							}
						}
					};
					signer_strs[signer_idx] = unsafe { core::str::from_utf8_unchecked(buf) };
					signer_idx += 1;
				}
			}

			let mut fields = [
				Field { name: "Identifier", value: id_str },
				Field { name: "Quorum", value: quorum_str },
				Field { name: "", value: "" },
				Field { name: "", value: "" },
				Field { name: "", value: "" },
			];
			let mut count = 2;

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

			let sell_token_str = unsafe {
				let len = generate_address(sell_token, Algorithm::from_pubkey_prefix(sell_token), &mut ADDR_BUF_2);
				core::str::from_utf8_unchecked(&ADDR_BUF_2[..len])
			};
			let sell_rate_str = unsafe {
				let len = format_amount(s.sell_token_rate.rate.as_bytes(), &mut AMOUNT_BUF_1);
				core::str::from_utf8_unchecked(&AMOUNT_BUF_1[..len])
			};

			let buy_token_str = unsafe {
				let len = generate_address(buy_token, Algorithm::from_pubkey_prefix(buy_token), &mut SIGNER_BUF_1);
				core::str::from_utf8_unchecked(&SIGNER_BUF_1[..len])
			};
			let buy_rate_str = unsafe {
				let len = format_amount(s.buy_token_rate.rate.as_bytes(), &mut AMOUNT_BUF_2);
				core::str::from_utf8_unchecked(&AMOUNT_BUF_2[..len])
			};

			let quantity_str = unsafe {
				let len = format_amount(s.quantity.as_bytes(), &mut AMOUNT_BUF_3);
				core::str::from_utf8_unchecked(&AMOUNT_BUF_3[..len])
			};

			let approved = NbglReview::new()
				.titles("Review", title, "Confirm transaction?")
				.show(&[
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
					Field { name: "Identifier", value: id_str },
					Field { name: "Type", value: "Token/Account" },
				]);

			Ok(approved)
		}
	}
}

fn review_token_supply(supply: &TokenAdminSupplyOp, op_ctx: Option<&OpContext>) -> Result<bool, Reply> {
	let amount = supply.amount.as_bytes();

	let amount_str = unsafe {
		let len = format_amount(amount, &mut AMOUNT_BUF_1);
		core::str::from_utf8_unchecked(&AMOUNT_BUF_1[..len])
	};

	let action_str = match supply.method {
		AdjustMethodRelative::Add => "Mint",
		AdjustMethodRelative::Subtract => "Burn",
	};

	let title = op_ctx.map_or("Token Supply", |c| c.format_title("Token Supply"));
	let approved = NbglReview::new()
		.titles("Review", title, "Confirm transaction?")
		.show(&[
			Field { name: "Action", value: action_str },
			Field { name: "Amount", value: amount_str },
		]);

	Ok(approved)
}

fn review_token_balance(balance: &TokenAdminModifyBalanceOp, ctx: &SignBlockContext, op_ctx: Option<&OpContext>) -> Result<bool, Reply> {
	let token = balance.token.as_bytes();
	let amount = balance.amount.as_bytes();

	if token.len() > MAX_PUBKEY_LEN {
		return show_blind_signing(ctx, "Token Balance", op_ctx);
	}

	let token_str = unsafe {
		let len = generate_address(token, Algorithm::from_pubkey_prefix(token), &mut ADDR_BUF_1);
		core::str::from_utf8_unchecked(&ADDR_BUF_1[..len])
	};

	let amount_str = unsafe {
		let len = format_amount(amount, &mut AMOUNT_BUF_1);
		core::str::from_utf8_unchecked(&AMOUNT_BUF_1[..len])
	};

	let action_str = match balance.method {
		AdjustMethod::Add => "Add",
		AdjustMethod::Subtract => "Subtract",
		AdjustMethod::Set => "Set",
	};

	let title = op_ctx.map_or("Token Balance", |c| c.format_title("Token Balance"));
	let approved = NbglReview::new()
		.titles("Review", title, "Confirm transaction?")
		.show(&[
			Field { name: "Token", value: token_str },
			Field { name: "Action", value: action_str },
			Field { name: "Amount", value: amount_str },
		]);

	Ok(approved)
}

fn review_manage_certificate(cert: &ManageCertificateOp, ctx: &SignBlockContext, op_ctx: Option<&OpContext>) -> Result<bool, Reply> {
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

	let swap_str = unsafe {
		let len = generate_address(swap_id, Algorithm::from_pubkey_prefix(swap_id), &mut ADDR_BUF_1);
		core::str::from_utf8_unchecked(&ADDR_BUF_1[..len])
	};

	let other_str = unsafe {
		let len = generate_address(other_id, Algorithm::from_pubkey_prefix(other_id), &mut ADDR_BUF_2);
		core::str::from_utf8_unchecked(&ADDR_BUF_2[..len])
	};

	let sell_amount_str = unsafe {
		let len = format_amount(swap.sell.value.as_bytes(), &mut AMOUNT_BUF_1);
		core::str::from_utf8_unchecked(&AMOUNT_BUF_1[..len])
	};

	let buy_amount_str = unsafe {
		let len = format_amount(swap.buy.value.as_bytes(), &mut AMOUNT_BUF_2);
		core::str::from_utf8_unchecked(&AMOUNT_BUF_2[..len])
	};

	let mut fields = [
		Field { name: "Swap", value: swap_str },
		Field { name: "Match With", value: other_str },
		Field { name: "Sell", value: sell_amount_str },
		Field { name: "Buy", value: buy_amount_str },
		Field { name: "", value: "" },
		Field { name: "", value: "" },
		Field { name: "", value: "" },
	];
	let mut count = 4;

	if let NullOr::Value(fee) = &swap.fee {
		let fee_amount_str = unsafe {
			let len = format_amount(fee.value.as_bytes(), &mut AMOUNT_BUF_3);
			core::str::from_utf8_unchecked(&AMOUNT_BUF_3[..len])
		};
		fields[count] = Field { name: "Fee", value: fee_amount_str };
		count += 1;

		if let NullOr::Value(fee_token) = &fee.token {
			let fee_token_bytes = fee_token.as_bytes();
			if fee_token_bytes.len() <= MAX_PUBKEY_LEN {
				let fee_token_str = unsafe {
					let len = generate_address(
						fee_token_bytes,
						Algorithm::from_pubkey_prefix(fee_token_bytes),
						&mut SIGNER_BUF_1,
					);
					core::str::from_utf8_unchecked(&SIGNER_BUF_1[..len])
				};
				fields[count] = Field { name: "Fee Token", value: fee_token_str };
				count += 1;
			}
		}

		let recipient_bytes = fee.recipient.as_bytes();
		if recipient_bytes.len() <= MAX_PUBKEY_LEN {
			let recipient_str = unsafe {
				let len = generate_address(
					recipient_bytes,
					Algorithm::from_pubkey_prefix(recipient_bytes),
					&mut SIGNER_BUF_2,
				);
				core::str::from_utf8_unchecked(&SIGNER_BUF_2[..len])
			};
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

fn review_cancel_swap(cancel: &CancelSwapOp, ctx: &SignBlockContext, op_ctx: Option<&OpContext>) -> Result<bool, Reply> {
	let swap_id = cancel.swap.as_bytes();
	let token = cancel.sell.token.as_bytes();

	if swap_id.len() > MAX_PUBKEY_LEN || token.len() > MAX_PUBKEY_LEN {
		return show_blind_signing(ctx, "Cancel Swap", op_ctx);
	}

	let swap_str = unsafe {
		let len = generate_address(swap_id, Algorithm::from_pubkey_prefix(swap_id), &mut ADDR_BUF_1);
		core::str::from_utf8_unchecked(&ADDR_BUF_1[..len])
	};

	let return_str = unsafe {
		let len = format_amount(cancel.sell.value.as_bytes(), &mut AMOUNT_BUF_1);
		core::str::from_utf8_unchecked(&AMOUNT_BUF_1[..len])
	};

	let token_str = unsafe {
		let len = generate_address(token, Algorithm::from_pubkey_prefix(token), &mut ADDR_BUF_2);
		core::str::from_utf8_unchecked(&ADDR_BUF_2[..len])
	};

	let mut fields = [
		Field { name: "Swap", value: swap_str },
		Field { name: "Return", value: return_str },
		Field { name: "Token", value: token_str },
		Field { name: "", value: "" },
		Field { name: "", value: "" },
	];
	let mut count = 3;

	if let NullOr::Value(fee) = &cancel.fee {
		let fee_amount_str = unsafe {
			let len = format_amount(fee.value.as_bytes(), &mut AMOUNT_BUF_2);
			core::str::from_utf8_unchecked(&AMOUNT_BUF_2[..len])
		};
		fields[count] = Field { name: "Fee", value: fee_amount_str };
		count += 1;

		if let NullOr::Value(fee_token) = &fee.token {
			let fee_token_bytes = fee_token.as_bytes();
			if fee_token_bytes.len() <= MAX_PUBKEY_LEN {
				let fee_token_str = unsafe {
					let len = generate_address(
						fee_token_bytes,
						Algorithm::from_pubkey_prefix(fee_token_bytes),
						&mut SIGNER_BUF_1,
					);
					core::str::from_utf8_unchecked(&SIGNER_BUF_1[..len])
				};
				fields[count] = Field { name: "Fee Token", value: fee_token_str };
				count += 1;
			}
		}
	}

	let title = op_ctx.map_or("Cancel Swap", |c| c.format_title("Cancel Swap"));
	let approved = NbglReview::new()
		.titles("Review", title, "Confirm transaction?")
		.show(&fields[..count]);

	Ok(approved)
}

/// Format permission bits to comma-separated names, returns bytes written.
fn format_base_permissions(base: u64, buf: &mut [u8]) -> usize {
	const ACCESS: u64 = 1 << 0;
	const OWNER: u64 = 1 << 1;
	const ADMIN: u64 = 1 << 2;
	const UPDATE_INFO: u64 = 1 << 3;
	const SEND_ON_BEHALF: u64 = 1 << 4;
	const TOKEN_CREATE: u64 = 1 << 5;
	const TOKEN_SUPPLY: u64 = 1 << 6;
	const TOKEN_BALANCE: u64 = 1 << 7;
	const STORAGE_CREATE: u64 = 1 << 8;
	const STORAGE_HOLD: u64 = 1 << 9;
	const STORAGE_DEPOSIT: u64 = 1 << 10;
	const PERM_ADD: u64 = 1 << 11;
	const PERM_REMOVE: u64 = 1 << 12;
	const MANAGE_CERT: u64 = 1 << 13;
	const MULTISIG_SIGNER: u64 = 1 << 14;

	const PERMS: [(u64, &[u8]); 15] = [
		(ACCESS, b"ACCESS"),
		(OWNER, b"OWNER"),
		(ADMIN, b"ADMIN"),
		(UPDATE_INFO, b"INFO"),
		(SEND_ON_BEHALF, b"SEND"),
		(TOKEN_CREATE, b"T_CREATE"),
		(TOKEN_SUPPLY, b"T_SUPPLY"),
		(TOKEN_BALANCE, b"T_BALANCE"),
		(STORAGE_CREATE, b"S_CREATE"),
		(STORAGE_HOLD, b"S_HOLD"),
		(STORAGE_DEPOSIT, b"S_DEPOSIT"),
		(PERM_ADD, b"P_ADD"),
		(PERM_REMOVE, b"P_REMOVE"),
		(MANAGE_CERT, b"CERT"),
		(MULTISIG_SIGNER, b"MULTISIG"),
	];

	let mut pos = 0;
	let mut first = true;

	for (mask, name) in PERMS {
		if base & mask != 0 {
			if !first && pos + 2 < buf.len() {
				buf[pos] = b',';
				buf[pos + 1] = b' ';
				pos += 2;
			}
			first = false;

			let name_len = name.len();
			if pos + name_len <= buf.len() {
				buf[pos..pos + name_len].copy_from_slice(name);
				pos += name_len;
			}
		}
	}

	pos
}

fn show_blind_signing(ctx: &SignBlockContext, op_name: &str, op_ctx: Option<&OpContext>) -> Result<bool, Reply> {
	static mut SIZE_BUF: [u8; 16] = [0u8; 16];
	let size_str = unsafe {
		let len = format_bytes(ctx.bytes_received, &mut SIZE_BUF);
		core::str::from_utf8_unchecked(&SIZE_BUF[..len])
	};

	let title = op_ctx.map_or(op_name, |c| c.format_title(op_name));
	let approved = NbglReview::new()
		.blind()
		.titles("Review", title, "Confirm signing?")
		.show(&[Field { name: "Block size", value: size_str }]);

	Ok(approved)
}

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

fn skip_to_operations_v1<'a>(reader: &mut SliceReader<'a>) -> Option<&'a [u8]> {
	let header = Header::decode(reader).ok()?;
	let content = reader.read_slice(header.length).ok()?;
	let mut inner = SliceReader::new(content).ok()?;

	// version, network, subnet, date, account, signer, previous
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

fn skip_to_operations_v2<'a>(reader: &mut SliceReader<'a>) -> Option<&'a [u8]> {
	let header = Header::decode(reader).ok()?;
	let inner_content = reader.read_slice(header.length).ok()?;
	let mut inner = SliceReader::new(inner_content).ok()?;

	let seq_header = Header::decode(&mut inner).ok()?;
	let seq_content = inner.read_slice(seq_header.length).ok()?;
	let mut seq_reader = SliceReader::new(seq_content).ok()?;

	// network, date, purpose, account, signer, previous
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

fn skip_any<'a>(reader: &mut SliceReader<'a>) -> der::Result<()> {
	let header = Header::decode(reader)?;
	reader.read_slice(header.length)?;
	Ok(())
}

fn count_operations(ops_data: &[u8]) -> usize {
	let mut reader = match SliceReader::new(ops_data) {
		Ok(r) => r,
		Err(_) => return 0,
	};

	let mut count = 0;
	while !reader.is_finished() {
		if skip_any(&mut reader).is_ok() {
			count += 1;
		} else {
			break;
		}
	}
	count
}

fn get_operation_at_index(ops_data: &[u8], index: usize) -> Option<&[u8]> {
	let mut reader = SliceReader::new(ops_data).ok()?;

	for _ in 0..index {
		skip_any(&mut reader).ok()?;
	}

	if reader.is_finished() {
		return None;
	}

	let op_start: usize = reader.position().try_into().ok()?;

	let header = Header::decode(&mut reader).ok()?;
	reader.read_slice(header.length).ok()?;

	let op_end: usize = reader.position().try_into().ok()?;

	Some(&ops_data[op_start..op_end])
}

fn format_amount(bytes: &[u8], buf: &mut [u8]) -> usize {
	let bytes = der::asn1::UintRef::new(bytes).map(|u| u.as_bytes()).unwrap_or(bytes);

	let mut padded = [0u8; 16];
	let start = 16usize.saturating_sub(bytes.len());
	padded[start..].copy_from_slice(&bytes[..bytes.len().min(16)]);
	let value = u128::from_be_bytes(padded);

	format_u128(value, buf)
}
