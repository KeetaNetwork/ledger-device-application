//! DECRYPT_MESSAGE handler (INS 0x05).
//! Streaming protocol: FIRST (index + data) -> ADD* -> LAST (triggers decryption).

use super::common::{derive_signer_address, get_signer_address_str, format_bytes, SignPhase};
use crate::crypto::{
	derive_keeta_seed, derive_private_key, ecies_decrypt, parse_index,
	Algorithm, EciesError, ECIES_OVERHEAD, MAX_ECIES_BUFFER,
};
use ledger_device_sdk::io::{Comm, Reply, StatusWords};
use ledger_device_sdk::nbgl::{Field, NbglReview};

pub struct DecryptMessageContext {
	pub index: u32,
	pub bytes_received: usize,
	pub active: bool,
	pub buffer: [u8; MAX_ECIES_BUFFER],
}

impl DecryptMessageContext {
	pub const fn new() -> Self {
		Self {
			index: 0,
			bytes_received: 0,
			active: false,
			buffer: [0u8; MAX_ECIES_BUFFER],
		}
	}

	pub fn reset(&mut self) {
		self.index = 0;
		self.bytes_received = 0;
		self.active = false;
		self.buffer = [0u8; MAX_ECIES_BUFFER];
	}
}

static mut DECRYPT_CTX: core::mem::MaybeUninit<DecryptMessageContext> =
	core::mem::MaybeUninit::uninit();

fn get_ctx() -> &'static mut DecryptMessageContext {
	unsafe {
		static mut INITIALIZED: bool = false;
		if !*(&raw const INITIALIZED) {
			(*(&raw mut DECRYPT_CTX)).write(DecryptMessageContext::new());
			*(&raw mut INITIALIZED) = true;
		}
		(*(&raw mut DECRYPT_CTX)).assume_init_mut()
	}
}

pub fn handler_decrypt_message(comm: &mut Comm) -> Result<(), Reply> {
	let header = comm.get_apdu_metadata();
	let p1 = header.p1;
	let p2 = header.p2;

	let phase = SignPhase::try_from(p1)?;

	if p2 != Algorithm::Secp256k1 as u8 {
		return Err(StatusWords::BadP1P2.into());
	}

	match phase {
		SignPhase::First => handle_first(comm.get_data()?),
		SignPhase::Add => handle_add(comm.get_data()?),
		SignPhase::Last => handle_last(comm),
	}
}

fn handle_first(data: &[u8]) -> Result<(), Reply> {
	let ctx = get_ctx();
	ctx.reset();

	if data.len() < 4 {
		return Err(Reply(0x6700)); // Wrong length
	}

	ctx.index = parse_index(&data[..4])?;
	ctx.active = true;

	derive_signer_address(ctx.index, Algorithm::Secp256k1)?;

	let cipher_data = &data[4..];
	if cipher_data.len() > MAX_ECIES_BUFFER {
		ctx.reset();
		return Err(Reply(0x6700)); // Wrong length
	}

	ctx.buffer[..cipher_data.len()].copy_from_slice(cipher_data);
	ctx.bytes_received = cipher_data.len();

	Ok(())
}

fn handle_add(data: &[u8]) -> Result<(), Reply> {
	let ctx = get_ctx();

	if !ctx.active {
		return Err(Reply(0x6985)); // Conditions not satisfied
	}

	let new_total = ctx.bytes_received + data.len();
	if new_total > MAX_ECIES_BUFFER {
		ctx.reset();
		return Err(Reply(0x6700)); // Wrong length
	}

	ctx.buffer[ctx.bytes_received..new_total].copy_from_slice(data);
	ctx.bytes_received = new_total;

	Ok(())
}

fn handle_last(comm: &mut Comm) -> Result<(), Reply> {
	let data = comm.get_data()?;
	let ctx = get_ctx();

	if !ctx.active {
		return Err(Reply(0x6985)); // Conditions not satisfied
	}

	let new_total = ctx.bytes_received + data.len();
	if new_total > MAX_ECIES_BUFFER {
		ctx.reset();
		return Err(Reply(0x6700)); // Wrong length
	}
	ctx.buffer[ctx.bytes_received..new_total].copy_from_slice(data);
	ctx.bytes_received = new_total;

	let total_len = ctx.bytes_received;
	let index = ctx.index;

	if total_len < ECIES_OVERHEAD {
		ctx.reset();
		return Err(Reply(0x6700)); // Wrong length
	}

	if !show_decrypt_confirmation(ctx)? {
		ctx.reset();
		return Err(StatusWords::UserCancelled.into());
	}

	let seed = derive_keeta_seed().map_err(|e| {
		get_ctx().reset();
		e
	})?;
	let private_key = derive_private_key(&seed, index, Algorithm::Secp256k1).map_err(|_| {
		get_ctx().reset();
		StatusWords::Unknown
	})?;

	let plaintext_len = total_len - ECIES_OVERHEAD;
	let mut plaintext = [0u8; MAX_ECIES_BUFFER];

	let ctx = get_ctx();
	let result = ecies_decrypt(
		private_key.as_ref(),
		&ctx.buffer[..total_len],
		&mut plaintext,
	);

	match result {
		Ok(len) => {
			comm.append(&plaintext[..len]);
			ctx.reset();
			Ok(())
		}
		Err(e) => {
			ctx.reset();
			match e {
				EciesError::HmacMismatch => Err(Reply(0x6982)), // Security status not satisfied
				EciesError::EcdhFailed => Err(Reply(0x6A80)), // Incorrect data
				_ => Err(StatusWords::Unknown.into()),
			}
		}
	}
}

fn show_decrypt_confirmation(ctx: &DecryptMessageContext) -> Result<bool, Reply> {
	static mut SIZE_BUF: [u8; 16] = [0u8; 16];
	let signer_str = get_signer_address_str();

	let plaintext_len = if ctx.bytes_received >= ECIES_OVERHEAD {
		ctx.bytes_received - ECIES_OVERHEAD
	} else {
		0
	};

	let size_str = unsafe {
		let len = format_bytes(plaintext_len as u32, &mut *(&raw mut SIZE_BUF));
		core::str::from_utf8_unchecked(&(*(&raw const SIZE_BUF))[..len])
	};

	let approved = NbglReview::new()
		.titles("Review", "Decrypt Message", "Confirm decryption?")
		.show(&[
			Field { name: "Account", value: signer_str },
			Field { name: "Message size", value: size_str },
		]);

	Ok(approved)
}
