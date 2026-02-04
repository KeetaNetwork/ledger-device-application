//! PROVIDE_TOKEN handler (INS 0x04)
//!
//! Caches token metadata (symbol, decimals) after verifying secp256k1 signature.
//! Used during transaction display to show symbols instead of full addresses.

use ledger_device_sdk::ecc::{CurvesId, ECPublicKey};
use ledger_device_sdk::hash::{sha3::Sha3_256, HashInit};
use ledger_device_sdk::io::{Comm, Reply, StatusWords};

const MAX_SYMBOL_LEN: usize = 8;
const MAX_CACHED_TOKENS: usize = 12;
const TOKEN_ADDRESS_LEN: usize = 33;

// Trusted secp256k1 public key for signature verification (uncompressed format: 0x04 + x + y)
const TRUSTED_PUBKEY: [u8; 65] = [
	0x04, 0xe7, 0x81, 0xef, 0x86, 0xdc, 0xe4, 0x07, 0x14, 0xc9, 0x06, 0x6f, 0x23, 0xd1, 0xb4, 0x2c,
	0xeb, 0x4f, 0x95, 0xd4, 0x0b, 0xb2, 0xa0, 0x2f, 0x8f, 0x6b, 0xc0, 0x4f, 0xa1, 0x51, 0x24, 0x83,
	0x73, 0x30, 0xa3, 0x07, 0x2d, 0x67, 0x32, 0xf7, 0x2c, 0xf1, 0xb8, 0x16, 0xa0, 0x5b, 0x11, 0x2c,
	0x93, 0x1e, 0x60, 0x67, 0x0d, 0x30, 0xef, 0x48, 0xae, 0xfc, 0xf1, 0x52, 0x6f, 0x56, 0x2c, 0xc0,
	0x09,
];

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TokenCacheEntry {
	pub symbol: [u8; MAX_SYMBOL_LEN],
	pub symbol_len: u8,
	pub token_address: [u8; TOKEN_ADDRESS_LEN],
	pub decimals: u8,
	pub valid: bool,
}

impl TokenCacheEntry {
	const fn new() -> Self {
		Self {
			symbol: [0u8; MAX_SYMBOL_LEN],
			symbol_len: 0,
			token_address: [0u8; TOKEN_ADDRESS_LEN],
			decimals: 0,
			valid: false,
		}
	}
}

pub struct TokenCache {
	entries: [TokenCacheEntry; MAX_CACHED_TOKENS],
	count: u8,
}

impl TokenCache {
	const fn new() -> Self {
		Self {
			entries: [TokenCacheEntry::new(); MAX_CACHED_TOKENS],
			count: 0,
		}
	}

	pub fn lookup(&self, token_address: &[u8; TOKEN_ADDRESS_LEN]) -> Option<&TokenCacheEntry> {
		for entry in &self.entries {
			if entry.valid && &entry.token_address == token_address {
				return Some(entry);
			}
		}
		None
	}

	fn insert(&mut self, symbol: &[u8], token_address: &[u8; TOKEN_ADDRESS_LEN], decimals: u8) {
		for entry in &mut self.entries {
			if entry.valid && &entry.token_address == token_address {
				entry.symbol[..symbol.len()].copy_from_slice(symbol);
				entry.symbol_len = symbol.len() as u8;
				entry.decimals = decimals;
				return;
			}
		}

		let idx = if (self.count as usize) < MAX_CACHED_TOKENS {
			let idx = self.count as usize;
			self.count += 1;
			idx
		} else {
			self.entries.rotate_left(1);
			MAX_CACHED_TOKENS - 1
		};

		let entry = &mut self.entries[idx];
		entry.symbol[..symbol.len()].copy_from_slice(symbol);
		entry.symbol_len = symbol.len() as u8;
		entry.token_address.copy_from_slice(token_address);
		entry.decimals = decimals;
		entry.valid = true;
	}

	#[allow(dead_code)]
	pub fn clear(&mut self) {
		for entry in &mut self.entries {
			entry.valid = false;
		}
		self.count = 0;
	}
}

static mut TOKEN_CACHE: TokenCache = TokenCache::new();

pub fn get_token_cache() -> &'static TokenCache {
	unsafe { &TOKEN_CACHE }
}

fn get_token_cache_mut() -> &'static mut TokenCache {
	unsafe { &mut TOKEN_CACHE }
}

pub fn handler_provide_token_info(comm: &mut Comm) -> Result<(), Reply> {
	let data = comm.get_data().map_err(|_| StatusWords::BadLen)?;

	if data.len() < 48 {
		return Err(StatusWords::BadLen.into());
	}

	let symbol_len = data[0] as usize;
	if symbol_len == 0 || symbol_len > MAX_SYMBOL_LEN {
		return Err(StatusWords::BadLen.into());
	}

	let mut pos = 1;
	if pos + symbol_len > data.len() {
		return Err(StatusWords::BadLen.into());
	}
	let symbol = &data[pos..pos + symbol_len];
	pos += symbol_len;

	if pos + TOKEN_ADDRESS_LEN > data.len() {
		return Err(StatusWords::BadLen.into());
	}
	let token_address: [u8; TOKEN_ADDRESS_LEN] =
		data[pos..pos + TOKEN_ADDRESS_LEN].try_into().unwrap();
	pos += TOKEN_ADDRESS_LEN;

	if pos + 1 > data.len() {
		return Err(StatusWords::BadLen.into());
	}
	let decimals = data[pos];
	pos += 1;

	if pos + 4 > data.len() {
		return Err(StatusWords::BadLen.into());
	}
	let chain_id = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
	pos += 4;

	let signature = &data[pos..];

	verify_signature(symbol, &token_address, decimals, chain_id, signature)?;

	let cache = get_token_cache_mut();
	cache.insert(symbol, &token_address, decimals);

	Ok(())
}

fn verify_signature(
	symbol: &[u8],
	token_address: &[u8; 33],
	decimals: u8,
	chain_id: u32,
	signature: &[u8],
) -> Result<(), Reply> {
	if signature.len() < 8 || signature.len() > 72 {
		return Err(StatusWords::Unknown.into());
	}

	if signature[0] != 0x30 {
		return Err(StatusWords::Unknown.into());
	}

	let mut message = [0u8; MAX_SYMBOL_LEN + 33 + 1 + 4];
	let mut pos = 0;

	message[pos..pos + symbol.len()].copy_from_slice(symbol);
	pos += symbol.len();

	message[pos..pos + 33].copy_from_slice(token_address);
	pos += 33;

	message[pos] = decimals;
	pos += 1;

	message[pos..pos + 4].copy_from_slice(&chain_id.to_be_bytes());
	pos += 4;

	let message_slice = &message[..pos];

	let mut hasher = Sha3_256::new();
	let _ = hasher.update(message_slice);
	let mut hash: [u8; 32] = [0u8; 32];
	let _ = hasher.finalize(&mut hash);

	let mut pubkey: ECPublicKey<65, 'W'> = ECPublicKey::new(CurvesId::Secp256k1);
	pubkey.pubkey.copy_from_slice(&TRUSTED_PUBKEY);

	let sig_len = signature.len() as u32;
	let valid = pubkey.verify((signature, sig_len), &hash);

	if !valid {
		return Err(StatusWords::Unknown.into());
	}

	Ok(())
}
