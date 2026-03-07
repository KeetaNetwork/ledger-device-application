//! PROVIDE_TOKEN handler (INS 0x04)
//!
//! Caches token metadata (symbol, decimals) after verifying secp256k1 signature.
//! Used during transaction display to show symbols instead of full addresses.
//!
//! Wire format (DER):
//! ```asn1
//! SignedTokenInfo ::= SEQUENCE {
//!     data         TokenData,
//!     signature    OCTET STRING
//! }
//! TokenData ::= SEQUENCE {
//!     symbol       UTF8String,
//!     address      OCTET STRING,
//!     decimals     INTEGER,
//!     chainId      INTEGER
//! }
//! ```
//! The signature covers the DER encoding of TokenData.

use der::{Decode, Reader, SliceReader, Tag};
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

	let (symbol, token_address, decimals, signed_payload, signature) =
		parse_token_info(data)?;

	if symbol.is_empty() || symbol.len() > MAX_SYMBOL_LEN {
		return Err(StatusWords::BadLen.into());
	}

	if token_address.len() != TOKEN_ADDRESS_LEN {
		return Err(StatusWords::BadLen.into());
	}

	let mut addr = [0u8; TOKEN_ADDRESS_LEN];
	addr.copy_from_slice(token_address);

	verify_signature(signed_payload, signature)?;

	let cache = get_token_cache_mut();
	cache.insert(symbol, &addr, decimals);

	Ok(())
}

/// Parse DER-encoded SignedTokenInfo.
/// Returns (symbol, address, decimals, token_data_bytes, signature).
fn parse_token_info(data: &[u8]) -> Result<(&[u8], &[u8], u8, &[u8], &[u8]), Reply> {
	let mut reader = SliceReader::new(data).map_err(|_| StatusWords::BadLen)?;

	// Outer SEQUENCE (SignedTokenInfo)
	let outer = der::Header::decode(&mut reader).map_err(|_| StatusWords::BadLen)?;
	if outer.tag != Tag::Sequence {
		return Err(StatusWords::BadLen.into());
	}

	// TokenData: SEQUENCE - capture raw bytes (header + content) for signature verification
	let data_start = u32::from(reader.position()) as usize;
	let data_header = der::Header::decode(&mut reader).map_err(|_| StatusWords::BadLen)?;
	if data_header.tag != Tag::Sequence {
		return Err(StatusWords::BadLen.into());
	}
	let _data_content = reader.read_slice(data_header.length).map_err(|_| StatusWords::BadLen)?;
	let data_end = u32::from(reader.position()) as usize;
	let token_data_bytes = &data[data_start..data_end];

	// signature: OCTET STRING
	let sig_header = der::Header::decode(&mut reader).map_err(|_| StatusWords::BadLen)?;
	if sig_header.tag != Tag::OctetString {
		return Err(StatusWords::BadLen.into());
	}
	let signature = reader.read_slice(sig_header.length).map_err(|_| StatusWords::BadLen)?;

	// Parse the inner TokenData fields
	let mut inner = SliceReader::new(token_data_bytes).map_err(|_| StatusWords::BadLen)?;
	let inner_header = der::Header::decode(&mut inner).map_err(|_| StatusWords::BadLen)?;
	if inner_header.tag != Tag::Sequence {
		return Err(StatusWords::BadLen.into());
	}

	// symbol: UTF8String
	let sym_header = der::Header::decode(&mut inner).map_err(|_| StatusWords::BadLen)?;
	if sym_header.tag != Tag::Utf8String {
		return Err(StatusWords::BadLen.into());
	}
	let symbol = inner.read_slice(sym_header.length).map_err(|_| StatusWords::BadLen)?;

	// address: OCTET STRING
	let addr_header = der::Header::decode(&mut inner).map_err(|_| StatusWords::BadLen)?;
	if addr_header.tag != Tag::OctetString {
		return Err(StatusWords::BadLen.into());
	}
	let token_address = inner.read_slice(addr_header.length).map_err(|_| StatusWords::BadLen)?;

	// decimals: INTEGER
	let dec_header = der::Header::decode(&mut inner).map_err(|_| StatusWords::BadLen)?;
	if dec_header.tag != Tag::Integer {
		return Err(StatusWords::BadLen.into());
	}
	let dec_bytes = inner.read_slice(dec_header.length).map_err(|_| StatusWords::BadLen)?;
	let decimals = *dec_bytes.last().ok_or(Reply::from(StatusWords::BadLen))?;

	// chainId: INTEGER (read to validate, not used directly)
	let chain_header = der::Header::decode(&mut inner).map_err(|_| StatusWords::BadLen)?;
	if chain_header.tag != Tag::Integer {
		return Err(StatusWords::BadLen.into());
	}
	let _chain_bytes = inner.read_slice(chain_header.length).map_err(|_| StatusWords::BadLen)?;

	Ok((symbol, token_address, decimals, token_data_bytes, signature))
}

fn verify_signature(signed_payload: &[u8], signature: &[u8]) -> Result<(), Reply> {
	if signature.len() < 8 || signature.len() > 72 {
		return Err(StatusWords::Unknown.into());
	}

	if signature[0] != 0x30 {
		return Err(StatusWords::Unknown.into());
	}

	let mut hasher = Sha3_256::new();
	let _ = hasher.update(signed_payload);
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
