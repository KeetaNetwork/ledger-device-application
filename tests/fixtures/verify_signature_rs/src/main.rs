//! Round-trip signature verifier used by the Ledger functional-test suite.
//!
//! The Ledger emits raw (r || s) 64-byte signatures. Callers pass in the original
//! input the Ledger was asked to sign (a message for `sign_message`, the unsigned
//! block bytes for `sign_block`); this binary reconstructs the appropriate
//! digest and hands it to `keetanetwork-account`'s `Account::verify`, which is
//! the exact call path the Rust reference node uses to validate signatures.

use core::fmt::{self, Display};
use core::str::FromStr;
use std::process::ExitCode;

use keetanetwork_account::{AccountError, GenericAccount};
use keetanetwork_crypto::algorithms::ed25519::Ed25519PublicKey;
use keetanetwork_crypto::algorithms::secp256k1::Secp256k1PublicKey;
use keetanetwork_crypto::algorithms::secp256r1::Secp256r1PublicKey;
use keetanetwork_crypto::algorithms::AnyPublicKey;
use keetanetwork_crypto::error::CryptoError;
use keetanetwork_crypto::hash::hash_default;

#[derive(Debug)]
enum VerifyError {
	WrongArgc,
	UnknownMode(String),
	UnknownAlgorithm(String),
	InvalidHex { field: &'static str, source: hex::FromHexError },
	InvalidPubkey { algorithm: &'static str, source: CryptoError },
	InvalidAccount(AccountError),
}

impl Display for VerifyError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::WrongArgc => {
				write!(f, "usage: verify_signature <mode> <algorithm> <pubkey_hex> <input_hex> <sig_hex>")
			}
			Self::UnknownMode(v) => write!(f, "unknown mode '{v}': expected 'message' or 'block'"),
			Self::UnknownAlgorithm(v) => {
				write!(f, "unknown algorithm '{v}': expected 'secp256k1', 'ed25519', or 'secp256r1'")
			}
			Self::InvalidHex { field, source } => write!(f, "{field}: {source}"),
			Self::InvalidPubkey { algorithm, source } => {
				write!(f, "{algorithm} public key: {source:?}")
			}
			Self::InvalidAccount(source) => write!(f, "account from pubkey: {source:?}"),
		}
	}
}

impl From<AccountError> for VerifyError {
	fn from(source: AccountError) -> Self {
		Self::InvalidAccount(source)
	}
}

enum Mode {
	Message,
	Block,
}

impl FromStr for Mode {
	type Err = VerifyError;

	fn from_str(s: &str) -> Result<Self, Self::Err> {
		match s {
			"message" => Ok(Self::Message),
			"block" => Ok(Self::Block),
			_ => Err(VerifyError::UnknownMode(s.into())),
		}
	}
}

enum SupportedAlgorithm {
	Secp256k1,
	Ed25519,
	Secp256r1,
}

impl SupportedAlgorithm {
	fn as_str(&self) -> &'static str {
		match self {
			Self::Secp256k1 => "secp256k1",
			Self::Ed25519 => "ed25519",
			Self::Secp256r1 => "secp256r1",
		}
	}
}

impl FromStr for SupportedAlgorithm {
	type Err = VerifyError;

	fn from_str(s: &str) -> Result<Self, Self::Err> {
		match s {
			"secp256k1" => Ok(Self::Secp256k1),
			"ed25519" => Ok(Self::Ed25519),
			"secp256r1" => Ok(Self::Secp256r1),
			_ => Err(VerifyError::UnknownAlgorithm(s.into())),
		}
	}
}

fn decode_hex(field: &'static str, value: &str) -> Result<Vec<u8>, VerifyError> {
	hex::decode(value).map_err(|source| VerifyError::InvalidHex { field, source })
}

fn parse_pubkey(algorithm: &SupportedAlgorithm, bytes: &[u8]) -> Result<AnyPublicKey, VerifyError> {
	let label = algorithm.as_str();
	match algorithm {
		SupportedAlgorithm::Secp256k1 => Secp256k1PublicKey::try_from(bytes)
			.map(AnyPublicKey::Secp256k1)
			.map_err(|source| VerifyError::InvalidPubkey { algorithm: label, source }),
		SupportedAlgorithm::Ed25519 => Ed25519PublicKey::try_from(bytes)
			.map(AnyPublicKey::Ed25519)
			.map_err(|source| VerifyError::InvalidPubkey { algorithm: label, source }),
		SupportedAlgorithm::Secp256r1 => Secp256r1PublicKey::try_from(bytes)
			.map(AnyPublicKey::Secp256r1)
			.map_err(|source| VerifyError::InvalidPubkey { algorithm: label, source }),
	}
}

fn verify(account: &GenericAccount, digest_input: &[u8], signature: &[u8]) -> bool {
	match account {
		GenericAccount::EcdsaSecp256k1(a) => a.verify(digest_input, signature, None).is_ok(),
		GenericAccount::EcdsaSecp256r1(a) => a.verify(digest_input, signature, None).is_ok(),
		GenericAccount::Ed25519(a) => a.verify(digest_input, signature, None).is_ok(),
		_ => false,
	}
}

fn run(args: &[String]) -> Result<bool, VerifyError> {
	if args.len() != 5 {
		return Err(VerifyError::WrongArgc);
	}

	let mode: Mode = args[0].parse()?;
	let algorithm: SupportedAlgorithm = args[1].parse()?;
	let pubkey_bytes = decode_hex("pubkey_hex", &args[2])?;
	let input_bytes = decode_hex("input_hex", &args[3])?;
	let sig_bytes = decode_hex("sig_hex", &args[4])?;

	let any_pubkey = parse_pubkey(&algorithm, &pubkey_bytes)?;
	let account = GenericAccount::try_from(any_pubkey)?;

	// The Ledger always signs SHA3(x). For `sign_message`, x is the message.
	// For `sign_block`, x is the block hash (SHA3(block_bytes)) -- so we need
	// to feed the block hash to `verify`, which itself pre-hashes with SHA3.
	let digest_input: Vec<u8> = match mode {
		Mode::Message => input_bytes,
		Mode::Block => hash_default(&input_bytes).to_vec(),
	};

	Ok(verify(&account, &digest_input, &sig_bytes))
}

fn main() -> ExitCode {
	let args: Vec<String> = std::env::args().skip(1).collect();

	match run(&args) {
		Ok(valid) => {
			println!("{{\"valid\":{valid}}}");
			ExitCode::SUCCESS
		}
		Err(e) => {
			eprintln!("verify_signature: {e}");
			ExitCode::FAILURE
		}
	}
}
