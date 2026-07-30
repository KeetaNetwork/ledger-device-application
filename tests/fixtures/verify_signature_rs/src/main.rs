//! Round-trip signature verifier for the Ledger functional-test suite.
//!
//! Takes the Ledger's raw 64-byte (r || s) signature plus the original signed
//! input and checks it with `Account::verify`, the same call path the Rust
//! reference node uses.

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
				write!(
					f,
					"usage: verify_signature <message|block> <algorithm> <pubkey_hex> <input_hex> <sig_hex>\n       verify_signature address <algorithm> <pubkey_hex>"
				)
			}
			Self::UnknownMode(v) => write!(f, "unknown mode '{v}': expected 'message', 'block', or 'address'"),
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
	Address,
}

impl FromStr for Mode {
	type Err = VerifyError;

	fn from_str(s: &str) -> Result<Self, Self::Err> {
		match s {
			"message" => Ok(Self::Message),
			"block" => Ok(Self::Block),
			"address" => Ok(Self::Address),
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

enum Output {
	Valid(bool),
	Address(String),
}

fn account_from_args(algorithm_arg: &str, pubkey_arg: &str) -> Result<GenericAccount, VerifyError> {
	let algorithm: SupportedAlgorithm = algorithm_arg.parse()?;
	let pubkey_bytes = decode_hex("pubkey_hex", pubkey_arg)?;
	let any_pubkey = parse_pubkey(&algorithm, &pubkey_bytes)?;

	Ok(GenericAccount::try_from(any_pubkey)?)
}

fn run(args: &[String]) -> Result<Output, VerifyError> {
	let mode: Mode = args.first().ok_or(VerifyError::WrongArgc)?.parse()?;

	match mode {
		Mode::Address => {
			if args.len() != 3 {
				return Err(VerifyError::WrongArgc);
			}

			// `Display` for `GenericAccount` renders the canonical `keeta_...` address.
			let account = account_from_args(&args[1], &args[2])?;
			Ok(Output::Address(account.to_string()))
		}
		Mode::Message | Mode::Block => {
			if args.len() != 5 {
				return Err(VerifyError::WrongArgc);
			}

			let account = account_from_args(&args[1], &args[2])?;
			let input_bytes = decode_hex("input_hex", &args[3])?;
			let sig_bytes = decode_hex("sig_hex", &args[4])?;

			// Ledger signs SHA3(x). `verify` pre-hashes its input with SHA3.
			// message: x = message. block: x = SHA3(block_bytes), so pass the block hash.
			let digest_input: Vec<u8> = match mode {
				Mode::Block => hash_default(&input_bytes).to_vec(),
				_ => input_bytes,
			};

			Ok(Output::Valid(verify(&account, &digest_input, &sig_bytes)))
		}
	}
}

fn main() -> ExitCode {
	let args: Vec<String> = std::env::args().skip(1).collect();

	match run(&args) {
		Ok(Output::Valid(valid)) => {
			println!("{{\"valid\":{valid}}}");
			ExitCode::SUCCESS
		}
		Ok(Output::Address(address)) => {
			println!("{{\"address\":\"{address}\"}}");
			ExitCode::SUCCESS
		}
		Err(e) => {
			eprintln!("verify_signature: {e}");
			ExitCode::FAILURE
		}
	}
}
