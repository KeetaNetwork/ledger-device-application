/**
 * Round-trip signature verifier used by the Ledger functional-test suite.
 */

import { createHash } from 'node:crypto';
import { lib } from '@keetanetwork/keetanet-client';

type Mode = 'message' | 'block';
type Algorithm = 'secp256k1' | 'ed25519' | 'secp256r1';

function die(msg: string): never {
	process.stderr.write(`verify_signature: ${msg}\n`);
	process.exit(1);
}

function sha3_256(input: Buffer): Buffer {
	return createHash('sha3-256').update(input).digest();
}

function parseMode(value: string): Mode {
	if (value === 'message' || value === 'block') {
		return value;
	}

	die(`unknown mode '${value}': expected 'message' or 'block'`);
}

function parseAlgorithm(value: string): Algorithm {
	if (value === 'secp256k1' || value === 'ed25519' || value === 'secp256r1') {
		return value;
	}

	die(`unknown algorithm '${value}': expected 'secp256k1', 'ed25519', or 'secp256r1'`);
}

function parseHex(name: string, value: string): Buffer {
	if (!/^[0-9a-fA-F]*$/.test(value) || value.length % 2 !== 0) {
		die(`${name}: not a valid hex string`);
	}

	return Buffer.from(value, 'hex');
}

function toArrayBuffer(buf: Buffer): ArrayBuffer {
	// Buffer.buffer may be pooled/shared; slice to an owned ArrayBuffer for the
	// keetanet-client API boundary, which requires ArrayBuffer specifically.
	return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
}

function accountFromPubkey(algorithm: Algorithm, pubkeyHex: string): InstanceType<typeof lib.Account> {
	const Account = lib.Account;

	if (algorithm === 'secp256k1') {
		return Account.fromECDSASECP256K1PublicKey(pubkeyHex);
	}

	if (algorithm === 'ed25519') {
		return Account.fromED25519PublicKey(pubkeyHex);
	}

	return Account.fromECDSASECP256R1PublicKey(pubkeyHex);
}

async function main(): Promise<void> {
	const argv = process.argv.slice(2);

	if (argv.length !== 5) {
		die('usage: verify_signature <mode> <algorithm> <pubkey_hex> <input_hex> <sig_hex>');
	}

	const mode = parseMode(argv[0]);
	const algorithm = parseAlgorithm(argv[1]);
	const pubkeyBytes = parseHex('pubkey_hex', argv[2]);
	const inputBytes = parseHex('input_hex', argv[3]);
	const signature = parseHex('sig_hex', argv[4]);

	/*
	 * The Ledger always signs SHA3(x). For `sign_message`, x is the message
	 * itself, so `verify` (which pre-hashes with SHA3) is fed the raw message.
	 * For `sign_block`, x is the block hash = SHA3(block_bytes), so `verify` is
	 * fed the block hash and re-hashes it internally.
	 */
	let digestInput: Buffer;
	if (mode === 'block') {
		digestInput = sha3_256(inputBytes);
	} else {
		digestInput = inputBytes;
	}

	const account = accountFromPubkey(algorithm, pubkeyBytes.toString('hex'));
	const valid = await account.verify(toArrayBuffer(digestInput), toArrayBuffer(signature));

	process.stdout.write(JSON.stringify({ valid: valid === true }) + '\n');
}

main().then(
	() => process.exit(0),
	(err: unknown) => {
		let message: string;
		if (err instanceof Error) {
			message = err.stack ?? err.message;
		} else {
			message = String(err);
		}

		die(message);
	},
);
