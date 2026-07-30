/**
 * Round-trip signature verifier used by the Ledger functional-test suite.
 */

import { createHash } from 'node:crypto';
import { lib } from '@keetanetwork/keetanet-client';

type Mode = 'message' | 'block' | 'address';
type Algorithm = 'secp256k1' | 'ed25519' | 'secp256r1';

function die(msg: string): never {
	process.stderr.write(`verify_signature: ${msg}\n`);
	process.exit(1);
}

function sha3_256(input: Buffer): Buffer {
	return createHash('sha3-256').update(input).digest();
}

function parseMode(value: string): Mode {
	if (value === 'message' || value === 'block' || value === 'address') {
		return value;
	}

	die(`unknown mode '${value}': expected 'message', 'block', or 'address'`);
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
	// Buffer.buffer may be pooled. keetanet-client requires an owned ArrayBuffer.
	return new Uint8Array(buf).buffer;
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
	if (argv.length < 1) {
		die(
			'usage: verify_signature <message|block> <algorithm> <pubkey_hex> <input_hex> <sig_hex>\n' +
			'       verify_signature address <algorithm> <pubkey_hex>',
		);
	}

	const mode = parseMode(argv[0]);
	if (mode === 'address') {
		if (argv.length !== 3) {
			die('usage: verify_signature address <algorithm> <pubkey_hex>');
		}

		const algorithm = parseAlgorithm(argv[1]);
		const pubkeyBytes = parseHex('pubkey_hex', argv[2]);
		const account = accountFromPubkey(algorithm, pubkeyBytes.toString('hex'));

		process.stdout.write(JSON.stringify({ address: account.publicKeyString.get() }) + '\n');
		return;
	}

	if (argv.length !== 5) {
		die('usage: verify_signature <message|block> <algorithm> <pubkey_hex> <input_hex> <sig_hex>');
	}

	const algorithm = parseAlgorithm(argv[1]);
	const pubkeyBytes = parseHex('pubkey_hex', argv[2]);
	const inputBytes = parseHex('input_hex', argv[3]);
	const signature = parseHex('sig_hex', argv[4]);

	// Ledger signs SHA3(x). `verify` pre-hashes its input with SHA3.
	// message: x = message. block: x = SHA3(block_bytes), so pass the block hash.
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
