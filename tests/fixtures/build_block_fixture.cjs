#!/usr/bin/env node
/**
 * Builds an UnsignedBlock via the Keeta node project.
 *
 * Usage: node build_block_fixture.cjs <signer_pubkey_hex> [--node-path <path>]
 *
 * Outputs (stdout, JSON):
 *   unsignedBytesHex     - ASN.1 DER of the unsigned block
 *   blockHashHex         - SHA3-256(unsignedBytes), i.e. `block.hash`
 *   nodeSigningDigestHex - The digest node's `Account.sign(block.hash)`
 */

'use strict';

const path = require('path');
const crypto = require('crypto');

const testPrivateAccount = {
	seed: '2401D206735C20485347B9A622D94DE9B21F2F1450A77C42102237FA4077567D'
};

const testingNetworkId = 0n;

function parseArgs(argv) {
	const args = { pubkeyHex: null, nodePath: null };
	for (let i = 2; i < argv.length; i++) {
		const a = argv[i];
		if (a === '--node-path') {
			args.nodePath = argv[++i];
		} else if (!a.startsWith('--')) {
			args.pubkeyHex = a;
		}
	}

	return(args);
}

function die(msg) {
	process.stderr.write(`build_block_fixture: ${msg}\n`);
	process.exit(1);
}

function sha3_256(buf) {
	return(crypto.createHash('sha3-256').update(buf).digest());
}

function loadKeetaNet(nodePath) {
	try {
		const KeetaNet = require(nodePath);
		const blockMod = require(path.join(nodePath, 'dist', 'lib', 'block'));
		return({ KeetaNet, blockMod });
	} catch (err) {
		die(
			`could not load Keeta node project at ${nodePath}: ${err.message}\n` +
			`run 'make dist' in the node project, or pass --node-path <path>`
		);
	}
}

function setup(KeetaNet, blockMod, signerPubkeyHex) {
	const { Account } = KeetaNet;
	const { BlockBuilder } = blockMod;
	const { AccountKeyAlgorithm } = Account;

	const account_1 = Account.fromECDSASECP256K1PublicKey(signerPubkeyHex);
	const account_2 = Account.fromSeed(testPrivateAccount.seed, 1);
	const account_3 = Account.fromSeed(testPrivateAccount.seed, 2);
	const token = Account.fromSeed(testPrivateAccount.seed, 0)
		.generateIdentifier(AccountKeyAlgorithm.TOKEN, undefined, 0);

	const block_1 = new BlockBuilder({
		version: 2,
		account: account_1,
		signer: account_1,
		network: testingNetworkId,
		previous: BlockBuilder.NO_PREVIOUS,
		date: new Date('2026-01-01T00:00:00.000Z'),
		operations: [
			{
				type: BlockBuilder.OperationType.SEND,
				to: account_2,
				token: token,
				amount: 10n
			},
			{
				type: BlockBuilder.OperationType.SEND,
				to: account_3,
				token: token,
				amount: 20n
			},
			{
				type: BlockBuilder.OperationType.SET_REP,
				to: account_3
			}
		]
	});

	return({ block_1, account_1, account_2, account_3 });
}

async function main() {
	const args = parseArgs(process.argv);
	if (!args.pubkeyHex) {
		die('missing required argument: <signer_pubkey_hex>');
	}
	if (!/^[0-9a-fA-F]{66}$/.test(args.pubkeyHex)) {
		die('pubkey must be 66 hex chars (33 bytes compressed secp256k1)');
	}

	const nodePath = path.resolve(
		args.nodePath || path.join(__dirname, '..', '..', '..', 'node')
	);

	const { KeetaNet, blockMod } = loadKeetaNet(nodePath);
	const { block_1 } = setup(KeetaNet, blockMod, args.pubkeyHex);
	const unsigned = await block_1.getUnsignedBlock();

	const unsignedBytes = Buffer.from(unsigned.toBytes(false));
	const blockHash = sha3_256(unsignedBytes);
	const nodeSigningDigest = sha3_256(blockHash);

	process.stdout.write(JSON.stringify({
		unsignedBytesHex: unsignedBytes.toString('hex'),
		blockHashHex: blockHash.toString('hex'),
		nodeSigningDigestHex: nodeSigningDigest.toString('hex'),
		signerPubkeyHex: args.pubkeyHex
	}) + '\n');
}

main().catch(function(err) {
	die(err.stack || err.message);
});
