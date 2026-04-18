#!/usr/bin/env node
/**
 * Block fixture helper.
 *
 * Subcommands:
 *
 *   build  <signer_pubkey_hex>
 *     Builds an UnsignedBlock signed by the given pubkey and emits JSON:
 *       { unsignedBytesHex, blockHashHex, signerPubkeyHex }
 *
 *   verify <signer_pubkey_hex> <block_hash_hex> <signature_hex>
 *     Calls the node's `Account.verify(blockHash, signature)` -- the exact
 *     operation in node/src/lib/block/index.ts:1169 -- and emits JSON:
 *       { valid: true|false }
 */

const testPrivateAccount = {
	seed: '2401D206735C20485347B9A622D94DE9B21F2F1450A77C42102237FA4077567D'
};

const testingNetworkId = 0n;

function die(msg) {
	process.stderr.write(`build_block_fixture: ${msg}\n`);
	process.exit(1);
}

function loadKeetaNet() {
	try {
		const accountMod = require('@keetanetwork/keetanet-node/dist/lib/account');
		const blockMod = require('@keetanetwork/keetanet-node/dist/lib/block');
		return({ accountMod, blockMod });
	} catch (err) {
		die(
			`could not load @keetanetwork/keetanet-node: ${err.message}\n` +
			`run 'npm install' in tests/fixtures/`
		);
	}
}

function assertPubkey(hex) {
	if (!/^[0-9a-fA-F]{66}$/.test(hex)) {
		die('pubkey must be 66 hex chars (33 bytes compressed secp256k1)');
	}
}

function setup(accountMod, blockMod, signerPubkeyHex) {
	const { Account } = accountMod;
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

	return({ block_1, account_1 });
}

async function cmdBuild(argv) {
	const pubkeyHex = argv[0];
	if (!pubkeyHex) {
		die('build: missing required argument <signer_pubkey_hex>');
	}

	assertPubkey(pubkeyHex);

	const { accountMod, blockMod } = loadKeetaNet();
	const { block_1 } = setup(accountMod, blockMod, pubkeyHex);
	const unsigned = await block_1.getUnsignedBlock();

	const unsignedBytes = Buffer.from(unsigned.toBytes(false));
	const blockHash = Buffer.from(unsigned.hash.get());

	process.stdout.write(JSON.stringify({
		unsignedBytesHex: unsignedBytes.toString('hex'),
		blockHashHex: blockHash.toString('hex'),
		signerPubkeyHex: pubkeyHex
	}) + '\n');
}

async function cmdVerify(argv) {
	const [pubkeyHex, blockHashHex, signatureHex] = argv;
	if (!pubkeyHex || !blockHashHex || !signatureHex) {
		die('verify: usage: verify <signer_pubkey_hex> <block_hash_hex> <signature_hex>');
	}

	assertPubkey(pubkeyHex);

	if (!/^[0-9a-fA-F]{64}$/.test(blockHashHex)) {
		die('verify: block_hash must be 64 hex chars (32 bytes)');
	}
	if (!/^[0-9a-fA-F]{128}$/.test(signatureHex)) {
		die('verify: signature must be 128 hex chars (64 bytes raw r||s)');
	}

	const { accountMod } = loadKeetaNet();
	const signer = accountMod.Account.fromECDSASECP256K1PublicKey(pubkeyHex);
	const blockHash = Buffer.from(blockHashHex, 'hex');
	const signature = Buffer.from(signatureHex, 'hex');

	const valid = await signer.verify(blockHash, signature);
	process.stdout.write(JSON.stringify({ valid: valid === true }) + '\n');
}

async function main(argv) {
	const subcommand = argv[0];
	if (subcommand === 'build') {
		await cmdBuild(argv.slice(1));
	} else if (subcommand === 'verify') {
		await cmdVerify(argv.slice(1));
	} else {
		die(`unknown subcommand '${subcommand || ''}': expected 'build' or 'verify'`);
	}
}

main(process.argv.slice(2)).then(function() {
	process.exit(0);
}, function(err) {
	die(err.stack || err.message);
});
