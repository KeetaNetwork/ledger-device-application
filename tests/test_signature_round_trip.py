"""Cross-project signature round-trip tests.

For every (algorithm, mode) pair the Ledger supports, the same signature is
handed to two independent reference implementations -- the TypeScript client
(`@keetanetwork/keetanet-client`) and the Rust node (`node-rs` via
`keetanetwork-account`) -- and both must accept it. When they disagree, we've
found either a Ledger bug or a reference implementation drift; either way we
want to know immediately.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from conftest import (
    ALG_ED25519,
    ALG_SECP256K1,
    ALG_SECP256R1,
    SET_REP_BLOCK,
    get_pubkey,
    sign_block,
    sign_message,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"

RUST_VERIFIER_BIN = (
    FIXTURES_DIR / "verify_signature_rs" / "target" / "release" / "verify_signature"
)

TS_VERIFIER_DIR = FIXTURES_DIR / "verify_signature_ts"
TS_VERIFIER_SCRIPT = TS_VERIFIER_DIR / "verify_signature.ts"
TS_VERIFIER_TSX = TS_VERIFIER_DIR / "node_modules" / ".bin" / "tsx"
TS_VERIFIER_CLIENT = (
    TS_VERIFIER_DIR / "node_modules" / "@keetanetwork" / "keetanet-client"
)

# Non-32-byte to avoid SIGN_MESSAGE's block-hash-forgery guard.
TEST_MESSAGE = b"round-trip test message"

ALGORITHMS = [
    pytest.param("secp256k1", ALG_SECP256K1, id="secp256k1"),
    pytest.param("ed25519", ALG_ED25519, id="ed25519"),
    pytest.param("secp256r1", ALG_SECP256R1, id="secp256r1"),
]


def _run_rust_verifier(
    mode: str, algorithm: str, pubkey_hex: str, input_hex: str, sig_hex: str
) -> bool:
    if not RUST_VERIFIER_BIN.exists():
        pytest.fail(
            f"Rust verifier not built at {RUST_VERIFIER_BIN}; "
            f"run 'cargo build --release' in tests/fixtures/verify_signature_rs/"
        )

    result = subprocess.run(
        [str(RUST_VERIFIER_BIN), mode, algorithm, pubkey_hex, input_hex, sig_hex],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if result.returncode != 0:
        pytest.fail(
            f"rust verifier failed for {algorithm}/{mode}: "
            f"{result.stderr.strip() or result.stdout.strip()}"
        )

    return json.loads(result.stdout)["valid"] is True


def _run_ts_verifier(
    mode: str, algorithm: str, pubkey_hex: str, input_hex: str, sig_hex: str
) -> bool:
    node_bin = shutil.which("node")
    if node_bin is None:
        pytest.fail("node runtime not found on PATH; install Node.js 20")

    if not TS_VERIFIER_CLIENT.exists():
        pytest.fail(
            f"@keetanetwork/keetanet-client not installed at {TS_VERIFIER_CLIENT}; "
            f"run 'npm ci' in {TS_VERIFIER_DIR}"
        )

    if not TS_VERIFIER_TSX.exists():
        pytest.fail(
            f"tsx not installed at {TS_VERIFIER_TSX}; run 'npm ci' in {TS_VERIFIER_DIR}"
        )

    result = subprocess.run(
        [
            str(TS_VERIFIER_TSX),
            str(TS_VERIFIER_SCRIPT),
            mode,
            algorithm,
            pubkey_hex,
            input_hex,
            sig_hex,
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if result.returncode != 0:
        pytest.fail(
            f"ts verifier failed for {algorithm}/{mode}: "
            f"{result.stderr.strip() or result.stdout.strip()}"
        )

    return json.loads(result.stdout)["valid"] is True


def _assert_both_accept(
    mode: str, algorithm: str, pubkey: bytes, input_bytes: bytes, raw_sig: bytes
) -> None:
    pubkey_hex = pubkey.hex()
    input_hex = input_bytes.hex()
    sig_hex = raw_sig.hex()

    rs_valid = _run_rust_verifier(mode, algorithm, pubkey_hex, input_hex, sig_hex)
    ts_valid = _run_ts_verifier(mode, algorithm, pubkey_hex, input_hex, sig_hex)

    assert rs_valid, (
        f"node-rs Account.verify rejected the Ledger's {algorithm} {mode} signature"
    )
    assert ts_valid, (
        f"keetanet-client Account.verify rejected the Ledger's "
        f"{algorithm} {mode} signature"
    )


@pytest.mark.parametrize("algorithm_name,algorithm_id", ALGORITHMS)
def test_message_signature_round_trip(
    client, enable_blind_signing, auto_approve, algorithm_name, algorithm_id
):
    """Ledger `sign_message` output must verify against both reference impls."""
    pubkey = get_pubkey(client, algorithm=algorithm_id)
    raw_sig = sign_message(client, TEST_MESSAGE, algorithm=algorithm_id)

    _assert_both_accept("message", algorithm_name, pubkey, TEST_MESSAGE, raw_sig)


@pytest.mark.parametrize("algorithm_name,algorithm_id", ALGORITHMS)
def test_block_signature_round_trip(client, auto_approve, algorithm_name, algorithm_id):
    """Ledger `sign_block` output must verify against both reference impls."""
    pubkey = get_pubkey(client, algorithm=algorithm_id)
    raw_sig = sign_block(client, SET_REP_BLOCK, algorithm=algorithm_id)

    _assert_both_accept("block", algorithm_name, pubkey, SET_REP_BLOCK, raw_sig)
