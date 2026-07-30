"""Signature round-trip tests.

Every (algorithm, mode) signature must verify against both reference
implementations: `@keetanetwork/keetanet-client` (TypeScript) and `node-rs`
`keetanetwork-account` (Rust). Rejection means a Ledger bug or reference drift.
"""

import pytest
from conftest import (
    ALG_ED25519,
    ALG_SECP256K1,
    ALG_SECP256R1,
    SET_REP_BLOCK,
    get_pubkey,
    run_rust_verifier,
    run_ts_verifier,
    sign_block,
    sign_message,
)

# Non-32-byte to avoid SIGN_MESSAGE's block-hash-forgery guard.
TEST_MESSAGE = b"round-trip test message"

ALGORITHMS = [
    pytest.param("secp256k1", ALG_SECP256K1, id="secp256k1"),
    pytest.param("ed25519", ALG_ED25519, id="ed25519"),
    pytest.param("secp256r1", ALG_SECP256R1, id="secp256r1"),
]


def _assert_both_accept(
    mode: str, algorithm: str, pubkey: bytes, input_bytes: bytes, raw_sig: bytes
) -> None:
    args = [mode, algorithm, pubkey.hex(), input_bytes.hex(), raw_sig.hex()]

    rs_valid = run_rust_verifier(args)["valid"] is True
    ts_valid = run_ts_verifier(args)["valid"] is True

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
