"""Cross-project compatibility test: a Ledger block signature must verify
against the digest the Keeta node uses for `Account.verify`.
"""

import pytest
import json
import os
import shutil
import subprocess
from pathlib import Path
from conftest import get_pubkey, sign_block, verify_secp256k1_digest

FIXTURE_SCRIPT = Path(__file__).parent / "fixtures" / "build_block_fixture.cjs"


def _resolve_node_path() -> Path:
    env = os.environ.get("KEETA_NODE_PATH")
    if env:
        return Path(env).expanduser().resolve()
    return (Path(__file__).parent.parent.parent / "node").resolve()


def _build_fixture(signer_pubkey_hex: str) -> dict:
    node_bin = shutil.which("node")
    if node_bin is None:
        pytest.fail("node runtime not found on PATH; install Node.js 20")

    node_path = _resolve_node_path()
    if not node_path.exists():
        pytest.fail(
            f"Keeta node project not found at {node_path}; "
            f"set KEETA_NODE_PATH or place the repo at ../node"
        )
    if not (node_path / "dist" / "lib" / "block").exists():
        pytest.fail(f"Keeta node project at {node_path} is not built; run 'make dist'")

    result = subprocess.run(
        [
            node_bin,
            str(FIXTURE_SCRIPT),
            signer_pubkey_hex,
            "--node-path",
            str(node_path),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if result.returncode != 0:
        pytest.fail(
            f"fixture builder failed: {result.stderr.strip() or result.stdout.strip()}"
        )
    return json.loads(result.stdout)


def test_ledger_signature_accepted_by_node(client, auto_approve):
    """Ledger SIGN_BLOCK output must verify against the node's signing digest."""
    pubkey = get_pubkey(client)
    fixture = _build_fixture(pubkey.hex())

    raw_sig = sign_block(client, bytes.fromhex(fixture["unsignedBytesHex"]))
    node_digest = bytes.fromhex(fixture["nodeSigningDigestHex"])

    assert verify_secp256k1_digest(pubkey, node_digest, raw_sig), (
        "Ledger signature does not verify against the node's signing digest"
    )
