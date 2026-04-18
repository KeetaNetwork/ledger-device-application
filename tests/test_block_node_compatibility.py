"""Cross-project round-trip: build a block in @keetanetwork/keetanet-client,
sign it on the Ledger, then have the client's own `Account.verify` validate
the signature.
"""

import json
import shutil
import subprocess
import pytest
from pathlib import Path
from conftest import get_pubkey, sign_block

FIXTURES_DIR = Path(__file__).parent / "fixtures"
FIXTURE_SCRIPT = FIXTURES_DIR / "build_block_fixture.cjs"
FIXTURE_PACKAGE = FIXTURES_DIR / "node_modules" / "@keetanetwork" / "keetanet-client"


def _run_fixture(*args: str) -> dict:
    node_bin = shutil.which("node")
    if node_bin is None:
        pytest.fail("node runtime not found on PATH; install Node.js 20")

    if not FIXTURE_PACKAGE.exists():
        pytest.fail(
            f"@keetanetwork/keetanet-client not installed at {FIXTURE_PACKAGE}; "
            f"run 'npm ci' in {FIXTURES_DIR}"
        )

    result = subprocess.run(
        [node_bin, str(FIXTURE_SCRIPT), *args],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if result.returncode != 0:
        pytest.fail(
            f"fixture {args[0]} failed: "
            f"{result.stderr.strip() or result.stdout.strip()}"
        )
    return json.loads(result.stdout)


def test_node_accepts_ledger_block_signature(client, auto_approve):
    """A real Keeta node must accept a block signature produced by the Ledger."""
    pubkey_hex = get_pubkey(client).hex()

    built = _run_fixture("build", pubkey_hex)
    block_bytes = bytes.fromhex(built["unsignedBytesHex"])

    raw_sig = sign_block(client, block_bytes)

    verified = _run_fixture("verify", pubkey_hex, built["blockHashHex"], raw_sig.hex())

    assert verified["valid"], (
        "node Account.verify(blockHash, signature) rejected the Ledger signature"
    )
