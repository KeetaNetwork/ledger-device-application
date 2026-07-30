"""Address display tests.

Every `keeta_...` address the device emits (GET_PUBLIC_KEY response) or renders
(SIGN_BLOCK review screens) must match the canonical encoding produced by the
`node-rs` reference implementation (`verify_signature address` mode).
"""

import re

import pytest
import requests
from conftest import (
    ALG_ED25519,
    ALG_SECP256K1,
    ALG_SECP256R1,
    CLA,
    INS_GET_PUBLIC_KEY,
    SET_REP_BLOCK,
    SW_OK,
    get_pubkey,
    run_rust_verifier,
    run_ts_verifier,
    sign_block,
)

# On-chain SetRep `to` value in SET_REP_BLOCK: keyType 0x00 || compressed secp256k1 key.
ORIGINAL_REP = bytes.fromhex(
    "0003565af39d790ef8c12d48831ec5b3f78aa26b88cb2009020d895017d7022e527d"
)

ALGORITHMS = [
    pytest.param("secp256k1", ALG_SECP256K1, id="secp256k1"),
    pytest.param("ed25519", ALG_ED25519, id="ed25519"),
    pytest.param("secp256r1", ALG_SECP256R1, id="secp256r1"),
]

# Paginated review field title, e.g. "Account (1/2)" or "Repres...ive (2/2)".
_TITLE_RE = re.compile(r"(.+?) ?\((\d+)/(\d+)\)")
# Address chunk line: lowercase base32 with the keeta_ prefix underscore.
_CHUNK_RE = re.compile(r"[a-z0-9_]+")


def _canonical_address(algorithm: str, pubkey_hex: str) -> str:
    """Canonical `keeta_...` encoding; both reference implementations must agree."""
    args = ["address", algorithm, pubkey_hex]

    rs_address = run_rust_verifier(args)["address"]
    ts_address = run_ts_verifier(args)["address"]

    assert rs_address == ts_address, (
        f"reference drift for {algorithm}: "
        f"node-rs={rs_address} keetanet-client={ts_address}"
    )
    return rs_address


def _paginated_fields(texts: list[str]) -> dict[str, str]:
    """Reassemble paginated review fields from screen text events."""
    fields: dict[str, str] = {}
    current = None

    for text in texts:
        title = _TITLE_RE.fullmatch(text)
        if title:
            current = title.group(1).strip()
            fields.setdefault(current, "")
            continue

        if current and _CHUNK_RE.fullmatch(text):
            fields[current] += text
        else:
            current = None

    return fields


def _wrap_rep(rep: bytes) -> bytes:
    """DER-wrap a SetRep `to` value: SEQUENCE > [1] > SEQUENCE > OCTET STRING."""
    octets = bytes([0x04, len(rep)]) + rep
    inner_seq = bytes([0x30, len(octets)]) + octets
    operations = bytes([0xA1, len(inner_seq)]) + inner_seq
    return bytes([0x30, len(operations)]) + operations


def _block_with_rep(rep: bytes) -> bytes:
    """SET_REP_BLOCK with its representative field replaced by `rep`."""
    old_region = _wrap_rep(ORIGINAL_REP)
    new_region = _wrap_rep(rep)

    assert SET_REP_BLOCK.count(old_region) == 1
    patched = SET_REP_BLOCK.replace(old_region, new_region)

    # Fix the outer SEQUENCE length (long-form `30 81 <len>` header).
    delta = len(new_region) - len(old_region)
    return patched[:2] + bytes([patched[2] + delta]) + patched[3:]


def _field_by_prefix(fields: dict[str, str], prefix: str) -> str:
    """Look up a field whose (possibly truncated) title starts with `prefix`."""
    for name, value in fields.items():
        if name.startswith(prefix):
            return value

    pytest.fail(f"no review field titled '{prefix}*' in {sorted(fields)}")


@pytest.mark.parametrize("algorithm_name,algorithm_id", ALGORITHMS)
def test_get_public_key_address_is_canonical(client, algorithm_name, algorithm_id):
    """GET_PUBLIC_KEY's address field must be the canonical node encoding."""
    response, sw = client.send_apdu(
        CLA, INS_GET_PUBLIC_KEY, 0x00, algorithm_id, (0).to_bytes(4, "big")
    )
    assert sw == SW_OK

    pubkey_len = response[0]
    pubkey_hex = response[1 : 1 + pubkey_len].hex()
    address_len = response[1 + pubkey_len]
    address = response[2 + pubkey_len : 2 + pubkey_len + address_len].decode()

    assert address == _canonical_address(algorithm_name, pubkey_hex)


@pytest.mark.parametrize("algorithm_name,algorithm_id", ALGORITHMS)
def test_sign_block_review_addresses_are_canonical(
    client, api_url, auto_approve, algorithm_name, algorithm_id
):
    """SIGN_BLOCK review must render canonical addresses for every rep key type."""
    # Rep on-chain value: keyType || pubkey. ALG_* constants are the key types.
    rep_pubkey = get_pubkey(client, index=1, algorithm=algorithm_id)
    block = _block_with_rep(bytes([algorithm_id]) + rep_pubkey)

    requests.delete(f"{api_url}/events", timeout=2)

    sign_block(client, block)

    events = requests.get(f"{api_url}/events", timeout=5).json().get("events", [])
    texts = [e["text"] for e in events if e.get("text")]
    fields = _paginated_fields(texts)

    displayed_account = _field_by_prefix(fields, "Account")
    displayed_rep = _field_by_prefix(fields, "Repres")

    # The "Account" review field shows the signer's own address.
    signer_pubkey = get_pubkey(client)

    assert displayed_account == _canonical_address("secp256k1", signer_pubkey.hex())
    assert displayed_rep == _canonical_address(algorithm_name, rep_pubkey.hex())
