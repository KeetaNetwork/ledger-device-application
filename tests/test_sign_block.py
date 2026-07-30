"""Tests for SIGN_BLOCK (INS 0x02): verify signature content."""

import hashlib

from conftest import (
    ALG_SECP256K1,
    CLA,
    INS_GET_PUBLIC_KEY,
    INS_SIGN_BLOCK,
    P1_ADD,
    P1_FIRST,
    P1_LAST,
    SW_BAD_P1P2,
    SW_OK,
    SW_SDK_ERROR,
)

# V1 block with a single SetRep operation (212 bytes)
SET_REP_BLOCK = bytes.fromhex(
    "3081d2020100020253820500181332303236303131363139343334372e373430"
    "5a04220002b6164ed249d17be9e805a342669b3888883b4f2b7e758612804dbf"
    "be6653eb3d05000420614a2f8d130983c1811e8e88482f915e0455cdbb0f2c67"
    "e8eb5f13f10f2ffcb23028a126302404220003565af39d790ef8c12d48831ec5"
    "b3f78aa26b88cb2009020d895017d7022e527d8c02015f300e300c04220002b6"
    "164ed249d17be9e805a342669b3888883b4f2b7e758612804dbfbe6653eb3d04"
    "20ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
)


def get_pubkey(client, index, algorithm):
    """Get compressed public key from device."""
    index_bytes = index.to_bytes(4, "big")
    response, sw = client.send_apdu(
        CLA, INS_GET_PUBLIC_KEY, 0x00, algorithm, index_bytes
    )
    assert sw == SW_OK
    pubkey_len = response[0]
    return response[1 : 1 + pubkey_len]


def sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def raw_sig_to_der(raw_sig: bytes) -> bytes:
    """Convert raw (r || s) 64-byte signature to DER format."""
    r = raw_sig[:32]
    s = raw_sig[32:]

    def int_to_der_int(b: bytes) -> bytes:
        v = b.lstrip(b"\x00") or b"\x00"
        if v[0] & 0x80:
            v = b"\x00" + v
        return bytes([0x02, len(v)]) + v

    r_der = int_to_der_int(r)
    s_der = int_to_der_int(s)
    return bytes([0x30, len(r_der) + len(s_der)]) + r_der + s_der


def verify_secp256k1_signature(pubkey: bytes, block: bytes, raw_sig: bytes) -> bool:
    """Verify a raw (r || s) secp256k1 signature against SHA3(SHA3(block)).

    The Ledger signs `Account.verify`'s expected digest, which is SHA3 of the
    block hash, where the block hash itself is SHA3 of the canonical block bytes.
    """
    from coincurve import PublicKey

    signing_digest = sha3_256(sha3_256(block))
    pk = PublicKey(pubkey)
    der_sig = raw_sig_to_der(raw_sig)
    return pk.verify(der_sig, signing_digest, hasher=None)


def test_sign_block_invalid_p1(client):
    index = (0).to_bytes(4, "big")
    _, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, 0x03, ALG_SECP256K1, index)
    assert sw in (SW_BAD_P1P2, SW_SDK_ERROR)


def test_sign_block_verify(client, auto_approve):
    """Sign a block and verify the signature against the device's public key."""
    pubkey = get_pubkey(client, 0, ALG_SECP256K1)

    index = (0).to_bytes(4, "big")
    data = index + SET_REP_BLOCK

    _, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, ALG_SECP256K1, data)
    assert sw == SW_OK

    raw_sig, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_LAST, ALG_SECP256K1, b"")
    assert sw == SW_OK
    assert len(raw_sig) == 64

    assert verify_secp256k1_signature(pubkey, SET_REP_BLOCK, raw_sig)


def test_sign_block_chunked_verify(client, auto_approve):
    """Chunked block signing produces a valid signature."""
    pubkey = get_pubkey(client, 0, ALG_SECP256K1)

    index = (0).to_bytes(4, "big")
    full_data = index + SET_REP_BLOCK

    chunk1 = full_data[:80]
    chunk2 = full_data[80:160]
    chunk3 = full_data[160:]

    client.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, ALG_SECP256K1, chunk1)
    client.send_apdu(CLA, INS_SIGN_BLOCK, P1_ADD, ALG_SECP256K1, chunk2)
    raw_sig, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_LAST, ALG_SECP256K1, chunk3)
    assert sw == SW_OK
    assert len(raw_sig) == 64

    assert verify_secp256k1_signature(pubkey, SET_REP_BLOCK, raw_sig)
