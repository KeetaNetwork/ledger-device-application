"""Tests for SIGN_MESSAGE (INS 0x03): verify signature content."""

import hashlib

from conftest import (
    ALG_ED25519,
    ALG_SECP256K1,
    CLA,
    INS_GET_PUBLIC_KEY,
    INS_SIGN_MESSAGE,
    P1_ADD,
    P1_FIRST,
    P1_LAST,
    SW_BAD_P1P2,
    SW_INCORRECT_DATA,
    SW_OK,
    SW_SDK_ERROR,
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


def sign_message(client, index, algorithm, message):
    """Sign a message via streaming protocol, return raw 64-byte signature."""
    index_bytes = index.to_bytes(4, "big")
    data = index_bytes + message

    _, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_FIRST, algorithm, data)
    assert sw == SW_OK

    response, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_LAST, algorithm, b"")
    assert sw == SW_OK
    return response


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


def verify_secp256k1_signature(pubkey: bytes, message: bytes, raw_sig: bytes) -> bool:
    """Verify a raw (r || s) secp256k1 signature against SHA3-256 hash of message."""
    from coincurve import PublicKey

    msg_hash = sha3_256(message)
    pk = PublicKey(pubkey)
    der_sig = raw_sig_to_der(raw_sig)
    return pk.verify(der_sig, msg_hash, hasher=None)


def test_sign_message_invalid_p1(client):
    index = (0).to_bytes(4, "big")
    _, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, 0x03, ALG_SECP256K1, index)
    assert sw in (SW_BAD_P1P2, SW_SDK_ERROR)


def test_sign_message_secp256k1_verify(client, enable_blind_signing, auto_approve):
    """Sign a message and verify the signature against the device's public key."""
    message = b"Hello, Ledger!"
    pubkey = get_pubkey(client, 0, ALG_SECP256K1)
    raw_sig = sign_message(client, 0, ALG_SECP256K1, message)

    assert len(raw_sig) == 64
    assert verify_secp256k1_signature(pubkey, message, raw_sig)


def test_sign_message_ed25519(client, enable_blind_signing, auto_approve):
    """Sign a message with Ed25519 and verify response length and determinism."""
    message = b"Ed25519 test"
    sig1 = sign_message(client, 0, ALG_ED25519, message)
    assert len(sig1) == 64

    sig2 = sign_message(client, 0, ALG_ED25519, message)
    assert sig1 == sig2, "Ed25519 signatures must be deterministic"


def test_sign_message_chunked_verify(client, enable_blind_signing, auto_approve):
    """Chunked message signing produces a valid signature."""
    message = b"This message is split across multiple APDUs for chunked transfer."
    pubkey = get_pubkey(client, 0, ALG_SECP256K1)

    index_bytes = (0).to_bytes(4, "big")
    data = index_bytes + message
    chunk1, chunk2, chunk3 = data[:20], data[20:50], data[50:]

    client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_FIRST, ALG_SECP256K1, chunk1)
    client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_ADD, ALG_SECP256K1, chunk2)
    raw_sig, sw = client.send_apdu(
        CLA, INS_SIGN_MESSAGE, P1_LAST, ALG_SECP256K1, chunk3
    )
    assert sw == SW_OK

    assert verify_secp256k1_signature(pubkey, message, raw_sig)


def test_sign_message_rejects_32_bytes(client, enable_blind_signing, auto_approve):
    """32-byte messages are rejected to prevent signing a block hash."""
    index_bytes = (0).to_bytes(4, "big")
    hash_data = b"\xab" * 32

    _, sw = client.send_apdu(
        CLA, INS_SIGN_MESSAGE, P1_FIRST, ALG_SECP256K1, index_bytes + hash_data
    )
    assert sw == SW_OK

    _, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_LAST, ALG_SECP256K1, b"")
    assert sw == SW_INCORRECT_DATA


def test_sign_message_allows_31_and_33_bytes(
    client, enable_blind_signing, auto_approve
):
    """Messages of 31 or 33 bytes are allowed (only exactly 32 is rejected)."""
    pubkey = get_pubkey(client, 0, ALG_SECP256K1)

    for length in (31, 33):
        message = b"\xab" * length
        raw_sig = sign_message(client, 0, ALG_SECP256K1, message)
        assert len(raw_sig) == 64
        assert verify_secp256k1_signature(pubkey, message, raw_sig)
