"""Tests for SIGN_MESSAGE (INS 0x03): streaming protocol with FIRST/ADD/LAST."""

from conftest import (
    CLA,
    INS_SIGN_MESSAGE,
    SW_OK,
    SW_BAD_P1P2,
    SW_SDK_ERROR,
    P1_FIRST,
    P1_ADD,
    P1_LAST,
    ALG_SECP256K1,
    ALG_ED25519,
)


def test_sign_message_invalid_p1(client):
    index = (0).to_bytes(4, "big")
    _, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, 0x03, ALG_SECP256K1, index)
    assert sw in (SW_BAD_P1P2, SW_SDK_ERROR), f"Expected error, got 0x{sw:04X}"


def test_sign_message_add_without_first(client):
    _, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_ADD, ALG_SECP256K1, b"data")
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_sign_message_last_without_first(client):
    _, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_LAST, ALG_SECP256K1, b"")
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_sign_message_first_too_short(client):
    _, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_FIRST, ALG_SECP256K1, b"\x00")
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_sign_message_first_empty(client):
    _, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_FIRST, ALG_SECP256K1, b"")
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_sign_message_invalid_algorithm(client):
    index = (0).to_bytes(4, "big")
    _, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_FIRST, 0xFF, index)
    assert sw in (SW_BAD_P1P2, SW_SDK_ERROR), f"Expected error, got 0x{sw:04X}"


def test_sign_message_first_resets_session(client):
    index = (0).to_bytes(4, "big")
    data = index + b"hello"

    _, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_FIRST, ALG_SECP256K1, data)
    assert sw == SW_OK

    _, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_FIRST, ALG_SECP256K1, data)
    assert sw == SW_OK


def test_sign_message_short(client, auto_approve):
    index = (0).to_bytes(4, "big")
    data = index + b"Hello, Ledger!"

    response, sw = client.send_apdu(
        CLA, INS_SIGN_MESSAGE, P1_FIRST, ALG_SECP256K1, data
    )
    assert sw == SW_OK, f"FIRST failed: 0x{sw:04X}"

    response, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_LAST, ALG_SECP256K1, b"")
    assert sw == SW_OK, f"LAST failed: 0x{sw:04X}"
    assert len(response) == 64


def test_sign_message_chunked(client, auto_approve):
    index = (0).to_bytes(4, "big")
    msg = b"This message is split across multiple APDUs for chunked transfer."

    data = index + msg
    chunk1 = data[:20]
    chunk2 = data[20:50]
    chunk3 = data[50:]

    response, sw = client.send_apdu(
        CLA, INS_SIGN_MESSAGE, P1_FIRST, ALG_SECP256K1, chunk1
    )
    assert sw == SW_OK, f"FIRST failed: 0x{sw:04X}"

    response, sw = client.send_apdu(
        CLA, INS_SIGN_MESSAGE, P1_ADD, ALG_SECP256K1, chunk2
    )
    assert sw == SW_OK, f"ADD failed: 0x{sw:04X}"

    response, sw = client.send_apdu(
        CLA, INS_SIGN_MESSAGE, P1_LAST, ALG_SECP256K1, chunk3
    )
    assert sw == SW_OK, f"LAST failed: 0x{sw:04X}"
    assert len(response) == 64


def test_sign_message_ed25519(client, auto_approve):
    index = (0).to_bytes(4, "big")
    data = index + b"Ed25519 test"

    client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_FIRST, ALG_ED25519, data)
    response, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_LAST, ALG_ED25519, b"")
    assert sw == SW_OK, f"LAST failed: 0x{sw:04X}"
    assert len(response) == 64


def test_sign_message_deterministic(client, auto_approve):
    index = (0).to_bytes(4, "big")
    data = index + b"deterministic"

    client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_FIRST, ALG_ED25519, data)
    sig1, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_LAST, ALG_ED25519, b"")
    assert sw == SW_OK

    client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_FIRST, ALG_ED25519, data)
    sig2, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_LAST, ALG_ED25519, b"")
    assert sw == SW_OK

    assert sig1 == sig2


def test_sign_message_different_messages(client, auto_approve):
    index = (0).to_bytes(4, "big")

    client.send_apdu(
        CLA, INS_SIGN_MESSAGE, P1_FIRST, ALG_SECP256K1, index + b"message A"
    )
    sig_a, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_LAST, ALG_SECP256K1, b"")
    assert sw == SW_OK

    client.send_apdu(
        CLA, INS_SIGN_MESSAGE, P1_FIRST, ALG_SECP256K1, index + b"message B"
    )
    sig_b, sw = client.send_apdu(CLA, INS_SIGN_MESSAGE, P1_LAST, ALG_SECP256K1, b"")
    assert sw == SW_OK

    assert sig_a != sig_b
