"""Tests for SIGN_BLOCK (INS 0x02): streaming protocol with FIRST/ADD/LAST."""

from conftest import (
    CLA,
    INS_SIGN_BLOCK,
    SW_OK,
    SW_BAD_P1P2,
    SW_SDK_ERROR,
    P1_FIRST,
    P1_ADD,
    P1_LAST,
    ALG_SECP256K1,
    ALG_ED25519,
    ALG_SECP256R1,
)

# V1 block with a single SetRep operation (212 bytes)
SET_REP_BLOCK = bytes.fromhex(
    "3081d2020100020253820500181332303236303131363139343334372e373430"
    "5a04220002b6164ed249d17be9e805a342669b3888883b4f2b7e758612804dbf"
    "be6653eb3d05000420614a2f8d130983c1811e8e88482f915e0455cdbb0f2c67"
    "e8eb5f13f10f2ffcb23028a126302404220003565af39d790ef8c12d48831ec5"
    "b3f78aa26b88cb200902d895017d7022e527d504407fb9b96926e341bd4ed778"
    "df4e836f9797bd6840451b1308649b90121e665d6e22cec3c0fed918652389cc"
    "fc9a0726333e31ad9de91ee94d0cb93dd0ff6510c8"
)


def test_sign_block_invalid_p1(client):
    index = (0).to_bytes(4, "big")
    _, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, 0x03, ALG_SECP256K1, index)
    assert sw in (SW_BAD_P1P2, SW_SDK_ERROR), f"Expected error, got 0x{sw:04X}"


def test_sign_block_add_without_first(client):
    _, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_ADD, ALG_SECP256K1, b"\x00")
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_sign_block_last_without_first(client):
    _, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_LAST, ALG_SECP256K1, b"")
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_sign_block_first_too_short(client):
    _, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, ALG_SECP256K1, b"\x00\x00")
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_sign_block_first_empty(client):
    _, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, ALG_SECP256K1, b"")
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_sign_block_invalid_algorithm(client):
    index = (0).to_bytes(4, "big")
    _, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, 0xFF, index)
    assert sw in (SW_BAD_P1P2, SW_SDK_ERROR), f"Expected error, got 0x{sw:04X}"


def test_sign_block_first_resets_session(client):
    index = (0).to_bytes(4, "big")
    data = index + SET_REP_BLOCK[:50]

    _, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, ALG_SECP256K1, data)
    assert sw == SW_OK

    _, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, ALG_SECP256K1, data)
    assert sw == SW_OK


def test_sign_block_v1_single_chunk(client, auto_approve):
    index = (0).to_bytes(4, "big")
    data = index + SET_REP_BLOCK

    response, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, ALG_SECP256K1, data)
    assert sw == SW_OK, f"FIRST failed: 0x{sw:04X}"

    response, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_LAST, ALG_SECP256K1, b"")
    assert sw == SW_OK, f"LAST failed: 0x{sw:04X}"
    assert len(response) == 64


def test_sign_block_chunked(client, auto_approve):
    index = (0).to_bytes(4, "big")
    full_data = index + SET_REP_BLOCK

    chunk1 = full_data[:80]
    chunk2 = full_data[80:160]
    chunk3 = full_data[160:]

    response, sw = client.send_apdu(
        CLA, INS_SIGN_BLOCK, P1_FIRST, ALG_SECP256K1, chunk1
    )
    assert sw == SW_OK, f"FIRST failed: 0x{sw:04X}"

    response, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_ADD, ALG_SECP256K1, chunk2)
    assert sw == SW_OK, f"ADD failed: 0x{sw:04X}"

    response, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_LAST, ALG_SECP256K1, chunk3)
    assert sw == SW_OK, f"LAST failed: 0x{sw:04X}"
    assert len(response) == 64


def test_sign_block_ed25519(client, auto_approve):
    index = (0).to_bytes(4, "big")
    data = index + SET_REP_BLOCK

    client.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, ALG_ED25519, data)
    response, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_LAST, ALG_ED25519, b"")
    assert sw == SW_OK, f"LAST failed: 0x{sw:04X}"
    assert len(response) == 64


def test_sign_block_secp256r1(client, auto_approve):
    index = (0).to_bytes(4, "big")
    data = index + SET_REP_BLOCK

    client.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, ALG_SECP256R1, data)
    response, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_LAST, ALG_SECP256R1, b"")
    assert sw == SW_OK, f"LAST failed: 0x{sw:04X}"
    assert len(response) == 64


def test_sign_block_deterministic(client, auto_approve):
    index = (0).to_bytes(4, "big")
    data = index + SET_REP_BLOCK

    client.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, ALG_ED25519, data)
    sig1, sw1 = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_LAST, ALG_ED25519, b"")
    assert sw1 == SW_OK

    client.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, ALG_ED25519, data)
    sig2, sw2 = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_LAST, ALG_ED25519, b"")
    assert sw2 == SW_OK

    assert sig1 == sig2


def test_sign_block_different_index(client, auto_approve):
    data0 = (0).to_bytes(4, "big") + SET_REP_BLOCK
    data1 = (1).to_bytes(4, "big") + SET_REP_BLOCK

    client.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, ALG_SECP256K1, data0)
    sig0, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_LAST, ALG_SECP256K1, b"")
    assert sw == SW_OK

    client.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, ALG_SECP256K1, data1)
    sig1, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_LAST, ALG_SECP256K1, b"")
    assert sw == SW_OK

    assert sig0 != sig1
