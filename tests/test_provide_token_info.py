"""Tests for PROVIDE_TOKEN (INS 0x04): token metadata with DER-encoded signature verification."""

from __future__ import annotations

from conftest import CLA, INS_PROVIDE_TOKEN, SW_OK

TOKEN_ADDRESS_LEN = 33

# Pre-signed token payloads
SIGNED_KTA = bytes.fromhex(
    "3079302f0c034b544104210002ababababababababababababababababababababababababababababababab020108020253820446304402206b4af9b529ba6e3f4c1e57426bb63768522142363c4c6544c748b61959e2e78e02204b4431ab7fa1ed66ce02fffb7f94e87917707a299ce6fd041cca9f9b2b9a2f41"
)
SIGNED_USDT = bytes.fromhex(
    "307a30300c04555344540421000201010101010101010101010101010101010101010101010101010101010101020106020253820446304402203055b66c529de18c3af63ea06f0ef0de91bf637d4f40ac4f70231f674eb5df01022068cb217f742b8d20677eceb831829973baa1d0909336f32232de56073b19ae07"
)
SIGNED_BTC = bytes.fromhex(
    "307a302f0c0342544304210002020202020202020202020202020202020202020202020202020202020202020201080202538204473045022100868dbe2061354493bbd2a1ef4cfa7aea2c268d78c93963f42ea4e1211ad3f2b4022038348f0fe2096c0ecc6d7e0ef9e0a3f4bf8e9a6161bc1b9235894dacfd49e739"
)
SIGNED_1CHAR = bytes.fromhex(
    "3077302d0c01410421000203030303030303030303030303030303030303030303030303030303030303020106020253820446304402200b9dad9855d6540d23c0c0b0050e15cbf7dc03a4c1c35642e9672b39f7cf46c202203989b606892acb9f3dafa86b3912d3d13fa0aa330e7f533d8a34efdc70cf930b"
)
SIGNED_8CHAR = bytes.fromhex(
    "307e30340c0841424344454647480421000204040404040404040404040404040404040404040404040404040404040404020106020253820446304402203f98b610c45289e91052c6122c125fea25e4df0d5986990a88dbe5faf10953dd02202b1cc6a4566d47125011f0ee2241c7ef1caee5b79e9be3075351fd96ef65d485"
)


def _der_tag_len(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 0x80:
        return bytes([tag, length]) + content
    elif length < 0x100:
        return bytes([tag, 0x81, length]) + content
    else:
        return bytes([tag, 0x82, length >> 8, length & 0xFF]) + content


def _der_utf8string(s: bytes) -> bytes:
    return _der_tag_len(0x0C, s)


def _der_octet_string(data: bytes) -> bytes:
    return _der_tag_len(0x04, data)


def _der_integer(value: int) -> bytes:
    if value == 0:
        return bytes([0x02, 0x01, 0x00])
    result = []
    v = value
    while v > 0:
        result.insert(0, v & 0xFF)
        v >>= 8
    if result[0] & 0x80:
        result.insert(0, 0x00)
    return bytes([0x02, len(result)] + result)


def _build_invalid_token(
    symbol: bytes = b"TEST",
    token_address: bytes | None = None,
    signature: bytes | None = None,
):
    """Build a token payload with a fake signature (will be rejected)."""
    if token_address is None:
        token_address = bytes(TOKEN_ADDRESS_LEN)
    if signature is None:
        signature = bytes([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])
    token_data = _der_tag_len(
        0x30,
        (
            _der_utf8string(symbol)
            + _der_octet_string(token_address)
            + _der_integer(6)
            + _der_integer(21378)
        ),
    )
    return _der_tag_len(0x30, token_data + _der_octet_string(signature))


def test_provide_token_multiple(client):
    """Provide multiple tokens and verify all accepted."""
    for name, data in [("KTA", SIGNED_KTA), ("USDT", SIGNED_USDT), ("BTC", SIGNED_BTC)]:
        _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
        assert sw == SW_OK, f"Token {name} failed: 0x{sw:04X}"


def test_provide_token_symbol_lengths(client):
    """1-char and 8-char (max) symbols are accepted."""
    for data in [SIGNED_1CHAR, SIGNED_8CHAR]:
        _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
        assert sw == SW_OK, f"Failed: 0x{sw:04X}"


def test_provide_token_invalid_signature(client):
    data = _build_invalid_token(symbol=b"FAKE")
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
    assert sw != SW_OK


def test_provide_token_empty_data(client):
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, b"")
    assert sw != SW_OK


def test_provide_token_symbol_too_long(client):
    data = _build_invalid_token(symbol=b"TOOLONGSYM")
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
    assert sw != SW_OK


def test_provide_token_symbol_empty(client):
    data = _build_invalid_token(symbol=b"")
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
    assert sw != SW_OK


def test_provide_token_wrong_address_length(client):
    data = _build_invalid_token(token_address=bytes(20))
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
    assert sw != SW_OK
