"""Tests for GET_PUBLIC_KEY (INS 0x01): verify actual key and address content."""

import pytest
from conftest import CLA, SW_OK, SW_BAD_P1P2, SW_SDK_ERROR, INS_GET_PUBLIC_KEY

ALG_SECP256K1 = 0x00
ALG_ED25519 = 0x01
ALG_SECP256R1 = 0x06


def parse_pubkey_response(response):
    """Parse GET_PUBLIC_KEY response into (pubkey, address_str)."""
    pubkey_len = response[0]
    pubkey = response[1 : 1 + pubkey_len]
    address_len = response[1 + pubkey_len]
    address = response[2 + pubkey_len : 2 + pubkey_len + address_len]
    return pubkey, address.decode("utf-8")


@pytest.mark.parametrize(
    "algorithm,expected_len,has_prefix",
    [
        (ALG_SECP256K1, 33, True),
        (ALG_ED25519, 32, False),
        (ALG_SECP256R1, 33, True),
    ],
)
def test_get_public_key(client, algorithm, expected_len, has_prefix):
    index = (0).to_bytes(4, "big")
    response, sw = client.send_apdu(CLA, INS_GET_PUBLIC_KEY, 0x00, algorithm, index)
    assert sw == SW_OK, f"Expected 0x9000, got 0x{sw:04X}"

    pubkey, address_str = parse_pubkey_response(response)

    assert len(pubkey) == expected_len
    if has_prefix:
        assert pubkey[0] in (0x02, 0x03), f"Invalid prefix: 0x{pubkey[0]:02X}"

    assert address_str.startswith("keeta_")
    valid_chars = set("abcdefghijklmnopqrstuvwxyz234567")
    assert all(c in valid_chars for c in address_str[6:])


def test_deterministic_pubkey_bytes(client):
    """Same index + algorithm returns identical pubkey and address bytes."""
    index = (0).to_bytes(4, "big")
    r1, _ = client.send_apdu(CLA, INS_GET_PUBLIC_KEY, 0x00, ALG_SECP256K1, index)
    r2, _ = client.send_apdu(CLA, INS_GET_PUBLIC_KEY, 0x00, ALG_SECP256K1, index)

    pk1, addr1 = parse_pubkey_response(r1)
    pk2, addr2 = parse_pubkey_response(r2)

    assert pk1 == pk2, "Public key must be deterministic"
    assert addr1 == addr2, "Address must be deterministic"


def test_different_index_different_pubkey(client):
    """Different indices produce different public keys."""
    r0, _ = client.send_apdu(
        CLA, INS_GET_PUBLIC_KEY, 0x00, ALG_SECP256K1, (0).to_bytes(4, "big")
    )
    r1, _ = client.send_apdu(
        CLA, INS_GET_PUBLIC_KEY, 0x00, ALG_SECP256K1, (1).to_bytes(4, "big")
    )

    pk0, _ = parse_pubkey_response(r0)
    pk1, _ = parse_pubkey_response(r1)
    assert pk0 != pk1


def test_secp256k1_pubkey_on_curve(client):
    """Verify the returned secp256k1 public key is a valid curve point."""
    from coincurve import PublicKey

    index = (0).to_bytes(4, "big")
    response, sw = client.send_apdu(CLA, INS_GET_PUBLIC_KEY, 0x00, ALG_SECP256K1, index)
    assert sw == SW_OK

    pubkey, _ = parse_pubkey_response(response)
    # coincurve will raise ValueError if the key is not on the curve
    pk = PublicKey(pubkey)
    assert pk.format(compressed=True) == pubkey


def test_invalid_algorithm(client):
    index = (0).to_bytes(4, "big")
    _, sw = client.send_apdu(CLA, INS_GET_PUBLIC_KEY, 0x00, 0xFF, index)
    assert sw in (SW_BAD_P1P2, SW_SDK_ERROR)
