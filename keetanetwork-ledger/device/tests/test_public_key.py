"""
Tests for GET_PUBLIC_KEY command.
"""
import pytest


def test_get_public_key_secp256k1(speculos_client, keeta_apdu, bip44_path):
    """GET_PUBLIC_KEY with secp256k1 should return valid EC pubkey."""
    path_data = bip44_path(coin_type=12345, account=0, change=0, index=0)

    data, sw = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256K1,
        p2=0x00,  # No display
        data=path_data,
    )

    assert sw == keeta_apdu.SW_OK, f"Expected SW_OK, got 0x{sw:04X}"

    # Response format: [pubkey_len (1 byte)] [pubkey (33 or 65 bytes)]
    assert len(data) >= 2, f"Response too short: {len(data)} bytes"

    pubkey_len = data[0]
    # Accept either compressed (33) or uncompressed (65) format
    assert pubkey_len in (33, 65), f"Expected 33 or 65-byte pubkey, got {pubkey_len}"

    pubkey = data[1:1+pubkey_len]

    if pubkey_len == 33:
        # Compressed pubkey should start with 0x02 or 0x03
        assert pubkey[0] in (0x02, 0x03), f"Invalid compressed pubkey prefix: 0x{pubkey[0]:02X}"
    else:
        # Uncompressed pubkey should start with 0x04
        assert pubkey[0] == 0x04, f"Invalid uncompressed pubkey prefix: 0x{pubkey[0]:02X}"

    print(f"secp256k1 public key ({pubkey_len} bytes): {pubkey.hex()}")


def test_get_public_key_secp256k1_different_paths(speculos_client, keeta_apdu, bip44_path):
    """Different derivation paths should produce different public keys."""
    pubkeys = []

    for index in range(3):
        path_data = bip44_path(coin_type=12345, account=0, change=0, index=index)
        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_SECP256K1,
            p2=0x00,
            data=path_data,
        )
        assert sw == keeta_apdu.SW_OK
        pubkey_len = data[0]
        pubkeys.append(data[1:1+pubkey_len])

    # All pubkeys should be different
    assert pubkeys[0] != pubkeys[1], "Path index 0 and 1 produced same pubkey"
    assert pubkeys[1] != pubkeys[2], "Path index 1 and 2 produced same pubkey"
    assert pubkeys[0] != pubkeys[2], "Path index 0 and 2 produced same pubkey"


def test_get_public_key_same_path_deterministic(speculos_client, keeta_apdu, bip44_path):
    """Same path should always produce the same public key."""
    path_data = bip44_path(coin_type=12345, account=0, change=0, index=42)

    # Request twice
    data1, sw1 = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256K1,
        p2=0x00,
        data=path_data,
    )

    data2, sw2 = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256K1,
        p2=0x00,
        data=path_data,
    )

    assert sw1 == keeta_apdu.SW_OK
    assert sw2 == keeta_apdu.SW_OK
    assert data1 == data2, "Same path produced different pubkeys"


def test_get_public_key_invalid_path_length(speculos_client, keeta_apdu):
    """Invalid path length should be rejected."""
    # Path with only 4 components (should be 5)
    invalid_path = bytes([4, 0x80, 0x00, 0x00, 0x2C, 0x80, 0x00, 0x00, 0x00,
                          0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])

    data, sw = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256K1,
        p2=0x00,
        data=invalid_path,
    )

    # Should return error (bad length or bad data)
    assert sw != keeta_apdu.SW_OK, f"Invalid path should be rejected, got SW_OK"


def test_get_public_key_empty_data(speculos_client, keeta_apdu):
    """Empty data should be rejected."""
    data, sw = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256K1,
        p2=0x00,
        data=b"",
    )

    assert sw != keeta_apdu.SW_OK, f"Empty data should be rejected"


# Ed25519 tests
# Note: Algorithm is read from data[21], not from P1 parameter
def test_get_public_key_ed25519(speculos_client, keeta_apdu, bip44_path):
    """GET_PUBLIC_KEY with Ed25519 should return 32-byte pubkey."""
    path_data = bip44_path(coin_type=12345, account=0, change=0, index=0)
    # Append algorithm byte - app reads from data[21], not P1
    path_with_algo = path_data + bytes([keeta_apdu.ALG_ED25519])

    data, sw = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_ED25519,
        p2=0x00,
        data=path_with_algo,
    )

    assert sw == keeta_apdu.SW_OK, f"Expected SW_OK, got 0x{sw:04X}"

    # Response format: [pubkey_len (1 byte)] [pubkey (32 bytes)] [address_len] [address]
    assert len(data) >= 33, f"Response too short: {len(data)} bytes"

    pubkey_len = data[0]
    assert pubkey_len == 32, f"Ed25519 pubkey should be 32 bytes, got {pubkey_len}"

    pubkey = data[1:33]
    print(f"Ed25519 public key (32 bytes): {pubkey.hex()}")


def test_get_public_key_ed25519_different_paths(speculos_client, keeta_apdu, bip44_path):
    """Different derivation paths should produce different Ed25519 public keys."""
    pubkeys = []

    for index in range(3):
        path_data = bip44_path(coin_type=12345, account=0, change=0, index=index)
        path_with_algo = path_data + bytes([keeta_apdu.ALG_ED25519])
        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_ED25519,
            p2=0x00,
            data=path_with_algo,
        )
        assert sw == keeta_apdu.SW_OK, f"Path index {index} failed: 0x{sw:04X}"
        pubkey_len = data[0]
        assert pubkey_len == 32, f"Ed25519 pubkey should be 32 bytes, got {pubkey_len}"
        pubkeys.append(data[1:33])

    # All pubkeys should be different
    assert pubkeys[0] != pubkeys[1], "Ed25519 path index 0 and 1 produced same pubkey"
    assert pubkeys[1] != pubkeys[2], "Ed25519 path index 1 and 2 produced same pubkey"
    assert pubkeys[0] != pubkeys[2], "Ed25519 path index 0 and 2 produced same pubkey"


def test_get_public_key_ed25519_deterministic(speculos_client, keeta_apdu, bip44_path):
    """Same path should always produce the same Ed25519 public key."""
    path_data = bip44_path(coin_type=12345, account=0, change=0, index=42)
    path_with_algo = path_data + bytes([keeta_apdu.ALG_ED25519])

    # Request twice
    data1, sw1 = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_ED25519,
        p2=0x00,
        data=path_with_algo,
    )

    data2, sw2 = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_ED25519,
        p2=0x00,
        data=path_with_algo,
    )

    assert sw1 == keeta_apdu.SW_OK
    assert sw2 == keeta_apdu.SW_OK
    assert data1 == data2, "Same Ed25519 path produced different pubkeys"


# Secp256r1 tests
def test_get_public_key_secp256r1(speculos_client, keeta_apdu, bip44_path):
    """GET_PUBLIC_KEY with secp256r1 should return 33-byte compressed pubkey."""
    path_data = bip44_path(coin_type=12345, account=0, change=0, index=0)

    data, sw = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256R1,
        p2=0x00,
        data=path_data,
    )

    assert sw == keeta_apdu.SW_OK, f"Expected SW_OK, got 0x{sw:04X}"

    # Response format: [pubkey_len (1 byte)] [pubkey (33 or 65 bytes)] [address_len] [address]
    assert len(data) >= 34, f"Response too short: {len(data)} bytes"

    pubkey_len = data[0]
    # Accept either compressed (33) or uncompressed (65) format
    assert pubkey_len in (33, 65), f"Expected 33 or 65-byte pubkey, got {pubkey_len}"

    pubkey = data[1:1+pubkey_len]

    if pubkey_len == 33:
        # Compressed pubkey should start with 0x02 or 0x03
        assert pubkey[0] in (0x02, 0x03), f"Invalid compressed pubkey prefix: 0x{pubkey[0]:02X}"
    else:
        # Uncompressed pubkey should start with 0x04
        assert pubkey[0] == 0x04, f"Invalid uncompressed pubkey prefix: 0x{pubkey[0]:02X}"

    print(f"secp256r1 public key ({pubkey_len} bytes): {pubkey.hex()}")


def test_get_public_key_secp256r1_different_paths(speculos_client, keeta_apdu, bip44_path):
    """Different derivation paths should produce different secp256r1 public keys."""
    pubkeys = []

    for index in range(3):
        path_data = bip44_path(coin_type=12345, account=0, change=0, index=index)
        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_SECP256R1,
            p2=0x00,
            data=path_data,
        )
        assert sw == keeta_apdu.SW_OK, f"Path index {index} failed: 0x{sw:04X}"
        pubkey_len = data[0]
        pubkeys.append(data[1:1+pubkey_len])

    # All pubkeys should be different
    assert pubkeys[0] != pubkeys[1], "secp256r1 path index 0 and 1 produced same pubkey"
    assert pubkeys[1] != pubkeys[2], "secp256r1 path index 1 and 2 produced same pubkey"
    assert pubkeys[0] != pubkeys[2], "secp256r1 path index 0 and 2 produced same pubkey"


def test_get_public_key_secp256r1_deterministic(speculos_client, keeta_apdu, bip44_path):
    """Same path should always produce the same secp256r1 public key."""
    path_data = bip44_path(coin_type=12345, account=0, change=0, index=42)

    # Request twice
    data1, sw1 = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256R1,
        p2=0x00,
        data=path_data,
    )

    data2, sw2 = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256R1,
        p2=0x00,
        data=path_data,
    )

    assert sw1 == keeta_apdu.SW_OK
    assert sw2 == keeta_apdu.SW_OK
    assert data1 == data2, "Same secp256r1 path produced different pubkeys"


# ============================================================================
# APDU Response Format Tests
# ============================================================================

class TestAPDUResponseFormat:
    """Tests for APDU response format: pubkey_len || pubkey || address_len || address"""

    def test_response_format_secp256k1(self, speculos_client, keeta_apdu, bip44_path):
        """Verify GET_PUBLIC_KEY secp256k1 response format."""
        path_data = bip44_path(coin_type=12345, account=0, change=0, index=0)

        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_SECP256K1,
            p2=0x00,
            data=path_data,
        )

        assert sw == keeta_apdu.SW_OK

        # Parse response: pubkey_len || pubkey || address_len || address
        offset = 0

        # 1. pubkey_len (1 byte)
        pubkey_len = data[offset]
        offset += 1
        assert pubkey_len in (33, 65), f"Invalid pubkey_len: {pubkey_len}"

        # 2. pubkey (pubkey_len bytes)
        pubkey = data[offset:offset + pubkey_len]
        offset += pubkey_len
        assert len(pubkey) == pubkey_len

        # 3. address_len (1 byte)
        assert offset < len(data), "Response missing address_len"
        address_len = data[offset]
        offset += 1
        assert address_len == 64, f"Expected address_len=64, got {address_len}"

        # 4. address (address_len bytes)
        assert offset + address_len <= len(data), "Response missing address"
        address = data[offset:offset + address_len]
        assert len(address) == address_len

        # Verify address starts with "keeta_"
        assert address[:6] == b"keeta_", f"Address should start with 'keeta_', got {address[:6]}"

        # Total length should be: 1 + pubkey_len + 1 + 64
        expected_len = 1 + pubkey_len + 1 + 64
        assert len(data) == expected_len, f"Expected {expected_len} bytes, got {len(data)}"

        print(f"secp256k1 response format: OK")
        print(f"  pubkey ({pubkey_len} bytes): {pubkey.hex()}")
        print(f"  address ({address_len} bytes): {address.decode('ascii', errors='replace')}")

    def test_response_format_ed25519(self, speculos_client, keeta_apdu, bip44_path):
        """Verify GET_PUBLIC_KEY Ed25519 response format."""
        path_data = bip44_path(coin_type=12345, account=0, change=0, index=0)
        # Algorithm byte must be in data[21]
        path_with_algo = path_data + bytes([keeta_apdu.ALG_ED25519])

        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_ED25519,
            p2=0x00,
            data=path_with_algo,
        )

        assert sw == keeta_apdu.SW_OK

        # Parse response
        offset = 0

        # 1. pubkey_len (1 byte) - Ed25519 is always 32 bytes
        pubkey_len = data[offset]
        offset += 1
        assert pubkey_len == 32, f"Ed25519 pubkey_len should be 32, got {pubkey_len}"

        # 2. pubkey (32 bytes)
        pubkey = data[offset:offset + pubkey_len]
        offset += pubkey_len

        # 3. address_len (1 byte)
        assert offset < len(data), "Response missing address_len"
        address_len = data[offset]
        offset += 1
        assert address_len == 64, f"Expected address_len=64, got {address_len}"

        # 4. address (64 bytes)
        address = data[offset:offset + address_len]
        assert address[:6] == b"keeta_"

        # Total: 1 + 32 + 1 + 64 = 98 bytes
        assert len(data) == 98, f"Expected 98 bytes, got {len(data)}"

        print(f"Ed25519 response format: OK")
        print(f"  pubkey (32 bytes): {pubkey.hex()}")
        print(f"  address (64 bytes): {address.decode('ascii', errors='replace')}")

    def test_response_format_secp256r1(self, speculos_client, keeta_apdu, bip44_path):
        """Verify GET_PUBLIC_KEY secp256r1 response format."""
        path_data = bip44_path(coin_type=12345, account=0, change=0, index=0)

        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_SECP256R1,
            p2=0x00,
            data=path_data,
        )

        assert sw == keeta_apdu.SW_OK

        # Parse response
        offset = 0

        # 1. pubkey_len (1 byte)
        pubkey_len = data[offset]
        offset += 1
        assert pubkey_len in (33, 65), f"Invalid pubkey_len: {pubkey_len}"

        # 2. pubkey
        pubkey = data[offset:offset + pubkey_len]
        offset += pubkey_len

        # 3. address_len (1 byte)
        address_len = data[offset]
        offset += 1
        assert address_len == 64

        # 4. address
        address = data[offset:offset + address_len]
        assert address[:6] == b"keeta_"

        # Total: 1 + pubkey_len + 1 + 64
        expected_len = 1 + pubkey_len + 1 + 64
        assert len(data) == expected_len

        print(f"secp256r1 response format: OK")
        print(f"  pubkey ({pubkey_len} bytes): {pubkey.hex()}")
        print(f"  address (64 bytes): {address.decode('ascii', errors='replace')}")

    def test_address_hex_encoding(self, speculos_client, keeta_apdu, bip44_path):
        """Verify address contains hex-encoded pubkey after prefix."""
        path_data = bip44_path(coin_type=12345, account=0, change=0, index=0)

        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_SECP256K1,
            p2=0x00,
            data=path_data,
        )

        assert sw == keeta_apdu.SW_OK

        pubkey_len = data[0]
        pubkey = data[1:1 + pubkey_len]
        address_len = data[1 + pubkey_len]
        address = data[2 + pubkey_len:2 + pubkey_len + address_len]

        # Address format: keeta_ + hex(pubkey[:29])
        # Verify hex encoding matches pubkey
        prefix = address[:6]
        hex_part = address[6:]

        assert prefix == b"keeta_"

        # Decode hex and compare with first 29 bytes of pubkey
        try:
            decoded = bytes.fromhex(hex_part.decode('ascii'))
            assert decoded == pubkey[:29], "Address hex doesn't match pubkey prefix"
            print(f"Address hex encoding verified: {hex_part.decode('ascii')}")
        except ValueError as e:
            pytest.fail(f"Invalid hex in address: {e}")


# ============================================================================
# Path Parsing Edge Case Tests (Integration)
# ============================================================================

class TestPathParsingIntegration:
    """Integration tests for path parsing edge cases."""

    def test_truncated_path_rejected(self, speculos_client, keeta_apdu):
        """Truncated path data should be rejected."""
        # Only 10 bytes when 21 required
        truncated = bytes([5, 0x80, 0x00, 0x00, 0x2C, 0x80, 0x00, 0x30, 0x39, 0x80])

        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_SECP256K1,
            p2=0x00,
            data=truncated,
        )

        # Should return an error (not SW_OK)
        assert sw != keeta_apdu.SW_OK, f"Truncated path should be rejected, got SW_OK"

    def test_path_length_zero_rejected(self, speculos_client, keeta_apdu):
        """Path length of 0 should be rejected."""
        # Path length = 0
        invalid = bytes([0] + [0] * 20)

        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_SECP256K1,
            p2=0x00,
            data=invalid,
        )

        # Should return an error (not SW_OK)
        assert sw != keeta_apdu.SW_OK, f"Path length 0 should be rejected, got SW_OK"

    def test_path_length_six_rejected(self, speculos_client, keeta_apdu):
        """Path length of 6 (more than 5) should be rejected."""
        # Path length = 6
        invalid = bytes([6] + [0x80, 0x00, 0x00, 0x2C] * 5 + [0x00, 0x00, 0x00, 0x00])

        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_SECP256K1,
            p2=0x00,
            data=invalid[:21],  # Still only send 21 bytes
        )

        # Should return an error (not SW_OK)
        assert sw != keeta_apdu.SW_OK, f"Path length 6 should be rejected, got SW_OK"

    def test_algorithm_byte_secp256k1_explicit(self, speculos_client, keeta_apdu, bip44_path):
        """Explicit algorithm byte 0x00 should select secp256k1."""
        path_data = bip44_path(coin_type=12345, account=0, change=0, index=0)
        # Append algorithm byte explicitly (app reads from data[21])
        path_with_algo = path_data + bytes([keeta_apdu.ALG_SECP256K1])

        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_SECP256K1,
            p2=0x00,
            data=path_with_algo,
        )

        assert sw == keeta_apdu.SW_OK
        pubkey_len = data[0]
        # secp256k1 returns 33 or 65 bytes
        assert pubkey_len in (33, 65)

    def test_algorithm_byte_ed25519_explicit(self, speculos_client, keeta_apdu, bip44_path):
        """Explicit algorithm byte 0x01 should select Ed25519."""
        path_data = bip44_path(coin_type=12345, account=0, change=0, index=0)
        path_with_algo = path_data + bytes([keeta_apdu.ALG_ED25519])

        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_ED25519,
            p2=0x00,
            data=path_with_algo,
        )

        assert sw == keeta_apdu.SW_OK
        pubkey_len = data[0]
        # Ed25519 returns 32 bytes
        assert pubkey_len == 32

    def test_algorithm_byte_secp256r1_explicit(self, speculos_client, keeta_apdu, bip44_path):
        """Explicit algorithm byte 0x02 should select secp256r1."""
        path_data = bip44_path(coin_type=12345, account=0, change=0, index=0)
        path_with_algo = path_data + bytes([keeta_apdu.ALG_SECP256R1])

        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_SECP256R1,
            p2=0x00,
            data=path_with_algo,
        )

        assert sw == keeta_apdu.SW_OK
        pubkey_len = data[0]
        # secp256r1 returns 33 or 65 bytes
        assert pubkey_len in (33, 65)

    def test_invalid_algorithm_rejected(self, speculos_client, keeta_apdu, bip44_path):
        """Invalid algorithm value should be rejected."""
        path_data = bip44_path(coin_type=12345, account=0, change=0, index=0)
        path_with_algo = path_data + bytes([0xFF])  # Invalid algorithm

        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=0xFF,  # Invalid
            p2=0x00,
            data=path_with_algo,
        )

        # Should return error (bad data or unknown error)
        assert sw != keeta_apdu.SW_OK, f"Invalid algorithm should be rejected"
