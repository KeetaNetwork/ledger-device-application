"""
Tests for GET_VERSION command.
"""
import pytest


def test_get_version_returns_ok(speculos_client, keeta_apdu):
    """GET_VERSION should return SW_OK and version info."""
    data, sw = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_VERSION,
        p1=0x00,
        p2=0x00,
    )

    assert sw == keeta_apdu.SW_OK, f"Expected SW_OK (0x9000), got 0x{sw:04X}"
    # Version should be at least 3 bytes (major, minor, patch)
    assert len(data) >= 3, f"Version data too short: {len(data)} bytes"

    major, minor, patch = data[0], data[1], data[2]
    print(f"App version: {major}.{minor}.{patch}")


def test_get_version_ignores_p1_p2(speculos_client, keeta_apdu):
    """GET_VERSION should work regardless of P1/P2 values."""
    # Test with various P1/P2 values
    for p1, p2 in [(0x00, 0x00), (0xFF, 0xFF), (0x01, 0x02)]:
        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_VERSION,
            p1=p1,
            p2=p2,
        )
        assert sw == keeta_apdu.SW_OK, f"P1=0x{p1:02X}, P2=0x{p2:02X}: got SW 0x{sw:04X}"


def test_bad_cla_rejected(speculos_client, keeta_apdu):
    """Wrong CLA byte should be rejected."""
    data, sw = speculos_client.send_apdu(
        cla=0x00,  # Wrong CLA
        ins=keeta_apdu.INS_GET_VERSION,
        p1=0x00,
        p2=0x00,
    )

    assert sw == keeta_apdu.SW_BAD_CLA, f"Expected SW_BAD_CLA (0x6E00), got 0x{sw:04X}"


def test_bad_ins_rejected(speculos_client, keeta_apdu):
    """Unknown instruction should be rejected."""
    data, sw = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=0xFF,  # Unknown instruction
        p1=0x00,
        p2=0x00,
    )

    # Ledger SDK returns 0x6E01 (INS not supported) for unknown instructions
    # Different from ISO 7816 0x6D00 (INS not supported)
    error_codes = [keeta_apdu.SW_BAD_INS, 0x6E01]
    assert sw in error_codes, f"Expected error code, got 0x{sw:04X}"
    assert sw != keeta_apdu.SW_OK, "Unknown INS should not succeed"
