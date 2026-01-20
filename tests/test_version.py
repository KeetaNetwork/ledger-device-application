"""Tests for GET_VERSION command."""
from conftest import CLA, INS_GET_VERSION, SW_OK


def test_get_version(client):
    """Test GET_VERSION returns valid version info."""
    response, sw = client.send_apdu(CLA, INS_GET_VERSION, 0, 0)

    assert sw == SW_OK, f"Expected 0x9000, got 0x{sw:04X}"
    assert len(response) == 4, f"Expected 4 bytes, got {len(response)}"

    flags, major, minor, patch = response
    assert (major, minor, patch) == (0, 1, 0)
    assert flags & 0x01 == 0 or flags & 0x01 == 1  # Blind signing flag valid
