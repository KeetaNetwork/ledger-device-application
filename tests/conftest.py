"""
Pytest fixtures for Ledger Speculos functional tests.
Connects to Speculos instance via raw TCP socket.
"""
import os
import socket
import pytest


# APDU constants (per FINAL_COMMANDS.md)
CLA = 0xE0
INS_GET_VERSION = 0x00
INS_GET_PUBLIC_KEY = 0x01
# INS_SIGN_BLOCK = 0x02
# INS_SIGN_MESSAGE = 0x03
SW_OK = 0x9000
SW_BAD_P1P2 = 0x6B00
SW_SDK_ERROR = 0x6E02  # SDK-specific error for invalid parameters


class SpeculosClient:
    """Simple APDU client using raw TCP socket."""

    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.sock = None

    def connect(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((self.host, self.port))

    def disconnect(self):
        if self.sock:
            self.sock.close()
            self.sock = None

    def _recv_exact(self, n: int) -> bytes:
        """Receive exactly n bytes from socket."""
        data = b""
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                raise ConnectionError("Socket closed")
            data += chunk
        return data

    def send_apdu(self, cla: int, ins: int, p1: int, p2: int, data: bytes = b"") -> tuple[bytes, int]:
        """Send APDU and return (response_data, status_word)."""
        if data:
            apdu = bytes([cla, ins, p1, p2, len(data)]) + data
        else:
            apdu = bytes([cla, ins, p1, p2, 0])

        self.sock.sendall(len(apdu).to_bytes(4, "big") + apdu)

        # Read length prefix (data length only, SW not included in length)
        resp_len = int.from_bytes(self._recv_exact(4), "big")

        # Read response data
        response = self._recv_exact(resp_len)

        # Read SW separately (2 bytes after data)
        sw = int.from_bytes(self._recv_exact(2), "big")
        return response, sw


@pytest.fixture(scope="session")
def client():
    """Speculos client fixture."""
    host = os.environ.get("SPECULOS_HOST", "127.0.0.1")
    port = int(os.environ.get("SPECULOS_PORT", "9999"))
    c = SpeculosClient(host, port)
    c.connect()
    yield c
    c.disconnect()
