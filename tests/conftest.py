"""
Pytest fixtures for Ledger Speculos functional tests.
Connects to Speculos instance via raw TCP socket.
"""
import os
import socket
import pytest


# APDU constants
CLA = 0xE0
INS_GET_VERSION = 0x01
SW_OK = 0x9000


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

    def send_apdu(self, cla: int, ins: int, p1: int, p2: int, data: bytes = b"") -> tuple[bytes, int]:
        """Send APDU and return (response_data, status_word)."""
        if data:
            apdu = bytes([cla, ins, p1, p2, len(data)]) + data
        else:
            apdu = bytes([cla, ins, p1, p2, 0])

        self.sock.send(len(apdu).to_bytes(4, "big") + apdu)

        resp_len = int.from_bytes(self.sock.recv(4), "big")
        response = self.sock.recv(resp_len)

        sw = int.from_bytes(response[-2:], "big")
        return response[:-2], sw


@pytest.fixture(scope="session")
def client():
    """Speculos client fixture."""
    host = os.environ.get("SPECULOS_HOST", "127.0.0.1")
    port = int(os.environ.get("SPECULOS_PORT", "9999"))
    c = SpeculosClient(host, port)
    c.connect()
    yield c
    c.disconnect()
