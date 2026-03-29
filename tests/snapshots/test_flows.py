"""Snapshot tests for main application flows."""

CLA = 0xE0
INS_GET_PUBLIC_KEY = 0x01
INS_SIGN_MESSAGE = 0x03


def test_get_public_key_review(backend, scenario_navigator):
    """Snapshot: address review screen for GetPublicKey."""
    index = (0).to_bytes(4, "big")
    with backend.exchange_async(
        cla=CLA, ins=INS_GET_PUBLIC_KEY, p1=0x01, p2=0x00, data=index
    ):
        scenario_navigator.address_review_approve()
