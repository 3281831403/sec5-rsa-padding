"""Public contract tests for RSA padding decoding."""

from __future__ import annotations

import hashlib

import pytest

from rsapad import batch_unpad, check_oaep, check_pkcs1, parse_oaep, parse_pkcs1

PK_MSG = bytes.fromhex("007273612d6b6579")
PK_BLOCK = b"\x00\x02" + b"\x11" * 117 + b"\x00" + PK_MSG
PK_SHORT_PS = bytes.fromhex("0002111111110064")
OA_ALPHA = bytes.fromhex(
    "004a64f55111163450372fc4fa11982e7ae3ba74090c3570b750049a344e33354a7a"
    "bf8a79ac81e7046faa7af459f8abaa5ad49a216e2da447d3ab3fe994c0fb094f613c"
    "07562790dcf6c9e53b1a92ba1d60a8b78fe5539f0f36c23d7a8d1e2f4313f029200c"
    "a6d7b9ff665cb1b57745a110500303dcd8ce770fffee41da5c28"
)
OA_BETA = bytes.fromhex(
    "00106cc00b01f86bed6eb90b224aa15aba6a44aa78dc20119995035e3421bd302b48"
    "8268f00156a00a750bf7b5cd0f4a6a3729ed43ee8a5198f242225c73ac9eaefb6443"
    "3d36375a902a4084df9ccecfaef1374d66f89442df321f6fe3d868033432385976a3"
    "cd826a4bbd84f57b5cb599e25bd4bcd9878eb05c17cd61e3d2bd"
)
OA_EMPTY = bytes.fromhex(
    "008d99340dd0821ae600e58af3bff4e630ed09641712f2f9dffecdf286d07d8aae3c"
    "155e5c8772c641ac61e768a6744d635487927a5be5633d80d1020f398a58df312833"
    "9138353811ac5f82f4a2a963de8839ea8f75e73ba6b2391de2fbb1bd115b8bb884e6"
    "2a1ed043b7c2ca7983fc66e77be93ff1d67aff7a3d2f36d82921"
)
OA_NO_DELIM = bytes.fromhex(
    "00410c9287d034397be20854442e5baf5600ab3b03445fb14b6a325b4240fb37303c"
    "155e5c8772c641ac61e768a6744d635487927a5be5633d80d1020f398a58df312833"
    "9138353811ac5f82f4a2a963de8839ea8f75e73ba6b2391de2fbb1bd115b8bb884e6"
    "2a1ed043b7c2ca7983fc66e77be93e94bb0a8b03104357ba3637"
)
OA_SHORT = bytes.fromhex(
    "008d99340dd0821ae600e58af3bff4e630ed09641712f2f9dffecdf286d07d8aae3c"
    "155e5c8772c6"
)


def test_pkcs1_message_is_returned_verbatim() -> None:
    assert parse_pkcs1(PK_BLOCK) == PK_MSG
    assert check_pkcs1(PK_BLOCK, 128) is True


def test_pkcs1_padding_string_shorter_than_eight_is_rejected() -> None:
    assert check_pkcs1(PK_SHORT_PS, len(PK_SHORT_PS)) is False


def test_oaep_block_with_label_is_accepted() -> None:
    assert check_oaep(OA_ALPHA, 128, b"alpha") is True
    assert parse_oaep(OA_ALPHA, hashlib.sha256(b"alpha").digest()) == b"alpha-payload"


def test_padding_errors_share_one_message() -> None:
    with pytest.raises(ValueError) as short:
        parse_oaep(OA_SHORT, hashlib.sha256(b"").digest())
    with pytest.raises(ValueError) as delimiter:
        parse_oaep(OA_NO_DELIM, hashlib.sha256(b"").digest())
    assert str(short.value) == "invalid padding"
    assert str(delimiter.value) == "invalid padding"


def test_batch_items_keep_their_own_label() -> None:
    items = [
        {"scheme": "oaep", "block": OA_ALPHA, "keylen": 128, "label": b"alpha"},
        {"scheme": "oaep", "block": OA_BETA, "keylen": 128, "label": b"beta"},
    ]
    assert batch_unpad(items) == [b"alpha-payload", b"beta-payload"]
