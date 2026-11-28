"""Decoding helpers for RSA padding blocks (PKCS#1 v1.5 and OAEP).

Every malformed block, unsupported digest name or wrong parameter must be
reported through a single ``ValueError`` whose text is exactly
``invalid padding``; the message must not embed block bytes or key material.
"""

from __future__ import annotations

import hashlib
import hmac

_ERROR = "invalid padding"
_MIN_PS = 8
_HASH_NAMES = ("sha256", "sha384", "sha512")


def _new_hash(hash_name):
    """Return a fresh hash object for one of the supported digest names."""
    if not isinstance(hash_name, str) or hash_name not in _HASH_NAMES:
        raise ValueError(_ERROR)
    return hashlib.new(hash_name)


def _xor(left, right):
    return bytes(a ^ b for a, b in zip(bytes(left), bytes(right)))


def mgf1(seed, length, hash_name="sha256"):
    """Return ``length`` mask bytes derived from ``seed`` (MGF1)."""
    if not isinstance(seed, (bytes, bytearray)):
        raise ValueError(_ERROR)
    if not isinstance(length, int) or isinstance(length, bool) or length < 0:
        raise ValueError(_ERROR)
    digest = _new_hash(hash_name)
    material = bytes(seed)
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = digest.copy()
        block.update(material)
        block.update(counter.to_bytes(4, "big"))
        out.extend(block.digest())
        counter += 1
    return bytes(out[:length])


def parse_pkcs1(block):
    """Decode one EMSA-PKCS1-v1_5 block and return the embedded message."""
    if not isinstance(block, (bytes, bytearray)):
        raise ValueError(_ERROR)
    raw = bytes(block)
    # 00 || 02 || PS (>= 8 nonzero) || 00 || M
    if len(raw) < 2 + _MIN_PS + 1:
        raise ValueError(_ERROR)
    if raw[0] != 0x00 or raw[1] != 0x02:
        raise ValueError(_ERROR)
    separator = -1
    for index in range(2, len(raw)):
        if raw[index] == 0x00:
            separator = index
            break
    if separator < 0:
        raise ValueError(_ERROR)
    if separator - 2 < _MIN_PS:
        raise ValueError(_ERROR)
    return raw[separator + 1:]


def _parse_pkcs1_exact(block, keylen):
    if not isinstance(keylen, int) or isinstance(keylen, bool):
        raise ValueError(_ERROR)
    if not isinstance(block, (bytes, bytearray)):
        raise ValueError(_ERROR)
    raw = bytes(block)
    if len(raw) != keylen:
        raise ValueError(_ERROR)
    return parse_pkcs1(raw)


def check_pkcs1(block, keylen):
    """Return True only for a well-formed block of exactly ``keylen`` bytes."""
    try:
        _parse_pkcs1_exact(block, keylen)
    except (TypeError, ValueError):
        return False
    return True


def parse_oaep(block, label_hash, hash_name="sha256"):
    """Decode one EME-OAEP block and return the embedded message."""
    if not isinstance(block, (bytes, bytearray)):
        raise ValueError(_ERROR)
    if not isinstance(label_hash, (bytes, bytearray)):
        raise ValueError(_ERROR)
    # Reject unknown digest names instead of silently falling back.
    digest = _new_hash(hash_name)
    hlen = digest.digest_size
    expected = bytes(label_hash)
    if len(expected) != hlen:
        raise ValueError(_ERROR)
    raw = bytes(block)
    # 00 || maskedSeed (hLen) || maskedDB (>= hLen + 1), message may be empty.
    if len(raw) < 2 * hlen + 2:
        raise ValueError(_ERROR)
    if raw[0] != 0x00:
        raise ValueError(_ERROR)
    masked_seed = raw[1:1 + hlen]
    masked_db = raw[1 + hlen:]
    seed = _xor(masked_seed, mgf1(masked_db, hlen, hash_name))
    db = _xor(masked_db, mgf1(seed, len(masked_db), hash_name))
    if not hmac.compare_digest(db[:hlen], expected):
        raise ValueError(_ERROR)
    rest = db[hlen:]
    # PS must be all zeroes followed by exactly one 0x01 delimiter.
    delimiter = -1
    for index, value in enumerate(rest):
        if value == 0x01:
            delimiter = index
            break
        if value != 0x00:
            raise ValueError(_ERROR)
    if delimiter < 0:
        raise ValueError(_ERROR)
    return rest[delimiter + 1:]


def _label_hash(label, hash_name):
    if not isinstance(label, (bytes, bytearray)):
        raise ValueError(_ERROR)
    digest = _new_hash(hash_name)
    digest.update(bytes(label))
    return digest.digest()


def _parse_oaep_exact(block, keylen, label, hash_name):
    if not isinstance(keylen, int) or isinstance(keylen, bool):
        raise ValueError(_ERROR)
    if not isinstance(label, (bytes, bytearray)):
        raise ValueError(_ERROR)
    if not isinstance(block, (bytes, bytearray)):
        raise ValueError(_ERROR)
    digest = _new_hash(hash_name)
    hlen = digest.digest_size
    if keylen < 2 * hlen + 2:
        raise ValueError(_ERROR)
    raw = bytes(block)
    if len(raw) != keylen:
        raise ValueError(_ERROR)
    return parse_oaep(raw, _label_hash(label, hash_name), hash_name)


def check_oaep(block, keylen, label, hash_name="sha256"):
    """Return True only for a well-formed OAEP block of exactly ``keylen``."""
    try:
        _parse_oaep_exact(block, keylen, label, hash_name)
    except (TypeError, ValueError):
        return False
    return True


def batch_unpad(items):
    """Decode independent padding items; failures yield None for that item."""
    results = []
    for item in items:
        try:
            block = item["block"]
            keylen = item["keylen"]
            scheme = item.get("scheme", "pkcs1")
            hash_name = item.get("hash", "sha256")
            if scheme == "oaep":
                label = item.get("label", b"")
                results.append(_parse_oaep_exact(block, keylen, label, hash_name))
            elif scheme == "pkcs1":
                results.append(_parse_pkcs1_exact(block, keylen))
            else:
                results.append(None)
        except (KeyError, TypeError, ValueError):
            results.append(None)
    return results
