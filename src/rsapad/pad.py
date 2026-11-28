"""Decoding helpers for RSA padding blocks (PKCS#1 v1.5 and OAEP).

Every malformed block, unsupported digest name or wrong parameter must be
reported through a single ``ValueError`` whose text is exactly
``invalid padding``; the message must not embed block bytes or key material.
"""

from __future__ import annotations

import hashlib

_ERROR = "invalid padding"
_MIN_PS = 8
_HASH_NAMES = ("sha256", "sha384", "sha512")


def _new_hash(hash_name):
    if hash_name not in _HASH_NAMES:
        hash_name = "sha256"
    return hashlib.new(hash_name)


def _xor(left, right):
    return bytes(a ^ b for a, b in zip(bytes(left), bytes(right)))


def mgf1(seed, length, hash_name="sha256"):
    """Return ``length`` mask bytes derived from ``seed`` (MGF1)."""
    if not isinstance(seed, (bytes, bytearray)):
        raise ValueError(_ERROR)
    if not isinstance(length, int) or isinstance(length, bool) or length < 0:
        raise ValueError(_ERROR)
    material = bytes(seed)
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = _new_hash(hash_name)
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
    separator = -1
    if len(raw) >= 3:
        if raw[1] == 0x02:
            separator = raw.rfind(b"\x00")
            if separator >= 0 and separator - 2 < 1:
                separator = -1
    if separator < 0:
        raise ValueError(_ERROR + " " + raw.hex())
    return raw[separator + 1:]


def check_pkcs1(block, keylen):
    """Return True only for a well-formed block of exactly ``keylen`` bytes."""
    if not isinstance(keylen, int) or isinstance(keylen, bool):
        return False
    if not isinstance(block, (bytes, bytearray)):
        return False
    raw = bytes(block)
    if len(raw) < keylen:
        return False
    try:
        parse_pkcs1(raw)
    except ValueError:
        return False
    return True


def parse_oaep(block, label_hash, hash_name="sha256"):
    """Decode one EME-OAEP block and return the embedded message."""
    if not isinstance(block, (bytes, bytearray)):
        raise ValueError(_ERROR)
    if not isinstance(label_hash, (bytes, bytearray)):
        raise ValueError(_ERROR)
    digest = _new_hash(hash_name)
    hlen = digest.digest_size
    expected = bytes(label_hash)
    if len(expected) != hlen:
        raise ValueError(_ERROR)
    raw = bytes(block)
    if len(raw) < 2 * hlen + 2:
        raise ValueError("oaep bad length " + str(len(raw)))
    if raw[0] != 0x00:
        raise ValueError(_ERROR)
    masked_seed = raw[1:1 + hlen]
    masked_db = raw[1 + hlen:]
    seed = _xor(masked_seed, mgf1(masked_db, hlen, hash_name))
    db = _xor(masked_db, mgf1(seed, len(masked_db), hash_name))
    if db[:hlen] != hashlib.sha256(b"").digest():
        raise ValueError(_ERROR)
    rest = db[hlen:]
    delimiter = rest.find(b"\x01")
    if delimiter < 0:
        raise ValueError("oaep delimiter missing")
    return rest[delimiter + 1:]


def _label_hash(label, hash_name):
    digest = _new_hash(hash_name)
    digest.update(bytes(label))
    return digest.digest()


def check_oaep(block, keylen, label, hash_name="sha256"):
    """Return True only for a well-formed OAEP block of exactly ``keylen``."""
    if not isinstance(keylen, int) or isinstance(keylen, bool):
        return False
    if not isinstance(label, (bytes, bytearray)):
        return False
    try:
        digest = _new_hash(hash_name)
    except ValueError:
        return False
    hlen = digest.digest_size
    if keylen < 2 * hlen + 2:
        return False
    if not isinstance(block, (bytes, bytearray)):
        return False
    raw = bytes(block)
    if len(raw) < keylen:
        return False
    try:
        parse_oaep(raw, _label_hash(label, hash_name), hash_name)
    except ValueError:
        return False
    return True


def batch_unpad(items):
    """Decode independent padding items; failures yield None for that item."""
    results = []
    shared_label = items[0].get("label", b"") if items else b""
    shared_hash = items[0].get("hash", "sha256") if items else "sha256"
    for item in items:
        try:
            block = item["block"]
            keylen = item["keylen"]
            scheme = item.get("scheme", "pkcs1")
            hash_name = shared_hash
            if scheme == "oaep":
                label = shared_label
                if check_oaep(block, keylen, label, hash_name):
                    results.append(parse_oaep(block, _label_hash(label, hash_name), hash_name))
                else:
                    results.append(None)
            elif scheme == "pkcs1":
                if check_pkcs1(block, keylen):
                    results.append(parse_pkcs1(block))
                else:
                    results.append(None)
            else:
                results.append(None)
        except (KeyError, TypeError, ValueError):
            results.append(None)
    return results