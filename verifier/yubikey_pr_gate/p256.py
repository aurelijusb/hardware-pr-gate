"""Minimal, dependency-free ECDSA P-256 (secp256r1) signature verification.

Only *verification* lives here: the gate never holds private keys, so
constant-time arithmetic is not required. Keeping this pure-Python means the
verifier runs unchanged in CircleCI images, GitHub Actions and AWS Lambda
without packaging native wheels.
"""

from __future__ import annotations

import hashlib

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)

Point = tuple[int, int] | None  # None == point at infinity


def is_on_curve(pt: Point) -> bool:
    if pt is None:
        return False
    x, y = pt
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + A * x + B)) % P == 0


def _add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def _mul(k: int, pt: Point) -> Point:
    result: Point = None
    addend = pt
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def _bits2int(digest: bytes) -> int:
    return int.from_bytes(digest, "big") % N


def verify_digest(pub: tuple[int, int], digest: bytes, r: int, s: int) -> bool:
    if not is_on_curve(pub):
        return False
    if not (1 <= r < N and 1 <= s < N):
        return False
    e = _bits2int(digest)
    w = pow(s, -1, N)
    pt = _add(_mul(e * w % N, G), _mul(r * w % N, pub))
    if pt is None:
        return False
    return pt[0] % N == r


def verify(pub: tuple[int, int], message: bytes, r: int, s: int) -> bool:
    """Verify an ECDSA-SHA256 signature over ``message``."""
    return verify_digest(pub, hashlib.sha256(message).digest(), r, s)


def der_to_rs(sig: bytes) -> tuple[int, int]:
    """Decode an ASN.1 DER ``Ecdsa-Sig-Value`` (what WebAuthn returns)."""

    def read_len(buf: bytes, i: int) -> tuple[int, int]:
        ln = buf[i]
        i += 1
        if ln & 0x80:
            n = ln & 0x7F
            if n == 0 or n > 2:
                raise ValueError("bad DER length")
            ln = int.from_bytes(buf[i : i + n], "big")
            i += n
        return ln, i

    def read_int(buf: bytes, i: int) -> tuple[int, int]:
        if buf[i] != 0x02:
            raise ValueError("expected DER INTEGER")
        ln, i = read_len(buf, i + 1)
        if ln == 0 or ln > 33:
            raise ValueError("bad DER INTEGER length")
        return int.from_bytes(buf[i : i + ln], "big"), i + ln

    if len(sig) < 8 or sig[0] != 0x30:
        raise ValueError("expected DER SEQUENCE")
    ln, i = read_len(sig, 1)
    if i + ln != len(sig):
        raise ValueError("DER length mismatch")
    r, i = read_int(sig, i)
    s, i = read_int(sig, i)
    if i != len(sig):
        raise ValueError("trailing DER data")
    return r, s


def rs_to_der(r: int, s: int) -> bytes:
    def enc(v: int) -> bytes:
        b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b

    body = enc(r) + enc(s)
    return b"\x30" + bytes([len(body)]) + body
