"""ML-DSA-65 (FIPS 204) signature verification, pure Python, no dependencies.

Verification handles public data only, so nothing here needs to be constant
time. Signing happens in the browser (register-page/vendor).
Algorithm numbers refer to FIPS 204.
"""

from __future__ import annotations

import hashlib

Q = 8380417
N = 256
D = 13
K, L = 6, 5
TAU = 49
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
BETA = 196
OMEGA = 55
CTILDE_LEN = 48
Z_LEN = 32 * 20  # one polynomial of z, 20 bits per coefficient

PUBLIC_KEY_LEN = 32 + K * 320  # 1952
SIGNATURE_LEN = CTILDE_LEN + L * Z_LEN + OMEGA + K  # 3309

Poly = list[int]


def _bitrev8(x: int) -> int:
    return int(f"{x:08b}"[::-1], 2)


ZETAS = [pow(1753, _bitrev8(i), Q) for i in range(N)]


def shake256(data: bytes, length: int) -> bytes:
    return hashlib.shake_256(data).digest(length)


def ntt(w: Poly) -> Poly:  # Algorithm 41
    w = list(w)
    m, length = 0, 128
    while length:
        for start in range(0, N, 2 * length):
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        length >>= 1
    return w


def intt(w: Poly) -> Poly:  # Algorithm 42
    w = list(w)
    m, length = N, 1
    while length < N:
        for start in range(0, N, 2 * length):
            m -= 1
            z = Q - ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = z * (t - w[j + length]) % Q
        length <<= 1
    return [x * 8347681 % Q for x in w]  # 256^-1 mod Q


def unpack_bits(data: bytes, bits: int) -> Poly:
    v, mask = int.from_bytes(data, "little"), (1 << bits) - 1
    return [(v >> (bits * i)) & mask for i in range(N)]


def pack_bits(coeffs: Poly, bits: int) -> bytes:
    v = 0
    for i, c in enumerate(coeffs):
        v |= c << (bits * i)
    return v.to_bytes(32 * bits, "little")


def _rej_ntt_poly(seed: bytes) -> Poly:  # Algorithm 30
    size = 168 * 6
    while True:
        buf = hashlib.shake_128(seed).digest(size)
        out: Poly = []
        for i in range(0, size, 3):
            c = buf[i] | buf[i + 1] << 8 | (buf[i + 2] & 0x7F) << 16
            if c < Q:
                out.append(c)
                if len(out) == N:
                    return out
        size *= 2


def expand_a(rho: bytes) -> list[list[Poly]]:  # Algorithm 32
    return [[_rej_ntt_poly(rho + bytes([s, r])) for s in range(L)] for r in range(K)]


def sample_in_ball(ctilde: bytes) -> Poly:  # Algorithm 29
    size = 272
    while True:
        buf = shake256(ctilde, size)
        signs, pos, c = int.from_bytes(buf[:8], "little"), 8, [0] * N
        for i in range(N - TAU, N):
            while pos < size and buf[pos] > i:
                pos += 1
            if pos >= size:
                break
            j = buf[pos]
            pos += 1
            c[i] = c[j]
            c[j] = Q - 1 if signs & 1 else 1
            signs >>= 1
        else:
            return c
        size *= 2


def decompose(r: int) -> tuple[int, int]:  # Algorithm 36
    r %= Q
    r0 = r % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * GAMMA2), r0


def _use_hint(h: int, r: int) -> int:  # Algorithm 40
    r1, r0 = decompose(r)
    if not h:
        return r1
    return (r1 + 1) % 16 if r0 > 0 else (r1 - 1) % 16


def _unpack_hint(y: bytes) -> list[Poly] | None:  # Algorithm 21
    h, index = [[0] * N for _ in range(K)], 0
    for i in range(K):
        end = y[OMEGA + i]
        if end < index or end > OMEGA:
            return None
        first = index
        while index < end:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    return h if not any(y[index:OMEGA]) else None


def format_message(message: bytes, context: bytes) -> bytes:
    """M' of the "pure" variant (Algorithms 2 and 3)."""
    if len(context) > 255:
        raise ValueError("context longer than 255 bytes")
    return bytes([0, len(context)]) + context + message


def verify(public_key: bytes, message: bytes, signature: bytes, context: bytes = b"") -> bool:
    """FIPS 204 ML-DSA.Verify (Algorithms 3 and 8)."""
    if len(public_key) != PUBLIC_KEY_LEN or len(signature) != SIGNATURE_LEN or len(context) > 255:
        return False
    ctilde = signature[:CTILDE_LEN]
    z_end = CTILDE_LEN + L * Z_LEN
    z = [
        [GAMMA1 - c for c in unpack_bits(signature[i : i + Z_LEN], 20)]
        for i in range(CTILDE_LEN, z_end, Z_LEN)
    ]
    hint = _unpack_hint(signature[z_end:])
    if hint is None or any(abs(c) >= GAMMA1 - BETA for poly in z for c in poly):
        return False

    rho = public_key[:32]
    a = expand_a(rho)
    mu = shake256(shake256(public_key, 64) + format_message(message, context), 64)
    c_hat = ntt(sample_in_ball(ctilde))
    z_hat = [ntt(p) for p in z]
    w1 = b""
    for i in range(K):
        t1 = unpack_bits(public_key[32 + 320 * i : 352 + 320 * i], 10)
        t1_hat = ntt([c << D for c in t1])
        row = a[i]
        w = intt([(sum(row[j][n] * z_hat[j][n] for j in range(L)) - c_hat[n] * t1_hat[n]) % Q for n in range(N)])
        w1 += pack_bits([_use_hint(hint[i][n], w[n]) for n in range(N)], 4)
    return ctilde == shake256(mu + w1, CTILDE_LEN)
