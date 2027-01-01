"""Test-only ML-DSA-65 key generation and signing (FIPS 204, deterministic).

Not for real keys: not constant time. Checked against NIST vectors in test_pq.py.
"""

from __future__ import annotations

import hashlib

from yubikey_pr_gate import mldsa as m

ETA = 4


def _cmod(x: int) -> int:
    x %= m.Q
    return x - m.Q if x > m.Q // 2 else x


def _bounded(seed: bytes) -> list[int]:  # Algorithm 31
    out: list[int] = []
    for b in m.shake256(seed, 1024):
        for z in (b & 15, b >> 4):
            if z < 9 and len(out) < m.N:
                out.append(ETA - z)
    assert len(out) == m.N
    return out


def _mul(a, b):
    return [x * y % m.Q for x, y in zip(a, b)]


def _add(*ps):
    return [sum(c) % m.Q for c in zip(*ps)]


class SigningKey:
    def __init__(self, seed: bytes):
        buf = m.shake256(seed + bytes([m.K, m.L]), 128)
        self.rho, rho1, self.k = buf[:32], buf[32:96], buf[96:]
        s = [_bounded(rho1 + bytes([r, 0])) for r in range(m.L + m.K)]
        self.a = m.expand_a(self.rho)
        self.s1, self.s2 = s[: m.L], s[m.L :]
        self.s1h, self.s2h = [m.ntt(p) for p in self.s1], [m.ntt(p) for p in self.s2]
        t1, self.t0h = [], []
        for i in range(m.K):
            t = _add(m.intt(_add(*[_mul(self.a[i][j], self.s1h[j]) for j in range(m.L)])), self.s2[i])
            hi = [(c + (1 << 12) - 1) >> m.D for c in t]
            t1.append(hi)
            self.t0h.append(m.ntt([c - (h << m.D) for c, h in zip(t, hi)]))
        self.public_key = self.rho + b"".join(m.pack_bits(p, 10) for p in t1)
        self.tr = m.shake256(self.public_key, 64)

    def sign(self, message: bytes, context: bytes = b"") -> bytes:  # Algorithm 7, rnd = 0
        mu = m.shake256(self.tr + m.format_message(message, context), 64)
        rho2 = m.shake256(self.k + bytes(32) + mu, 64)
        kappa = 0
        while True:
            y = [
                [m.GAMMA1 - c for c in m.unpack_bits(m.shake256(rho2 + (kappa + r).to_bytes(2, "little"), 640), 20)]
                for r in range(m.L)
            ]
            kappa += m.L
            yh = [m.ntt(p) for p in y]
            w = [m.intt(_add(*[_mul(self.a[i][j], yh[j]) for j in range(m.L)])) for i in range(m.K)]
            w1 = [[m.decompose(c)[0] for c in p] for p in w]
            ct = m.shake256(mu + b"".join(m.pack_bits(p, 4) for p in w1), m.CTILDE_LEN)
            ch = m.ntt(m.sample_in_ball(ct))
            z = [[_cmod(a + b) for a, b in zip(y[j], m.intt(_mul(ch, self.s1h[j])))] for j in range(m.L)]
            if max(abs(c) for p in z for c in p) >= m.GAMMA1 - m.BETA:
                continue
            hint, ok = [], True
            for i in range(m.K):
                r = [(a - b) % m.Q for a, b in zip(w[i], m.intt(_mul(ch, self.s2h[i])))]
                ct0 = m.intt(_mul(ch, self.t0h[i]))
                ok = ok and max(abs(m.decompose(c)[1]) for c in r) < m.GAMMA2 - m.BETA
                ok = ok and max(abs(_cmod(c)) for c in ct0) < m.GAMMA2
                hint.append([n for n in range(m.N) if m.decompose(r[n])[0] != m.decompose(r[n] + ct0[n])[0]])
            if not ok or sum(map(len, hint)) > m.OMEGA:
                continue
            idx, ends = [], []
            for h in hint:
                idx += h
                ends.append(len(idx))
            h_bytes = bytes(idx + [0] * (m.OMEGA - len(idx)) + ends)
            return ct + b"".join(m.pack_bits([m.GAMMA1 - c for c in p], 20) for p in z) + h_bytes
