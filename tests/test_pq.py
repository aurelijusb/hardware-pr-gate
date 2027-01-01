"""PIN by path and the hybrid ES256 + ML-DSA-65 signature."""

import json
import unittest
from pathlib import Path

import test_verifier as tv
from fake_authenticator import FakeKey
from mldsa_signer import SigningKey
from test_verifier import REPO, SHA, msg
from yubikey_pr_gate import mldsa
from yubikey_pr_gate.core import Expected, GateError, Policy, load_trusted_keys, verify_message, verify_statement
from yubikey_pr_gate.gitgate import verify_commit

PIN = 0x05  # user present + user verified
ALICE = FakeKey.generate("alice", pq=SigningKey(b"\1" * 32))
BOB = FakeKey.generate("bob", pq=SigningKey(b"\2" * 32))
CAROL = FakeKey.generate("carol")  # touch only, no ML-DSA key
KEYS = load_trusted_keys([k.trusted_entry() for k in (ALICE, BOB, CAROL)])
VECTORS = json.loads((Path(__file__).parent / "data/acvp-ml-dsa-65.json").read_text())


class MldsaTests(unittest.TestCase):
    def test_nist_verification_vectors(self):
        for v in VECTORS["sigVer"]:
            with self.subTest(v["reason"]):
                pk, m, sig, ctx = (bytes.fromhex(v[k]) for k in ("pk", "message", "signature", "context"))
                self.assertEqual(mldsa.verify(pk, m, sig, ctx), v["valid"])

    def test_signer_used_by_these_tests(self):
        for v in VECTORS["keyGen"]:
            self.assertEqual(SigningKey(bytes.fromhex(v["seed"])).public_key, bytes.fromhex(v["pk"]))

    def test_against_cryptography_if_available(self):
        try:
            from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

            theirs = MLDSA65PrivateKey.from_seed_bytes(b"\1" * 32)
        except Exception as exc:  # old version, or a build without ML-DSA
            self.skipTest(f"cryptography has no ML-DSA: {exc}")
        self.assertTrue(mldsa.verify(ALICE.pq.public_key, b"m", theirs.sign(b"m", b"c"), b"c"))
        theirs.public_key().verify(ALICE.pq.sign(b"m", b"c"), b"m", b"c")

    def test_wrong_lengths(self):
        sig = ALICE.pq.sign(b"m")
        self.assertTrue(mldsa.verify(ALICE.pq.public_key, b"m", sig))
        for pk, s in ((ALICE.pq.public_key[:-1], sig), (ALICE.pq.public_key, sig[:-1]), (ALICE.pq.public_key, b"")):
            self.assertFalse(mldsa.verify(pk, b"m", s))


class StatementTests(unittest.TestCase):
    def test_statement_with_ml_dsa(self):
        name = "Statement-Signature-PQ"
        es = ALICE.statement("deploy?", flags=PIN)
        token = es.split("Statement-Signature: ")[1].strip()
        pq = ALICE.pq_trailer(token, name)
        touch_only = CAROL.statement("deploy?")
        cases = {  # message: (valid, valid with require_pq)
            "both": (es + pq, True, True), "missing": (es, True, False),
            "two": (f"{es}{pq}\n{pq}", False, False),
            "changed": (es + pq[:200] + ("A" if pq[200] != "A" else "B") + pq[201:], False, False),
            "other token": (es + ALICE.pq_trailer(token + "A", name), False, False),
            "other person": (es + BOB.pq_trailer(token, name), False, False),
            "key without pq": (touch_only, True, False),
        }
        for label, (message, ok, strict) in cases.items():
            with self.subTest(label):
                r = verify_statement(message, KEYS, Policy(), "deploy?")
                self.assertEqual((r.ok, r.pq_verified), (ok, label == "both"), r.errors)
                self.assertEqual(verify_statement(message, KEYS, Policy(), "deploy?", require_pq=True).ok, strict)


class HybridTests(unittest.TestCase):
    def setUp(self):
        self.token = ALICE.token(REPO, 7, SHA, flags=PIN)
        self.es = "Review-Signature: " + self.token
        self.pq = ALICE.pq_trailer(self.token)

    def check(self, *trailers, require_pq=True):
        return verify_message(msg(*trailers), KEYS, Policy(), Expected(repository=REPO, head_sha=SHA), require_pq=require_pq)

    def assertFails(self, text, *trailers, **kw):
        r = self.check(*trailers, **kw)
        self.assertFalse(r.ok)
        self.assertIn(text, " ".join(r.errors + [e for s in r.signatures for e in s.errors]))

    def test_both_signatures(self):
        r = self.check(self.es, self.pq)
        self.assertTrue(r.ok, r.to_dict())
        self.assertTrue(r.signatures[0].pq_verified)

    def test_missing(self):
        self.assertFails("required by policy but missing", self.es)
        self.assertTrue(self.check(self.es, require_pq=False).ok)
        self.assertFails("no Review-Signature trailer", self.pq)

    def test_key_without_pq_entry(self):
        es = "Review-Signature: " + CAROL.token(REPO, 7, SHA, flags=PIN)
        self.assertFails("no pq entry", es)
        self.assertTrue(self.check(es, require_pq=False).ok)

    def test_present_but_invalid_fails_even_if_not_required(self):
        kid, sig = self.pq.split(": ")[1].split(".")
        flipped = ("B" if sig[100] == "A" else "A")
        for bad in (sig[:100] + flipped + sig[101:], sig[:-4], "", "!!"):
            for required in (True, False):
                self.assertFails("ML-DSA-65 signature is invalid", self.es, f"Review-Signature-PQ: {kid}.{bad}", require_pq=required)

    def test_covers_the_exact_token(self):
        # Another token by the same key: other PIN flag, PR or head.
        for other in (ALICE.token(REPO, 7, SHA), ALICE.token(REPO, 8, SHA, flags=PIN), ALICE.token(REPO, 7, "0" * 40, flags=PIN)):
            self.assertFails("ML-DSA-65 signature is invalid", self.es, ALICE.pq_trailer(other))

    def test_swapped_keys(self):
        self.assertFails("does not belong", self.es, BOB.pq_trailer(self.token))
        self.assertFails("does not belong", self.es, BOB.pq_trailer(self.token), require_pq=False)
        kid = self.pq.split(": ")[1].split(".")[0]
        bobs = BOB.pq_trailer(self.token).split(".")[1]
        self.assertFails("ML-DSA-65 signature is invalid", self.es, f"Review-Signature-PQ: {kid}.{bobs}")

    def test_duplicate(self):
        self.assertFails("more than one", self.es, self.pq, self.pq)
        self.assertFails("more than one", self.es, self.pq, self.pq, require_pq=False)

    def test_two_reviewers(self):
        t = BOB.token(REPO, 7, SHA, flags=PIN)
        r = self.check(self.es, self.pq, "Review-Signature: " + t, BOB.pq_trailer(t))
        self.assertEqual((r.ok, r.reviewers), (True, ["alice", "bob"]))

    def test_trusted_entry_is_checked(self):
        for change in ({"alg": "ML-DSA-44"}, {"kid": BOB.pq_kid}, {"kid": None}, {"pub": "AAAA"}, {"pub": "!"}):
            entry = ALICE.trusted_entry()
            entry["pq"].update(change)
            with self.subTest(change), self.assertRaises(GateError):
                load_trusted_keys([entry])


class PathLevelTests(unittest.TestCase):
    """PIN and ML-DSA by changed path, on real merges."""

    setUp, tearDown = tv.GitTests.setUp, tv.GitTests.tearDown
    git, rev, write = tv.GitTests.git, tv.GitTests.rev, tv.GitTests.write

    def verify_level(self, path, policy, flags, pq=False):
        self.git("checkout", "-q", "main")
        self.n = getattr(self, "n", 0) + 1
        self.git("checkout", "-q", "-b", f"level{self.n}")
        self.write(path, f"change {self.n}")
        self.git("add", ".")
        self.git("commit", "-qm", "change")
        head = self.rev("HEAD")
        self.git("checkout", "-q", "main")
        token = ALICE.token(REPO, 1, head, flags=flags)
        trailers = ["Review-Signature: " + token] + ([ALICE.pq_trailer(token)] if pq else [])
        self.git("merge", "-q", "--no-ff", "-m", msg(*trailers), f"level{self.n}")
        r = verify_commit("HEAD", KEYS, Policy.from_dict(policy), repository=REPO, cwd=self.dir)
        return r.ok, " ".join(r.errors), r.protected

    def test_levels(self):
        policy = {"protected_paths": ["extension/**"], "uv_required_paths": ["verifier/**"], "pq_required_paths": [".github/**"]}
        self.assertEqual(self.verify_level("extension/a", policy, 0x01), (True, "", True))
        ok, errors, protected = self.verify_level("verifier/a", policy, 0x01)
        self.assertEqual((ok, protected), (False, True))  # protected although not in protected_paths
        self.assertIn("user-verification (PIN) required", errors)
        self.assertTrue(self.verify_level("verifier/a", policy, PIN)[0])
        self.assertIn("ML-DSA-65 signature required", self.verify_level(".github/a", policy, PIN)[1])
        self.assertIn("user-verification (PIN) required", self.verify_level(".github/a", policy, 0x01, pq=True)[1])
        self.assertTrue(self.verify_level(".github/a", policy, PIN, pq=True)[0])
        self.assertEqual(self.verify_level("docs/a", policy, 0x01), (True, "", False))

    def test_lists_must_be_lists(self):
        with self.assertRaises(GateError):
            Policy.from_dict({"uv_required_paths": ".github/**"})


if __name__ == "__main__":
    unittest.main()
