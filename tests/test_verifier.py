import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "verifier"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from fake_authenticator import FakeKey  # noqa: E402
from yubikey_pr_gate import p256  # noqa: E402
from yubikey_pr_gate.cli import main as cli_main  # noqa: E402
from yubikey_pr_gate.core import (  # noqa: E402
    Expected,
    Policy,
    extract_trailers,
    load_trusted_keys,
    matches_any,
    verify_message,
    verify_statement,
)
from yubikey_pr_gate.gitgate import adoption_range, gate_range, git_config_loader, verify_commit  # noqa: E402

REPO = "aurelijusb/demo"
SHA = "b0b92c0551e6c45244adef2d17ded952746f087c"

ALICE = FakeKey.generate("alice")
BOB = FakeKey.generate("bob")
MALLORY = FakeKey.generate("mallory")  # not trusted
KEYS = load_trusted_keys({"keys": [ALICE.trusted_entry(), BOB.trusted_entry()]})


def msg(*trailers: str) -> str:
    return "Merge pull request #7 from x/y\n\nCPT-5028 Remove the SAM live test\n\n" + "\n".join(trailers) + "\n"


class P256Tests(unittest.TestCase):
    def test_against_cryptography_if_available(self):
        try:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
        except ImportError:
            self.skipTest("cryptography not installed")
        sk = ec.generate_private_key(ec.SECP256R1())
        pub = sk.public_key().public_numbers()
        der = sk.sign(b"hello", ec.ECDSA(hashes.SHA256()))
        r, s = p256.der_to_rs(der)
        self.assertTrue(p256.verify((pub.x, pub.y), b"hello", r, s))
        self.assertFalse(p256.verify((pub.x, pub.y), b"hellO", r, s))
        self.assertEqual(p256.rs_to_der(r, s), der)

    def test_rejects_off_curve_key(self):
        self.assertFalse(p256.verify((1, 2), b"x", 1, 1))


class MessageTests(unittest.TestCase):
    def verify(self, message, policy=None, **exp):
        exp.setdefault("repository", REPO)
        exp.setdefault("head_sha", SHA)
        return verify_message(message, KEYS, policy or Policy(), Expected(**exp))

    def test_valid_signature(self):
        r = self.verify(msg(ALICE.trailers(REPO, 7, SHA)))
        self.assertTrue(r.ok, r.to_dict())
        self.assertEqual(r.reviewers, ["alice"])

    def test_wrapped_token_still_parses(self):
        t = ALICE.token(REPO, 7, SHA)
        wrapped = "Review-Signature: " + t[:60] + "\n " + t[60:]
        self.assertEqual(extract_trailers(wrapped, "Review-Signature"), [t])
        self.assertTrue(self.verify(msg(wrapped)).ok)

    def test_untrusted_key(self):
        r = self.verify(msg(MALLORY.trailers(REPO, 7, SHA)))
        self.assertFalse(r.ok)
        self.assertIn("not in the trusted key list", r.signatures[0].errors[0])

    def test_tampered_payload(self):
        r = self.verify(msg(ALICE.trailers(REPO, 7, SHA, tamper_payload={"pr": 8})))
        self.assertFalse(r.ok)
        self.assertTrue(any("challenge" in e for e in r.signatures[0].errors))

    def test_wrong_head_sha(self):
        r = self.verify(msg(ALICE.trailers(REPO, 7, "0" * 40)))
        self.assertFalse(r.ok)

    def test_wrong_repo(self):
        self.assertFalse(self.verify(msg(ALICE.trailers("evil/repo", 7, SHA))).ok)

    def test_no_user_presence(self):
        r = self.verify(msg(ALICE.trailers(REPO, 7, SHA, flags=0x00)))
        self.assertIn("user-presence flag not set (no physical touch)", r.signatures[0].errors)

    def test_user_verification_policy(self):
        p = Policy(require_user_verification=True)
        self.assertFalse(self.verify(msg(ALICE.trailers(REPO, 7, SHA)), p).ok)
        self.assertTrue(self.verify(msg(ALICE.trailers(REPO, 7, SHA, flags=0x05)), p).ok)

    def test_wrong_origin_and_rp(self):
        self.assertFalse(self.verify(msg(ALICE.trailers(REPO, 7, SHA, origin="https://evil.example"))).ok)
        self.assertFalse(self.verify(msg(ALICE.trailers(REPO, 7, SHA, rp_id="evil.example"))).ok)

    def test_cross_origin_only_from_allowed_extension(self):
        ext = "chrome-extension://lmeemanoeannmljafpkejdiehldjojdn"
        framed = msg(ALICE.trailers(REPO, 7, SHA, top_origin=ext))
        r = self.verify(framed)
        self.assertFalse(r.ok)
        self.assertIn("allowed_top_origins", " ".join(r.signatures[0].errors))
        self.assertTrue(self.verify(framed, Policy(allowed_top_origins=[ext])).ok)
        evil = msg(ALICE.trailers(REPO, 7, SHA, top_origin="https://evil.example"))
        self.assertFalse(self.verify(evil, Policy(allowed_top_origins=[ext])).ok)

    def test_expired_and_future(self):
        now = int(time.time())
        self.assertFalse(self.verify(msg(ALICE.trailers(REPO, 7, SHA, iat=now - 30 * 86400))).ok)
        self.assertFalse(self.verify(msg(ALICE.trailers(REPO, 7, SHA, iat=now + 3600))).ok)

    def test_reject_decision_and_audience(self):
        self.assertFalse(self.verify(msg(ALICE.trailers(REPO, 7, SHA, decision="reject"))).ok)
        self.assertFalse(self.verify(msg(ALICE.trailers(REPO, 7, SHA, aud="other"))).ok)

    def test_two_reviewers_required(self):
        p = Policy(min_signatures=2)
        self.assertFalse(self.verify(msg(ALICE.trailers(REPO, 7, SHA)), p).ok)
        # Same reviewer twice does not count twice.
        self.assertFalse(self.verify(msg(ALICE.trailers(REPO, 7, SHA), ALICE.trailers(REPO, 7, SHA)), p).ok)
        r = self.verify(msg(ALICE.trailers(REPO, 7, SHA), BOB.trailers(REPO, 7, SHA)), p)
        self.assertTrue(r.ok, r.to_dict())
        self.assertEqual(r.reviewers, ["alice", "bob"])

    def test_missing_signature(self):
        self.assertFalse(self.verify(msg()).ok)

    def test_garbage_token(self):
        r = self.verify(msg("Review-Signature: a.b.c"))
        self.assertFalse(r.ok)
        self.assertIn("malformed", r.signatures[0].errors[0])


class StatementTests(unittest.TestCase):
    TEXT = "Routine #7: deploy?"

    def check(self, message, *a, **kw):
        return verify_statement(message, KEYS, Policy(), *a, **kw)

    def test_valid_approve_and_reject(self):
        self.assertTrue(self.check(ALICE.statement(self.TEXT), self.TEXT).ok)
        r = self.check(ALICE.statement(self.TEXT, decision="reject"))
        self.assertEqual((r.ok, r.payload["decision"]), (True, "reject"))

    def test_rejected(self):
        now = int(time.time())
        cases = {
            "untrusted key": MALLORY.statement(self.TEXT),
            "tampered text": ALICE.statement(self.TEXT, tamper_payload={"text": "delete all"}),
            "no touch": ALICE.statement(self.TEXT, flags=0),
            "replayed later": ALICE.statement(self.TEXT, iat=now - 7200),
            "future": ALICE.statement(self.TEXT, iat=now + 7200),
            "unknown decision": ALICE.statement(self.TEXT, decision="maybe"),
            "wrong audience": ALICE.statement(self.TEXT, aud="yubikey-pr-gate"),
            "two signatures": ALICE.statement(self.TEXT) + ALICE.statement("x"),
            "unsigned": "Decision: approve",
            "garbage": "Statement-Signature: a.b",
        }
        for name, message in cases.items():
            with self.subTest(name):
                self.assertFalse(self.check(message).ok)
        self.assertFalse(self.check(ALICE.statement(self.TEXT), "other").ok)

    def test_not_interchangeable_with_pr_approval(self):
        review = ALICE.token(REPO, 7, SHA)
        self.assertFalse(self.check(f"Statement-Signature: {review}").ok)
        as_review = ALICE.statement(self.TEXT).replace("Statement-Signature", "Review-Signature")
        self.assertFalse(verify_message(as_review, KEYS, Policy(binding="none"), Expected()).ok)

    def test_cli_exit_code_only_zero_for_approval(self):
        with tempfile.TemporaryDirectory() as d:
            keys, policy, text = Path(d, "k.json"), Path(d, "p.json"), Path(d, "t.txt")
            keys.write_text(json.dumps({"keys": [ALICE.trusted_entry()]}))
            policy.write_text("{}")
            text.write_text(self.TEXT + "\n")
            for signed, rc in ((ALICE.statement(self.TEXT), 0), (ALICE.statement(self.TEXT, decision="reject"), 1),
                               (ALICE.statement("other"), 1), (MALLORY.statement(self.TEXT), 1)):
                Path(d, "s.txt").write_text(signed)
                self.assertEqual(rc, cli_main(["--keys", str(keys), "--policy", str(policy), "verify-statement",
                                               "--text-file", str(text), str(Path(d, "s.txt"))]))


class GlobTests(unittest.TestCase):
    def test_globs(self):
        self.assertTrue(matches_any("infra/prod/main.tf", ["infra/**"]))
        self.assertTrue(matches_any(".circleci/config.yml", [".circleci/**"]))
        self.assertTrue(matches_any("a/b/Dockerfile", ["**/Dockerfile"]))
        self.assertTrue(matches_any("Dockerfile", ["**/Dockerfile"]))
        self.assertFalse(matches_any("src/app.py", ["infra/**", "*.tf"]))
        self.assertTrue(matches_any("main.tf", ["*.tf"]))
        self.assertFalse(matches_any("x/main.tf", ["*.tf"]))


class GitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        self.env = {**os.environ, **env}
        self.git("init", "-q", "-b", "main")
        self.write("README.md", "hi\n")
        self.git("add", ".")
        self.git("commit", "-qm", "init")
        self.base = self.rev("HEAD")
        self.policy = Policy(protected_paths=["infra/**"], repository=REPO)

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *a):
        return subprocess.run(["git", *a], cwd=self.dir, env=self.env, check=True, capture_output=True, text=True).stdout

    def rev(self, r):
        return self.git("rev-parse", r).strip()

    def write(self, path, text):
        p = Path(self.dir, path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def pr(self, path, signer=None, signed_head=None):
        """Create a feature branch touching ``path`` and merge it with --no-ff."""
        self.git("checkout", "-qb", "feature")
        self.write(path, f"change {time.time()}\n")
        self.git("add", ".")
        self.git("commit", "-qm", "feature work")
        head = self.rev("HEAD")
        self.git("checkout", "-q", "main")
        body = signer.trailers(REPO, 7, signed_head or head) if signer else ""
        self.git("merge", "--no-ff", "-q", "feature", "-m", f"Merge pull request #7\n\n{body}")
        self.git("branch", "-qD", "feature")
        return self.rev("HEAD")

    def test_signed_merge_passes(self):
        sha = self.pr("infra/main.tf", ALICE)
        r = verify_commit(sha, KEYS, self.policy, cwd=self.dir)
        self.assertTrue(r.ok, r.to_dict())

    def test_unsigned_protected_merge_fails(self):
        sha = self.pr("infra/main.tf")
        self.assertFalse(verify_commit(sha, KEYS, self.policy, cwd=self.dir).ok)

    def test_unusual_file_names_are_still_protected(self):
        # git quotes these names unless asked not to
        for name in ("infra/ą.tf", "infra/a\nb.tf", 'infra/q"uote.tf'):
            r = verify_commit(self.pr(name), KEYS, self.policy, repository=REPO, cwd=self.dir)
            self.assertEqual((r.protected, r.ok, r.protected_files), (True, False, [name]))

    def test_unprotected_change_skipped(self):
        sha = self.pr("src/app.py")
        r = verify_commit(sha, KEYS, self.policy, cwd=self.dir)
        self.assertTrue(r.ok)
        self.assertFalse(r.protected)

    def test_signature_for_other_head_fails(self):
        sha = self.pr("infra/main.tf", ALICE, signed_head="1" * 40)
        self.assertFalse(verify_commit(sha, KEYS, self.policy, cwd=self.dir).ok)

    def test_direct_push_to_protected_path_fails(self):
        self.write("infra/x.tf", "direct\n")
        self.git("add", ".")
        self.git("commit", "-qm", "sneaky\n\n" + ALICE.trailers(REPO, 7, self.base))
        r = verify_commit("HEAD", KEYS, self.policy, cwd=self.dir)
        self.assertFalse(r.ok)
        self.assertTrue(any("two-parent" in e for e in r.errors))

    def test_evil_merge_detected(self):
        sha = self.pr("infra/main.tf", ALICE)
        # Amend the merge with an extra change not present in either parent.
        self.write("infra/backdoor.tf", "evil\n")
        self.git("add", ".")
        self.git("commit", "-q", "--amend", "--no-edit")
        r = verify_commit("HEAD", KEYS, self.policy, cwd=self.dir)
        self.assertNotEqual(sha, r.sha)
        self.assertFalse(r.ok)
        self.assertTrue(any("evil merge" in e for e in r.errors), r.errors)

    def test_gate_range_and_cli(self):
        self.pr("src/app.py")
        self.pr("infra/main.tf", ALICE)
        results = gate_range(f"{self.base}..HEAD", KEYS, self.policy, cwd=self.dir)
        self.assertEqual([r.ok for r in results], [True, True])
        self.pr("infra/other.tf")  # unsigned
        results = gate_range(f"{self.base}..HEAD", KEYS, self.policy, cwd=self.dir)
        self.assertEqual([r.ok for r in results], [True, True, False])

        keys_file = Path(self.dir, ".k.json")
        keys_file.write_text(json.dumps({"keys": [ALICE.trusted_entry()]}))
        pol_file = Path(self.dir, ".p.json")
        pol_file.write_text(json.dumps({"protected_paths": ["infra/**"], "repository": REPO}))
        cwd = os.getcwd()
        os.chdir(self.dir)
        try:
            with open(os.devnull, "w") as dn:
                old, sys.stdout = sys.stdout, dn
                try:
                    rc_fail = cli_main(["--repo", REPO, "--config-source", "file", "--keys", str(keys_file), "--policy", str(pol_file), "gate", f"{self.base}..HEAD"])
                    rc_ok = cli_main(["--repo", REPO, "--config-source", "file", "--keys", str(keys_file), "--policy", str(pol_file), "gate", f"{self.base}..HEAD~1"])
                finally:
                    sys.stdout = old
        finally:
            os.chdir(cwd)
        self.assertEqual((rc_fail, rc_ok), (1, 0))

    def test_pr_cannot_trust_its_own_key(self):
        """Trust config is read from the merge's first parent, not from the PR."""
        cfg = Path(self.dir, ".yubikey-pr-gate")
        cfg.mkdir()
        (cfg / "policy.json").write_text(json.dumps({"protected_paths": ["infra/**", ".yubikey-pr-gate/**"], "repository": REPO}))
        (cfg / "trusted-keys.json").write_text(json.dumps({"keys": [ALICE.trusted_entry()]}))
        self.git("add", ".")
        self.git("commit", "-qm", "bootstrap trust config")
        base = self.rev("HEAD")

        # Attacker PR: adds Mallory's key and signs with it.
        self.git("checkout", "-qb", "feature")
        (cfg / "trusted-keys.json").write_text(json.dumps({"keys": [ALICE.trusted_entry(), MALLORY.trusted_entry()]}))
        self.write("infra/main.tf", "backdoor\n")
        self.git("add", ".")
        self.git("commit", "-qm", "add key")
        head = self.rev("HEAD")
        self.git("checkout", "-q", "main")
        self.git("merge", "--no-ff", "-q", "feature", "-m", "Merge pull request #9\n\n" + MALLORY.trailers(REPO, 9, head))

        loader = git_config_loader(".yubikey-pr-gate/trusted-keys.json", ".yubikey-pr-gate/policy.json", cwd=self.dir)
        r = verify_commit("HEAD", None, None, cwd=self.dir, config_loader=loader)
        self.assertFalse(r.ok)
        self.assertTrue(any("not in the trusted key list" in e for e in r.errors), r.errors)

        # The same PR approved by an already-trusted reviewer passes.
        self.git("reset", "-q", "--hard", base)
        self.git("merge", "--no-ff", "-q", head, "-m", "Merge pull request #9\n\n" + ALICE.trailers(REPO, 9, head))
        r = verify_commit("HEAD", None, None, cwd=self.dir, config_loader=loader)
        self.assertTrue(r.ok, r.errors)

        # --since-adoption gates everything after the bootstrap commit.
        rng = adoption_range(".yubikey-pr-gate/trusted-keys.json", cwd=self.dir)
        self.assertEqual(rng, f"{base}..HEAD")
        self.assertTrue(all(r.ok for r in gate_range(rng, None, None, cwd=self.dir, config_loader=loader)))

        # Deleting the trust config needs a signature, and the anchor does not move.
        self.git("rm", "-rq", ".yubikey-pr-gate")
        self.git("commit", "-qm", "drop gate")
        self.write("infra/later.tf", "x\n")
        self.git("add", ".")
        self.git("commit", "-qm", "later")
        self.assertEqual(adoption_range(".yubikey-pr-gate/trusted-keys.json", cwd=self.dir), f"{base}..HEAD")
        res = gate_range(f"{base}..HEAD", None, None, cwd=self.dir, config_loader=loader)
        self.assertEqual([r.ok for r in res], [True, False, False])

        # Root commit / missing config is a hard failure, not a silent pass.
        r = verify_commit(self.base, None, None, cwd=self.dir, config_loader=loader, force=True)
        self.assertFalse(r.ok)


if __name__ == "__main__":
    unittest.main()
