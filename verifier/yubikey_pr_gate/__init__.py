"""Hardware-backed (YubiKey / WebAuthn) human review signatures in git commit messages."""

from .core import Expected, GateError, Policy, load_trusted_keys, verify_message, verify_token

__all__ = ["Expected", "GateError", "Policy", "load_trusted_keys", "verify_message", "verify_token"]
__version__ = "0.1.0"
