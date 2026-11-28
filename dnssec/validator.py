"""Client-side validation of DNS responses.

`validate_response()` runs the checks from docs/DESIGN.md section 6 in order and
stops at the first failure. It never raises on bad input: anything that arrives
over the network is untrusted, so a malformed response is simply rejected.

The client must only show `result.address` when `result.ok` is True.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .canonical import canonical, normalize_name, normalize_type

ALGORITHM = "ECDSA-P256-SHA256"
CLOCK_SKEW_SECONDS = 30


# --------------------------------------------------------------------------- #
# Key fingerprint / trust anchor
# --------------------------------------------------------------------------- #
def public_key_id(public_key) -> str:
    """Key ID = SHA-256 of the public key's DER SubjectPublicKeyInfo, as hex.

    The server's key_id and the client's trust anchor are both this value, so
    the server side (dnssec/keys.py) should import and reuse this function.
    """
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def normalize_trust_anchor(trust_anchor: str) -> str:
    """Return the anchor as 64 lowercase hex chars, or raise ValueError."""
    if not isinstance(trust_anchor, str):
        raise ValueError("trust anchor must be a string")
    anchor = trust_anchor.strip().lower()
    if len(anchor) != 64 or any(c not in "0123456789abcdef" for c in anchor):
        raise ValueError("trust anchor must be 64 hex characters (a SHA-256 fingerprint)")
    return anchor


def load_trust_anchor(path: str | Path) -> str:
    """Read client_config/trust_anchor.txt (one line: the key ID)."""
    return normalize_trust_anchor(Path(path).read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- #
# Result types
# --------------------------------------------------------------------------- #
@dataclass
class Check:
    """One line of validation output, e.g. ✅ txid matches / ❌ nonce mismatch."""

    name: str
    passed: bool
    message: str


@dataclass
class ValidationResult:
    """Outcome of validate_response(): every check run, the server status, and the address if trusted."""

    checks: list[Check] = field(default_factory=list)
    status: str | None = None
    address: str | None = None  # set only when every check passed

    @property
    def ok(self) -> bool:
        """True only when an address was accepted and every check passed."""
        return self.address is not None and all(c.passed for c in self.checks)

    @property
    def reason(self) -> str | None:
        """Message of the first failed check, or None if everything passed."""
        for check in self.checks:
            if not check.passed:
                return check.message
        return None


# --------------------------------------------------------------------------- #
# Validation pipeline
# --------------------------------------------------------------------------- #
def _get_dict(container, key):
    value = container.get(key) if isinstance(container, dict) else None
    return value if isinstance(value, dict) else None


def _same_name(a, b) -> bool:
    try:
        return normalize_name(a) == normalize_name(b)
    except ValueError:
        return False


def _same_type(a, b) -> bool:
    try:
        return normalize_type(a) == normalize_type(b)
    except ValueError:
        return False


def _is_ipv4(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def _is_uint(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _printable(text: str) -> str:
    """Drop control/format characters from server-supplied text before it is shown.

    Removes every Unicode "C*" character (ESC, CR/LF, BEL, bidi overrides, lone
    surrogates, ...) so a malicious server can't inject terminal escapes or fake
    extra output lines through `status` or `error`.
    """
    return "".join(ch for ch in text if not unicodedata.category(ch).startswith("C"))


def validate_response(response, query: dict, trust_anchor: str, now: int | None = None) -> ValidationResult:
    """Validate a DNS_RESPONSE against the query we sent and our trust anchor.

    Args:
        response: the decoded JSON response (untrusted; may be anything).
        query: the DNS_QUERY dict this client sent (transaction_id, nonce, name, record_type).
        trust_anchor: hex SHA-256 fingerprint of the server's public key.
        now: current Unix time; defaults to time.time(). Tests pass a fixed value.
    """
    result = ValidationResult()
    if now is None:
        now = int(time.time())

    def check(name: str, passed: bool, ok_message: str, fail_message: str) -> bool:
        result.checks.append(Check(name, passed, ok_message if passed else fail_message))
        return passed

    try:
        anchor = normalize_trust_anchor(trust_anchor)
    except ValueError as exc:
        check("client config", False, "", f"client trust anchor is invalid: {exc}")
        return result

    # 1. message type
    if not check("message type",
                 isinstance(response, dict) and response.get("type") == "DNS_RESPONSE",
                 "message type is DNS_RESPONSE", "bad message type"):
        return result

    # 2. transaction ID
    if not check("transaction id",
                 response.get("transaction_id") == query.get("transaction_id"),
                 "txid matches", "transaction ID mismatch"):
        return result

    # 3. nonce
    if not check("nonce",
                 response.get("nonce") == query.get("nonce"),
                 "nonce matches", "nonce mismatch (possible replay)"):
        return result

    # 4. question echoes what we asked
    question = _get_dict(response, "question")
    if not check("question",
                 question is not None
                 and _same_name(question.get("name"), query.get("name"))
                 and _same_type(question.get("record_type"), query.get("record_type")),
                 "question matches", "question mismatch"):
        return result

    # 5. status
    status = response.get("status")
    # status and error are unsigned server text: strip control chars before display
    result.status = _printable(status) if isinstance(status, str) else None
    if status != "SUCCESS":
        error = response.get("error")
        error = _printable(error) if isinstance(error, str) else ""
        detail = f": {error}" if error else ""
        check("status", False, "", f"server returned {result.status or 'an invalid status'}{detail}")
        return result
    check("status", True, "status is SUCCESS", "")

    # 6. answer is well-formed and answers our question
    answer = _get_dict(response, "answer")
    if not check("answer",
                 answer is not None
                 and _same_name(answer.get("name"), query.get("name"))
                 and _same_type(answer.get("record_type"), query.get("record_type"))
                 and _is_ipv4(answer.get("address"))
                 and _is_uint(answer.get("ttl")),
                 "answer matches question", "answer does not match question"):
        return result

    # 7. signature present (unsigned responses are never accepted)
    rrsig = _get_dict(response, "rrsig")
    signature_b64 = rrsig.get("signature") if rrsig else None
    if not check("signature present",
                 isinstance(signature_b64, str) and signature_b64 != "",
                 "response is signed", "unsigned response rejected"):
        return result

    # 8. public key in the response matches our trust anchor
    dnskey = _get_dict(response, "dnskey")
    pem = dnskey.get("public_key_pem") if dnskey else None
    public_key = None
    fingerprint = None
    if isinstance(pem, str):
        try:
            public_key = serialization.load_pem_public_key(pem.encode("utf-8"))
            fingerprint = public_key_id(public_key)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            public_key = None
    if not check("trust anchor",
                 fingerprint is not None and hmac.compare_digest(fingerprint, anchor),
                 "public key matches trust anchor",
                 "untrusted key (fingerprint ≠ trust anchor)"):
        return result

    # 9. the signature claims to be made by that same key
    key_id = rrsig.get("key_id")
    if not check("key id",
                 isinstance(key_id, str)
                 # lowercase only, no strip: must match what canonical() signs.
                 # compare bytes: compare_digest raises TypeError on non-ASCII str, and
                 # "replace" keeps lone surrogates from raising UnicodeEncodeError
                 and hmac.compare_digest(key_id.lower().encode("utf-8", "replace"), anchor.encode("ascii")),
                 "key ID matches trust anchor", "key ID mismatch"):
        return result

    # 10. rebuild the canonical record and verify the signature
    inception, expiration = rrsig.get("inception"), rrsig.get("expiration")
    signature_ok = False
    fail_message = "invalid signature (data was modified)"
    if rrsig.get("algorithm") != ALGORITHM:
        fail_message = f"unsupported signature algorithm (expected {ALGORITHM})"
    elif not (isinstance(public_key, ec.EllipticCurvePublicKey)
              and isinstance(public_key.curve, ec.SECP256R1)):
        fail_message = "trusted key is not an ECDSA P-256 key"
    else:
        try:
            signature = base64.b64decode(signature_b64, validate=True)
            data = canonical(answer, key_id, inception, expiration)
            public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
            signature_ok = True
        except (binascii.Error, ValueError, InvalidSignature):
            signature_ok = False
    if not check("signature", signature_ok, "signature valid", fail_message):
        return result

    # 11. validity window (inception/expiration are signed, so now they're trusted)
    if expiration < inception:
        check("validity", False, "", "invalid validity window")
        return result
    if now < inception - CLOCK_SKEW_SECONDS:
        check("validity", False, "", "signature not yet valid")
        return result
    if now > expiration:
        check("validity", False, "", "signature expired (stale)")
        return result
    check("validity", True, f"signature valid for {expiration - now} more seconds", "")

    result.address = answer["address"]
    return result
