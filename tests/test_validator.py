"""Offline validation tests: no networking (the spec requires these first).

Covers: valid signature, modified name / type / IP, incorrect key, key
substitution, corrupted signature, expired / not-yet-valid, missing signature,
plus the transaction ID / nonce / question checks the client will rely on.
"""
import base64
import copy
import json

import pytest

from dnssec.validator import (
    CLOCK_SKEW_SECONDS,
    load_trust_anchor,
    public_key_id,
    validate_response,
)
from tests.helpers import ISSUED_AT, VALIDITY, make_query, make_response, public_pem, resign

NOW = ISSUED_AT + 10  # shortly after the server signed the response


def assert_rejected(result, reason_contains):
    assert not result.ok
    assert result.address is None, "an address must never be returned on failure"
    assert reason_contains in result.reason
    # validation stops at the first failure, so the failed check is the last one
    assert not result.checks[-1].passed
    assert all(c.passed for c in result.checks[:-1])


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #
def test_valid_response_is_accepted(response, query, trust_anchor):
    result = validate_response(response, query, trust_anchor, now=NOW)
    assert result.ok, result.reason
    assert result.address == "192.168.1.10"
    assert result.reason is None
    assert len(result.checks) == 11
    assert all(c.passed for c in result.checks)


def test_mail_record_is_accepted(server_key, trust_anchor):
    query = make_query(name="mail.example.com")
    response = make_response(server_key, query, address="192.168.1.20")
    result = validate_response(response, query, trust_anchor, now=NOW)
    assert result.ok and result.address == "192.168.1.20"


def test_trust_anchor_is_case_and_whitespace_insensitive(response, query, trust_anchor):
    result = validate_response(response, query, f"  {trust_anchor.upper()}\n", now=NOW)
    assert result.ok


# --------------------------------------------------------------------------- #
# Tampering: every case must be rejected with no address
# --------------------------------------------------------------------------- #
def modify_ip(r, keys):
    r["answer"]["address"] = "6.6.6.6"


def modify_ttl(r, keys):
    r["answer"]["ttl"] = 86400


def extend_expiration(r, keys):
    r["rrsig"]["expiration"] += 3600


def move_inception(r, keys):
    r["rrsig"]["inception"] -= 3600


def corrupt_signature(r, keys):
    sig = bytearray(base64.b64decode(r["rrsig"]["signature"]))
    sig[len(sig) // 2] ^= 0x01
    r["rrsig"]["signature"] = base64.b64encode(bytes(sig)).decode()


def signature_not_base64(r, keys):
    r["rrsig"]["signature"] = "not base64!!"


def signed_with_wrong_key(r, keys):
    # Attacker changes the IP and signs with their own key, but keeps the
    # server's public key + key ID in the response.
    r["answer"]["address"] = "6.6.6.6"
    resign(r, keys["attacker"])


def key_substitution(r, keys):
    # Attacker re-signs with their own key AND ships their own public key.
    attacker = keys["attacker"]
    attacker_id = public_key_id(attacker.public_key())
    r["answer"]["address"] = "6.6.6.6"
    r["rrsig"]["key_id"] = attacker_id
    r["dnskey"] = {"key_id": attacker_id, "public_key_pem": public_pem(attacker)}
    resign(r, attacker)


def key_id_changed(r, keys):
    r["rrsig"]["key_id"] = public_key_id(keys["attacker"].public_key())


def key_id_non_ascii(r, keys):
    r["rrsig"]["key_id"] = "\u00e9" * 64


def key_id_lone_surrogate(r, keys):
    r["rrsig"]["key_id"] = json.loads('"\\ud800"')  # valid JSON, not encodable as UTF-8


def missing_signature(r, keys):
    del r["rrsig"]["signature"]


def empty_signature(r, keys):
    r["rrsig"]["signature"] = ""


def missing_rrsig(r, keys):
    del r["rrsig"]


def missing_public_key(r, keys):
    del r["dnskey"]


def garbage_public_key(r, keys):
    r["dnskey"]["public_key_pem"] = "-----BEGIN PUBLIC KEY-----\nnope\n-----END PUBLIC KEY-----\n"


def wrong_algorithm(r, keys):
    r["rrsig"]["algorithm"] = "RSA-PSS-SHA256"


def modify_answer_name(r, keys):
    r["answer"]["name"] = "mail.example.com"


def modify_answer_type(r, keys):
    r["answer"]["record_type"] = "AAAA"


def wrong_txid(r, keys):
    r["transaction_id"] = "deadbeef"


def wrong_nonce(r, keys):
    r["nonce"] = "some-other-nonce"


def wrong_question(r, keys):
    r["question"]["name"] = "evil.example.com"


def wrong_message_type(r, keys):
    r["type"] = "DNS_QUERY"


def ttl_is_a_string(r, keys):
    r["answer"]["ttl"] = "300"


def address_not_an_ip(r, keys):
    r["answer"]["address"] = "evil.example.com"


TAMPER_CASES = [
    (modify_ip, "invalid signature"),
    (modify_ttl, "invalid signature"),
    (extend_expiration, "invalid signature"),
    (move_inception, "invalid signature"),
    (corrupt_signature, "invalid signature"),
    (signature_not_base64, "invalid signature"),
    (signed_with_wrong_key, "invalid signature"),
    (key_substitution, "untrusted key"),
    (key_id_changed, "key ID mismatch"),
    (key_id_non_ascii, "key ID mismatch"),
    (key_id_lone_surrogate, "key ID mismatch"),
    (missing_signature, "unsigned response rejected"),
    (empty_signature, "unsigned response rejected"),
    (missing_rrsig, "unsigned response rejected"),
    (missing_public_key, "untrusted key"),
    (garbage_public_key, "untrusted key"),
    (wrong_algorithm, "unsupported signature algorithm"),
    (modify_answer_name, "answer does not match question"),
    (modify_answer_type, "answer does not match question"),
    (wrong_txid, "transaction ID mismatch"),
    (wrong_nonce, "nonce mismatch"),
    (wrong_question, "question mismatch"),
    (wrong_message_type, "bad message type"),
    (ttl_is_a_string, "answer does not match question"),
    (address_not_an_ip, "answer does not match question"),
]


@pytest.mark.parametrize("tamper, reason", TAMPER_CASES, ids=[t.__name__ for t, _ in TAMPER_CASES])
def test_tampered_response_is_rejected(tamper, reason, response, query, trust_anchor, attacker_key):
    tamper(response, {"attacker": attacker_key})
    assert_rejected(validate_response(response, query, trust_anchor, now=NOW), reason)


def test_relabelled_record_fails_signature(server_key, trust_anchor):
    """Client asks for mail; attacker returns www's genuine signed record relabelled as mail.

    Every field the client compares now matches, so only the signature catches it.
    """
    www = make_response(server_key, make_query(name="www.example.com"))
    mail_query = make_query(name="mail.example.com")
    forged = copy.deepcopy(www)
    forged["question"]["name"] = "mail.example.com"
    forged["answer"]["name"] = "mail.example.com"
    assert_rejected(validate_response(forged, mail_query, trust_anchor, now=NOW), "invalid signature")


def test_relabelled_record_type_fails_signature(server_key, trust_anchor):
    """Same idea for the record type: an A record relabelled as AAAA."""
    a_record = make_response(server_key, make_query(record_type="A"))
    aaaa_query = make_query(record_type="AAAA")
    forged = copy.deepcopy(a_record)
    forged["question"]["record_type"] = "AAAA"
    forged["answer"]["record_type"] = "AAAA"
    assert_rejected(validate_response(forged, aaaa_query, trust_anchor, now=NOW), "invalid signature")


def test_unsupported_curve_in_dnskey_is_rejected_without_crashing(response, query, trust_anchor, server_key):
    """A well-formed SPKI naming a curve the library does not support must be rejected, not crash."""
    from cryptography.hazmat.primitives import serialization
    der = server_key.public_key().public_bytes(serialization.Encoding.DER,
                                               serialization.PublicFormat.SubjectPublicKeyInfo)
    p256_oid, unknown_curve_oid = bytes.fromhex("2a8648ce3d030107"), bytes.fromhex("2a8648ce3d030109")
    bad = der.replace(p256_oid, unknown_curve_oid)
    response["dnskey"]["public_key_pem"] = (
        "-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(bad).decode() + "-----END PUBLIC KEY-----\n")
    assert_rejected(validate_response(response, query, trust_anchor, now=NOW), "untrusted key")


def test_response_signed_for_a_different_trust_anchor_is_rejected(response, query, attacker_key):
    other_anchor = public_key_id(attacker_key.public_key())
    assert_rejected(validate_response(response, query, other_anchor, now=NOW), "untrusted key")


def test_key_id_with_surrounding_whitespace_is_rejected_at_key_id_check(response, query, trust_anchor):
    """Check 9 and canonical() must treat key_id the same way: no stripping in either."""
    response["rrsig"]["key_id"] = " " + response["rrsig"]["key_id"]
    assert_rejected(validate_response(response, query, trust_anchor, now=NOW), "key ID mismatch")


def test_uppercase_key_id_is_accepted(response, query, trust_anchor):
    """Both check 9 and canonical() lowercase key_id, so case alone changes nothing."""
    response["rrsig"]["key_id"] = response["rrsig"]["key_id"].upper()
    assert validate_response(response, query, trust_anchor, now=NOW).ok


def test_trusted_key_that_is_not_p256_is_rejected(response, query):
    """If the client is (mis)configured to trust a non-P-256 key, nothing is accepted."""
    from cryptography.hazmat.primitives.asymmetric import ec
    p384 = ec.generate_private_key(ec.SECP384R1())
    p384_id = public_key_id(p384.public_key())
    response["rrsig"]["key_id"] = p384_id
    response["dnskey"] = {"key_id": p384_id, "public_key_pem": public_pem(p384)}
    assert_rejected(validate_response(response, query, p384_id, now=NOW),
                    "trusted key is not an ECDSA P-256 key")


# --------------------------------------------------------------------------- #
# Validity window (stale / replayed data)
# --------------------------------------------------------------------------- #
def test_expired_signature_is_rejected(response, query, trust_anchor):
    later = ISSUED_AT + VALIDITY + 1
    assert_rejected(validate_response(response, query, trust_anchor, now=later), "expired")


def test_signature_valid_until_the_last_second(response, query, trust_anchor):
    assert validate_response(response, query, trust_anchor, now=ISSUED_AT + VALIDITY).ok


def test_not_yet_valid_signature_is_rejected(response, query, trust_anchor):
    too_early = ISSUED_AT - CLOCK_SKEW_SECONDS - 1
    assert_rejected(validate_response(response, query, trust_anchor, now=too_early), "not yet valid")


def test_small_clock_skew_is_allowed(response, query, trust_anchor):
    slightly_early = ISSUED_AT - CLOCK_SKEW_SECONDS + 1
    assert validate_response(response, query, trust_anchor, now=slightly_early).ok


def test_replayed_old_response_with_fresh_ids_is_rejected_once_stale(server_key, trust_anchor):
    """Txid/nonce aren't signed, so an attacker can copy them onto an old capture.
    The signed validity window still stops it."""
    old = make_response(server_key, make_query(), issued_at=ISSUED_AT - 3600)
    new_query = make_query(transaction_id="0badc0de", nonce="fresh-nonce")
    old["transaction_id"], old["nonce"] = new_query["transaction_id"], new_query["nonce"]
    assert_rejected(validate_response(old, new_query, trust_anchor, now=NOW), "expired")


def test_expiration_before_inception_is_rejected_even_with_valid_signature(server_key, trust_anchor, query):
    """The server signed a backwards window; the signature is fine but the window is not."""
    backwards = make_response(server_key, query, validity=-60)
    assert_rejected(validate_response(backwards, query, trust_anchor, now=NOW), "invalid validity window")


# --------------------------------------------------------------------------- #
# Error responses and malformed input
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("status", ["NXDOMAIN", "NOTIMP", "FORMERR", "SERVFAIL"])
def test_error_status_gives_no_address(status, query, trust_anchor):
    error_response = {
        "type": "DNS_RESPONSE",
        "transaction_id": query["transaction_id"],
        "nonce": query["nonce"],
        "status": status,
        "question": {"name": query["name"], "record_type": query["record_type"]},
        "error": "name does not exist in zone",
    }
    result = validate_response(error_response, query, trust_anchor, now=NOW)
    assert_rejected(result, f"server returned {status}")
    assert result.status == status


def test_control_characters_in_error_are_stripped(query, trust_anchor):
    """A malicious server must not be able to inject terminal escapes via `error` or `status`."""
    error_response = {
        "type": "DNS_RESPONSE",
        "transaction_id": query["transaction_id"],
        "nonce": query["nonce"],
        "status": "NXDOMAIN\x1b[2J",
        "question": {"name": query["name"], "record_type": query["record_type"]},
        "error": "no such name\x1b[31m\r\nFAKE: 6.6.6.6\x07‮",
    }
    result = validate_response(error_response, query, trust_anchor, now=NOW)
    assert_rejected(result, "server returned NXDOMAIN[2J: no such name[31mFAKE: 6.6.6.6")
    assert result.status == "NXDOMAIN[2J"
    for text in (result.reason, result.status):
        assert not any(ch in text for ch in "\x1b\r\n\x07‮")


def test_success_status_with_address_but_no_signature_is_rejected(query, trust_anchor):
    unsigned = {
        "type": "DNS_RESPONSE",
        "transaction_id": query["transaction_id"],
        "nonce": query["nonce"],
        "status": "SUCCESS",
        "question": {"name": query["name"], "record_type": query["record_type"]},
        "answer": {"name": query["name"], "record_type": "A", "address": "6.6.6.6", "ttl": 300},
    }
    assert_rejected(validate_response(unsigned, query, trust_anchor, now=NOW), "unsigned response rejected")


@pytest.mark.parametrize("garbage", [None, [], "DNS_RESPONSE", 42, {}])
def test_garbage_is_rejected_without_crashing(garbage, query, trust_anchor):
    assert_rejected(validate_response(garbage, query, trust_anchor, now=NOW), "bad message type")


@pytest.mark.parametrize("field", ["question", "answer", "rrsig", "dnskey"])
def test_section_of_wrong_type_is_rejected_without_crashing(field, response, query, trust_anchor):
    response[field] = "not a dict"
    result = validate_response(response, query, trust_anchor, now=NOW)
    assert not result.ok and result.address is None


def test_invalid_client_trust_anchor_rejects_everything(response, query):
    result = validate_response(response, query, "not-a-fingerprint", now=NOW)
    assert_rejected(result, "trust anchor is invalid")
    assert result.checks[-1].name == "client config"  # not confused with check 8 ("trust anchor")


def test_load_trust_anchor(tmp_path, trust_anchor):
    path = tmp_path / "trust_anchor.txt"
    path.write_text(trust_anchor.upper() + "\n", encoding="utf-8")
    assert load_trust_anchor(path) == trust_anchor
