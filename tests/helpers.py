"""Test-only helpers that build signed responses exactly as docs/DESIGN.md describes.

This is a small reference "server side" so the validator can be tested before
the real signer and networking exist (the spec asks for offline tests first).
"""
from __future__ import annotations

import base64

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from dnssec.canonical import canonical
from dnssec.validator import ALGORITHM, public_key_id

# A fixed "current time" so the tests never depend on the real clock.
ISSUED_AT = 1_764_300_000
VALIDITY = 300


def new_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def public_pem(private_key) -> str:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def make_query(name="www.example.com", record_type="A",
               transaction_id="9f2c1a7e", nonce="Qm3x0fZr8pH0cJm1kL2v9w") -> dict:
    return {
        "type": "DNS_QUERY",
        "transaction_id": transaction_id,
        "nonce": nonce,
        "name": name,
        "record_type": record_type,
    }


def sign(private_key, answer: dict, key_id: str, inception: int, expiration: int) -> str:
    data = canonical(answer, key_id, inception, expiration)
    signature = private_key.sign(data, ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(signature).decode("ascii")


def resign(response: dict, private_key) -> dict:
    """Re-sign a (possibly modified) response with `private_key`, as an attacker would."""
    rrsig = response["rrsig"]
    rrsig["signature"] = sign(private_key, response["answer"], rrsig["key_id"],
                              rrsig["inception"], rrsig["expiration"])
    return response


def make_response(private_key, query: dict, address="192.168.1.10", ttl=300,
                  issued_at=ISSUED_AT, validity=VALIDITY) -> dict:
    key_id = public_key_id(private_key.public_key())
    inception, expiration = issued_at, issued_at + validity
    answer = {
        "name": query["name"],
        "record_type": query["record_type"],
        "address": address,
        "ttl": ttl,
    }
    return {
        "type": "DNS_RESPONSE",
        "transaction_id": query["transaction_id"],
        "nonce": query["nonce"],
        "status": "SUCCESS",
        "question": {"name": query["name"], "record_type": query["record_type"]},
        "answer": answer,
        "rrsig": {
            "algorithm": ALGORITHM,
            "key_id": key_id,
            "inception": inception,
            "expiration": expiration,
            "signature": sign(private_key, answer, key_id, inception, expiration),
        },
        "dnskey": {"key_id": key_id, "public_key_pem": public_pem(private_key)},
    }
