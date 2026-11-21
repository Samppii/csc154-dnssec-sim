"""Round trip: the real signer's rrsig must pass Swechha's validator unchanged."""
from dnssec.keys import key_id
from dnssec.signer import sign_record
from dnssec.validator import ALGORITHM, validate_response
from tests.helpers import ISSUED_AT, make_response

NOW = ISSUED_AT + 10


def signed_response(server_key, query, **sign_kwargs):
    """A response whose rrsig comes from the real signer."""
    response = make_response(server_key, query)
    response["rrsig"] = sign_record(response["answer"], server_key, key_id(server_key.public_key()),
                                    **sign_kwargs)
    return response


def test_rrsig_shape(server_key):
    record = {"name": "www.example.com", "record_type": "A", "address": "192.168.1.10", "ttl": 300}
    rrsig = sign_record(record, server_key, key_id(server_key.public_key()), 300, now=ISSUED_AT)
    assert set(rrsig) == {"algorithm", "key_id", "inception", "expiration", "signature"}
    assert rrsig["algorithm"] == ALGORITHM
    assert (rrsig["inception"], rrsig["expiration"]) == (ISSUED_AT, ISSUED_AT + 300)


def test_real_signer_passes_the_validator(server_key, query, trust_anchor):
    response = signed_response(server_key, query, validity_seconds=300, now=ISSUED_AT)
    result = validate_response(response, query, trust_anchor, now=NOW)
    assert result.ok, result.reason
    assert result.address == "192.168.1.10"


def test_signature_covers_the_record(server_key, query, trust_anchor):
    response = signed_response(server_key, query, validity_seconds=300, now=ISSUED_AT)
    response["answer"]["address"] = "6.6.6.6"
    assert "invalid signature" in validate_response(response, query, trust_anchor, now=NOW).reason


def test_validity_window_is_honoured(server_key, query, trust_anchor):
    response = signed_response(server_key, query, validity_seconds=5, now=ISSUED_AT)
    assert validate_response(response, query, trust_anchor, now=ISSUED_AT + 5).ok
    assert "expired" in validate_response(response, query, trust_anchor, now=ISSUED_AT + 6).reason


def test_defaults_to_the_current_time(server_key, query, trust_anchor):
    response = signed_response(server_key, query)
    assert validate_response(response, query, trust_anchor).ok
