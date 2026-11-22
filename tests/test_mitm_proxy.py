"""Every MITM mode must be caught by Swechha's validator, with the right reason and no address."""
import copy
import json
import socket
import socketserver
import struct
import threading

import pytest

from dnssec.protocol import MAX_MESSAGE, make_query, recv_msg, send_msg
from dnssec.validator import validate_response
from dnssec.zone import load_zone
from mitm_proxy import MODES, MITMProxy, Tamperer, parse_upstream
from server import DNSServer

EXPECTED = {
    "modify-ip": "invalid signature",
    "modify-name": "answer does not match question",
    "corrupt-sig": "invalid signature",
    "key-substitution": "untrusted key",
    "wrong-txid": "transaction ID mismatch",
    "wrong-nonce": "nonce mismatch",
    "strip-signature": "unsigned response rejected",
}


@pytest.fixture
def dns(server_key):
    """A DNSServer that is bound but not serving; tests call respond() directly."""
    return DNSServer(("127.0.0.1", 0), load_zone(), server_key, validity=300)


def exchange(dns, name="www.example.com"):
    """A fresh query and the server's untampered response to it."""
    query = make_query(name)
    return query, dns.respond(query)


def test_all_nine_modes_exist():
    assert set(MODES) == {"pass", "modify-ip", "modify-name", "corrupt-sig", "key-substitution",
                          "replay-stale", "wrong-txid", "wrong-nonce", "strip-signature"}


def test_pass_changes_nothing(dns, trust_anchor):
    query, response = exchange(dns)
    tampered, note = Tamperer("pass")(copy.deepcopy(response))
    assert tampered == response and note
    assert validate_response(tampered, query, trust_anchor).ok


@pytest.mark.parametrize("mode", sorted(EXPECTED))
def test_attack_is_rejected(dns, trust_anchor, mode):
    query, response = exchange(dns)
    tampered, note = Tamperer(mode)(response)
    assert note  # proxy says what it changed
    result = validate_response(tampered, query, trust_anchor)
    assert not result.ok and result.address is None
    assert EXPECTED[mode] in result.reason


def test_key_substitution_really_re_signs_with_the_attacker_key(dns, trust_anchor):
    from dnssec.keys import key_id
    tamperer = Tamperer("key-substitution")
    query, response = exchange(dns)
    tampered, _ = tamperer(response)
    attacker_id = key_id(tamperer.attacker_key.public_key())
    assert tampered["rrsig"]["key_id"] == tampered["dnskey"]["key_id"] == attacker_id
    # Without the trust anchor, the forgery would pass: only the pinned anchor stops it.
    assert validate_response(tampered, query, attacker_id).ok


def test_replay_stale(dns, trust_anchor):
    tamperer = Tamperer("replay-stale")
    first_query, first = exchange(dns)
    captured, note = tamperer(copy.deepcopy(first))
    assert captured == first and "captured" in note
    later_query, later = exchange(dns)
    replayed, note = tamperer(later)
    assert "replayed" in note
    assert replayed["rrsig"] == first["rrsig"]
    assert (replayed["transaction_id"], replayed["nonce"]) == (later_query["transaction_id"], later_query["nonce"])
    after_expiry = first["rrsig"]["expiration"] + 1
    result = validate_response(replayed, later_query, trust_anchor, now=after_expiry)
    assert not result.ok and result.address is None and "expired" in result.reason


@pytest.mark.parametrize("mode", sorted(set(MODES) - {"pass"}))
def test_error_responses_pass_through_without_crashing(dns, mode):
    _, response = exchange(dns, "nope.example.com")
    tampered, note = Tamperer(mode)(copy.deepcopy(response))
    assert tampered["status"] == "NXDOMAIN" and note


@pytest.mark.parametrize("text, expected", [
    ("8053", ("127.0.0.1", 8053)),
    ("127.0.0.1:9000", ("127.0.0.1", 9000)),
])
def test_parse_upstream(text, expected):
    assert parse_upstream(text) == expected


# --------------------------------------------------------------------------- #
# Over real sockets: client -> proxy -> server
# --------------------------------------------------------------------------- #
@pytest.fixture
def chain(dns):
    """Start dns, then return a function that starts a proxy in front of it."""
    started = []

    def run(srv):
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        started.append(srv)
        return srv

    run(dns)
    yield lambda mode: run(MITMProxy(("127.0.0.1", 0), dns.server_address, mode))
    for srv in started:
        srv.shutdown()
        srv.server_close()


def ask(address, query):
    """Send one query to address and return the reply."""
    with socket.create_connection(address, timeout=5) as sock:
        send_msg(sock, query)
        return recv_msg(sock)


def test_pass_through_proxy_validates(chain, trust_anchor):
    proxy = chain("pass")
    query = make_query("mail.example.com")
    result = validate_response(ask(proxy.server_address, query), query, trust_anchor)
    assert result.ok and result.address == "192.168.1.20"


def test_modify_ip_through_proxy_is_rejected(chain, trust_anchor, capsys):
    proxy = chain("modify-ip")
    query = make_query("www.example.com")
    result = validate_response(ask(proxy.server_address, query), query, trust_anchor)
    assert not result.ok and "invalid signature" in result.reason
    assert "192.168.1.10 -> 6.6.6.6" in capsys.readouterr().out


# --------------------------------------------------------------------------- #
# A broken upstream must not crash the proxy thread (#19)
# --------------------------------------------------------------------------- #
def frame(body: bytes) -> bytes:
    """Wrap body in a 4-byte length prefix."""
    return struct.pack(">I", len(body)) + body


BAD_UPSTREAM_REPLIES = {
    "success_without_answer": frame(json.dumps({"status": "SUCCESS"}).encode()),
    "answer_not_an_object": frame(json.dumps({"status": "SUCCESS", "answer": "x", "rrsig": {}}).encode()),
    "deeply_nested": frame(b"[" * 30_000 + b"]" * 30_000),
    "not_json": frame(b"\xff\xfe garbage"),
    "oversized": struct.pack(">I", MAX_MESSAGE + 1),
}


@pytest.mark.parametrize("reply", sorted(BAD_UPSTREAM_REPLIES))
def test_malformed_upstream_reply_is_dropped_and_logged(reply, monkeypatch, capsys):
    class BadUpstream(socketserver.BaseRequestHandler):
        def handle(self):
            recv_msg(self.request)
            self.request.sendall(BAD_UPSTREAM_REPLIES[reply])

    crashes = []
    monkeypatch.setattr(MITMProxy, "handle_error", lambda self, req, addr: crashes.append(addr))
    upstream = socketserver.TCPServer(("127.0.0.1", 0), BadUpstream)
    proxy = MITMProxy(("127.0.0.1", 0), upstream.server_address, "modify-ip")
    for srv in (upstream, proxy):
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    try:
        assert ask(proxy.server_address, make_query("www.example.com")) is None
    finally:
        for srv in (proxy, upstream):
            srv.shutdown()
            srv.server_close()
    assert crashes == []
    assert "[MITM] dropped connection" in capsys.readouterr().out
