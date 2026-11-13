import socket
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from dnssec.protocol import make_query, recv_msg, send_msg
from dnssec.validator import validate_response
from dnssec.zone import load_zone
from server import DNSServer


@pytest.fixture
def running_server(server_key):
    srv = DNSServer(("127.0.0.1", 0), load_zone(), server_key, validity=300)
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def ask(srv, query):
    with socket.create_connection(srv.server_address, timeout=5) as sock:
        send_msg(sock, query)
        return recv_msg(sock)


def test_signed_answer_validates(running_server, trust_anchor):
    query = make_query("www.example.com")
    result = validate_response(ask(running_server, query), query, trust_anchor)
    assert result.ok, result.reason
    assert result.address == "192.168.1.10"


def test_echoes_txid_and_nonce(running_server):
    query = make_query("mail.example.com")
    response = ask(running_server, query)
    assert (response["transaction_id"], response["nonce"]) == (query["transaction_id"], query["nonce"])


def test_response_never_contains_private_key(running_server):
    assert "PRIVATE" not in repr(ask(running_server, make_query("www.example.com")))


def test_many_clients_at_once(running_server, trust_anchor):
    queries = [make_query(n) for n in ["www.example.com", "mail.example.com"] * 10]
    with ThreadPoolExecutor(max_workers=20) as pool:
        responses = list(pool.map(lambda q: ask(running_server, q), queries))
    results = [validate_response(r, q, trust_anchor) for r, q in zip(responses, queries)]
    assert all(r.ok for r in results)
    assert {r.address for r in results} == {"192.168.1.10", "192.168.1.20"}


def test_slow_client_does_not_block_others(running_server, trust_anchor):
    with socket.create_connection(running_server.server_address):  # connects, says nothing
        query = make_query("www.example.com")
        assert validate_response(ask(running_server, query), query, trust_anchor).ok


# --------------------------------------------------------------------------- #
# Error responses (#12)
# --------------------------------------------------------------------------- #
def assert_error(response, status):
    assert response["type"] == "DNS_RESPONSE" and response["status"] == status
    assert isinstance(response["error"], str) and response["error"]
    assert not {"answer", "rrsig", "dnskey"} & set(response)


def test_unknown_name_is_nxdomain(running_server, trust_anchor):
    query = make_query("nope.example.com")
    response = ask(running_server, query)
    assert_error(response, "NXDOMAIN")
    assert response["error"] == "name does not exist in zone"
    result = validate_response(response, query, trust_anchor)
    assert result.status == "NXDOMAIN" and result.address is None


@pytest.mark.parametrize("record_type", ["AAAA", "MX"])
def test_unsupported_type_is_notimp(running_server, record_type):
    assert_error(ask(running_server, make_query("www.example.com", record_type)), "NOTIMP")


@pytest.mark.parametrize("bad", [
    [],
    "DNS_QUERY",
    {"type": "DNS_QUERY", "transaction_id": "ab", "nonce": "n", "record_type": "A"},
    {"type": "DNS_QUERY", "transaction_id": "ab", "nonce": "n", "name": "www.example.com"},
    {"type": "DNS_QUERY", "transaction_id": "ab", "nonce": "n", "name": 5, "record_type": "A"},
    {"type": "DNS_QUERY", "transaction_id": "ab", "nonce": "n", "name": "", "record_type": "A"},
    {"type": "DNS_QUERY", "nonce": "n", "name": "www.example.com", "record_type": "A"},
    {"type": "DNS_QUERY", "transaction_id": "ab", "name": "www.example.com", "record_type": "A"},
    {"type": "HELLO", "transaction_id": "ab", "nonce": "n", "name": "www.example.com", "record_type": "A"},
])
def test_malformed_query_is_formerr(running_server, bad):
    assert_error(ask(running_server, bad), "FORMERR")


def test_formerr_still_echoes_ids(running_server):
    response = ask(running_server, {"type": "DNS_QUERY", "transaction_id": "ab", "nonce": "n"})
    assert_error(response, "FORMERR")
    assert (response["transaction_id"], response["nonce"]) == ("ab", "n")


def raw_exchange(srv, frame):
    with socket.create_connection(srv.server_address, timeout=5) as sock:
        sock.sendall(frame)
        return recv_msg(sock)


def test_bad_json_is_formerr(running_server):
    assert_error(raw_exchange(running_server, b"\x00\x00\x00\x05{nope"), "FORMERR")


def test_oversized_frame_closes_without_reply(running_server):
    assert raw_exchange(running_server, b"\xff\xff\xff\xff") is None


def test_internal_error_is_servfail_and_server_survives(running_server, trust_anchor):
    good_key = running_server.private_key
    running_server.private_key = None  # signing now blows up
    assert_error(ask(running_server, make_query("www.example.com")), "SERVFAIL")
    running_server.private_key = good_key
    query = make_query("www.example.com")
    assert validate_response(ask(running_server, query), query, trust_anchor).ok


def test_trickling_client_is_cut_off_at_the_total_deadline(running_server, monkeypatch):
    import time
    import server
    monkeypatch.setattr(server, "CONNECTION_TIMEOUT", 0.5)
    with socket.create_connection(running_server.server_address, timeout=5) as sock:
        sock.sendall(b"\x00\x00\x01\x00")  # promises 256 bytes
        start = time.monotonic()
        try:
            while time.monotonic() - start < 3:
                sock.sendall(b" ")  # one byte at a time, each well inside a per-recv timeout
                time.sleep(0.1)
        except OSError:
            pass
        sock.settimeout(1)
        try:
            closed = sock.recv(1) == b""
        except OSError:
            closed = True
        assert closed and time.monotonic() - start < 2
