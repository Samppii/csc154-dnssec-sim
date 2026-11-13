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
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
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
