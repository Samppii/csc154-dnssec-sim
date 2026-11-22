"""Client tests: sending queries (#14), validating replies (#15), interactive mode and labels (#16)."""
import socket
import threading

import pytest

from client import ask, parse_server
from dnssec.protocol import ProtocolError
from tests.test_server import running_server  # noqa: F401  (reused fixture)


def closed_port():
    """A localhost port with nothing listening on it."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()


def one_shot_server(reply: bytes | None):
    """Accept one connection, read the query, then send `reply` raw (or nothing) and close."""
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        conn, _ = listener.accept()
        with conn:
            conn.recv(65_536)
            if reply is not None:
                conn.sendall(reply)
        listener.close()

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()


# --------------------------------------------------------------------------- #
# #14 build + send query, receive response
# --------------------------------------------------------------------------- #
def test_parse_server():
    assert parse_server("127.0.0.1:8053") == ("127.0.0.1", 8053)
    assert parse_server("8054") == ("127.0.0.1", 8054)


def test_ask_sends_a_fresh_query_and_gets_the_reply(running_server):
    query, response = ask(running_server.server_address, "www.example.com", "A")
    assert query["type"] == "DNS_QUERY"
    assert query["name"] == "www.example.com" and query["record_type"] == "A"
    assert query["transaction_id"] and query["nonce"]
    assert response["transaction_id"] == query["transaction_id"]
    assert response["nonce"] == query["nonce"]


def test_every_query_gets_new_random_ids(running_server):
    first, _ = ask(running_server.server_address, "www.example.com")
    second, _ = ask(running_server.server_address, "www.example.com")
    assert first["transaction_id"] != second["transaction_id"]
    assert first["nonce"] != second["nonce"]


def test_unreachable_server_raises_oserror():
    with pytest.raises(OSError):
        ask(closed_port(), "www.example.com", timeout=2)


def test_silent_server_times_out():
    listener = socket.create_server(("127.0.0.1", 0))  # accepts at the OS level, never answers
    with listener, pytest.raises(TimeoutError):
        ask(listener.getsockname(), "www.example.com", timeout=0.5)


def test_garbage_reply_raises_instead_of_returning_it():
    with pytest.raises(ValueError):
        ask(one_shot_server(b"\x00\x00\x00\x03abc"), "www.example.com", timeout=2)


def test_truncated_reply_raises_protocol_error():
    with pytest.raises(ProtocolError):
        ask(one_shot_server(b"\x00\x00\x00\x10{}"), "www.example.com", timeout=2)


def test_server_hanging_up_without_reply_returns_none():
    _, response = ask(one_shot_server(None), "www.example.com", timeout=2)
    assert response is None
