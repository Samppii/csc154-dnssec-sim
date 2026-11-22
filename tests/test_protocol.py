"""Length-prefixed JSON framing and the message builders."""
import socket
import struct
import threading

import pytest

from dnssec.protocol import (
    MAX_MESSAGE, ProtocolError, error_response, make_query, recv_msg, send_msg, success_response,
)


@pytest.fixture
def pair():
    """A connected socket pair, closed after the test."""
    a, b = socket.socketpair()
    yield a, b
    a.close()
    b.close()


def test_round_trip(pair):
    a, b = pair
    send_msg(a, {"type": "DNS_QUERY", "name": "www.example.com"})
    assert recv_msg(b) == {"type": "DNS_QUERY", "name": "www.example.com"}


def test_frame_is_4_byte_big_endian_length_plus_json(pair):
    a, b = pair
    send_msg(a, {"x": 1})
    (length,) = struct.unpack(">I", b.recv(4))
    assert b.recv(length) == b'{"x": 1}'


def test_partial_reads(pair):
    a, b = pair
    frame = struct.pack(">I", 8) + b'{"x": 1}'

    def trickle():
        for i in range(len(frame)):
            a.sendall(frame[i:i + 1])

    t = threading.Thread(target=trickle)
    t.start()
    assert recv_msg(b) == {"x": 1}
    t.join()


def test_clean_close_before_a_message_returns_none(pair):
    a, b = pair
    a.close()
    assert recv_msg(b) is None


def test_close_in_the_middle_of_a_message_raises(pair):
    a, b = pair
    a.sendall(struct.pack(">I", 100) + b"{")
    a.close()
    with pytest.raises(ProtocolError):
        recv_msg(b)


def test_oversized_length_is_rejected_without_reading_it(pair):
    a, b = pair
    a.sendall(struct.pack(">I", MAX_MESSAGE + 1))
    with pytest.raises(ProtocolError):
        recv_msg(b)


def test_send_refuses_oversized_message(pair):
    a, _ = pair
    with pytest.raises(ProtocolError):
        send_msg(a, {"pad": "x" * MAX_MESSAGE})


@pytest.mark.parametrize("payload", [b"{not json", b"\xff\xfe"])
def test_invalid_json_raises_value_error(pair, payload):
    a, b = pair
    a.sendall(struct.pack(">I", len(payload)) + payload)
    with pytest.raises(ValueError):
        recv_msg(b)


def test_make_query_has_random_ids():
    q1, q2 = make_query("www.example.com"), make_query("www.example.com")
    assert q1["type"] == "DNS_QUERY" and q1["record_type"] == "A"
    assert len(q1["transaction_id"]) == 8
    assert q1["transaction_id"] != q2["transaction_id"] and q1["nonce"] != q2["nonce"]


def test_response_builders_echo_the_query():
    query = make_query("www.example.com")
    answer = {"name": "www.example.com", "record_type": "A", "address": "192.168.1.10", "ttl": 300}
    ok = success_response(query, answer, {"signature": "s"}, {"key_id": "k"})
    assert ok["status"] == "SUCCESS" and ok["answer"] == answer
    assert (ok["transaction_id"], ok["nonce"]) == (query["transaction_id"], query["nonce"])
    assert ok["question"] == {"name": "www.example.com", "record_type": "A"}
    err = error_response(query, "NXDOMAIN", "name does not exist in zone")
    assert err["status"] == "NXDOMAIN" and "answer" not in err and "rrsig" not in err
