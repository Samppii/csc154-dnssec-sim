"""Wire protocol: 4-byte big-endian length prefix, then UTF-8 JSON (docs/DESIGN.md 3 and 4)."""
from __future__ import annotations

import json
import secrets
import struct

MAX_MESSAGE = 65_536
_HEADER = struct.Struct(">I")


class ProtocolError(Exception):
    """Framing is broken (too large, or the peer hung up mid-message). Close the connection."""


def send_msg(sock, obj) -> None:
    """Send obj as one length-prefixed JSON frame. Raises ProtocolError if it is too large."""
    data = json.dumps(obj).encode("utf-8")
    if len(data) > MAX_MESSAGE:
        raise ProtocolError(f"message is {len(data)} bytes, max is {MAX_MESSAGE}")
    sock.sendall(_HEADER.pack(len(data)) + data)


def _recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return bytes(buf)


def recv_msg(sock):
    """Return the decoded JSON value, or None if the peer closed before sending anything.

    Raises ProtocolError for an oversized or truncated frame, and ValueError
    (json.JSONDecodeError / UnicodeDecodeError) for a body that is not UTF-8 JSON.
    """
    header = _recv_exact(sock, _HEADER.size)
    if not header:
        return None
    if len(header) < _HEADER.size:
        raise ProtocolError("connection closed inside the length prefix")
    (length,) = _HEADER.unpack(header)
    if length > MAX_MESSAGE:
        raise ProtocolError(f"message length {length} exceeds max {MAX_MESSAGE}")
    body = _recv_exact(sock, length)
    if len(body) < length:
        raise ProtocolError(f"connection closed after {len(body)} of {length} bytes")
    return json.loads(body.decode("utf-8"))


# --------------------------------------------------------------------------- #
# Message builders
# --------------------------------------------------------------------------- #
def make_query(name: str, record_type: str = "A") -> dict:
    """Build a DNS_QUERY with a fresh random transaction_id and nonce."""
    return {
        "type": "DNS_QUERY",
        "transaction_id": secrets.token_hex(4),
        "nonce": secrets.token_urlsafe(16),
        "name": name,
        "record_type": record_type,
    }


def _header(query, status: str) -> dict:
    q = query if isinstance(query, dict) else {}
    return {
        "type": "DNS_RESPONSE",
        "transaction_id": q.get("transaction_id"),
        "nonce": q.get("nonce"),
        "status": status,
        "question": {"name": q.get("name"), "record_type": q.get("record_type")},
    }


def success_response(query: dict, answer: dict, rrsig: dict, dnskey: dict) -> dict:
    """Signed SUCCESS response that echoes the query's ids and question."""
    return {**_header(query, "SUCCESS"), "answer": answer, "rrsig": rrsig, "dnskey": dnskey}


def error_response(query, status: str, error: str) -> dict:
    """Unsigned error (NXDOMAIN, NOTIMP, FORMERR, SERVFAIL). Never carries an address."""
    return {**_header(query, status), "error": error}
