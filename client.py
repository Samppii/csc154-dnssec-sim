"""DNS client: sends a query and shows the address only if every validation check passes.

    python client.py NAME [TYPE] [--server 127.0.0.1:8053] [--label alice]
    python client.py --interactive [--label bob]

See docs/DESIGN.md sections 6 and 7.
"""
from __future__ import annotations

import socket

from dnssec.protocol import make_query, recv_msg, send_msg

TIMEOUT = 5  # seconds for connect and for each receive


def parse_server(text: str):
    """Turn "HOST:PORT" or "PORT" into a (host, port) tuple, host defaulting to 127.0.0.1."""
    host, _, port = text.rpartition(":")
    return (host or "127.0.0.1", int(port))


def ask(server, name: str, record_type: str = "A", timeout: float = TIMEOUT):
    """Send one DNS_QUERY (fresh random txid and nonce) and return (query, response).

    response is None if the server hung up without replying. Raises OSError
    (unreachable, timeout), ProtocolError (bad framing) or ValueError (not JSON).
    """
    query = make_query(name, record_type)
    with socket.create_connection(server, timeout=timeout) as sock:
        send_msg(sock, query)
        return query, recv_msg(sock)
