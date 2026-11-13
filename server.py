"""Authoritative DNS server that signs every answer (docs/DESIGN.md 5).

    python server.py [--host 127.0.0.1] [--port 8053] [--validity 300]
"""
from __future__ import annotations

import argparse
import os
import socket
import socketserver
import threading

from dnssec import keys
from dnssec.protocol import ProtocolError, error_response, recv_msg, send_msg, success_response
from dnssec.signer import DEFAULT_VALIDITY, sign_record
from dnssec.zone import load_zone, lookup

CONNECTION_TIMEOUT = 10  # total seconds a connection may stay open (stops slow-trickle clients)
ERRORS = {
    "NXDOMAIN": "name does not exist in zone",
    "NOTIMP": "only A records are supported",
}
REQUIRED_FIELDS = ("transaction_id", "nonce", "name", "record_type")


def query_problem(query) -> str | None:
    """Why this is not a well-formed DNS_QUERY, or None if it is."""
    if not isinstance(query, dict):
        return "query must be a JSON object"
    if query.get("type") != "DNS_QUERY":
        return "type must be DNS_QUERY"
    for field in REQUIRED_FIELDS:
        value = query.get(field)
        if not isinstance(value, str) or not value.strip():
            return f"missing or invalid field: {field}"
    return None


# Limit: no cap on concurrent threads; fine for a localhost demo, add a BoundedSemaphore in process_request if exposed.
class DNSServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, zone: dict, private_key, validity: int = DEFAULT_VALIDITY):
        super().__init__(address, DNSHandler)
        self.zone = zone
        self.private_key = private_key
        self.validity = validity
        self.key_id = keys.key_id(private_key.public_key())
        self.dnskey = {"key_id": self.key_id, "public_key_pem": keys.public_pem(private_key.public_key())}

    def respond(self, query) -> dict:
        """Build the response for one decoded query. Never raises."""
        problem = query_problem(query)
        if problem:
            return error_response(query, "FORMERR", problem)
        try:
            return self.answer(query)
        except Exception:
            return error_response(query, "SERVFAIL", "internal server error")

    def answer(self, query) -> dict:
        status, record = lookup(self.zone, query["name"], query["record_type"])
        if status != "SUCCESS":
            return error_response(query, status, ERRORS[status])
        rrsig = sign_record(record, self.private_key, self.key_id, self.validity)
        return success_response(query, record, rrsig, self.dnskey)


class DNSHandler(socketserver.BaseRequestHandler):
    """One thread per connection: one query in, one response out, then close."""

    def handle(self):
        # A per-recv timeout alone lets a client trickle one byte at a time forever,
        # so also hang up when the whole connection runs past the deadline.
        self.request.settimeout(CONNECTION_TIMEOUT)
        deadline = threading.Timer(CONNECTION_TIMEOUT, self._hang_up)
        deadline.start()
        try:
            self._exchange()
        finally:
            deadline.cancel()

    def _hang_up(self):
        try:
            self.request.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _exchange(self):
        try:
            query = recv_msg(self.request)
        except ValueError:  # framed fine, but the body is not JSON
            send_msg(self.request, error_response(None, "FORMERR", "message is not valid JSON"))
            return
        except (ProtocolError, OSError):  # oversized, truncated or timed out: just close
            return
        if query is None:
            return
        send_msg(self.request, self.server.respond(query))


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Signed DNS server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8053)
    parser.add_argument("--validity", type=int, default=DEFAULT_VALIDITY, help="signature lifetime in seconds")
    args = parser.parse_args(argv)

    private_key = keys.load_or_create(password=os.environ.get(keys.PASSWORD_ENV) or None)
    with DNSServer((args.host, args.port), load_zone(), private_key, args.validity) as srv:
        print(f"listening on {args.host}:{args.port}  key_id={srv.key_id}")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
