"""Authoritative DNS server that signs every answer (docs/DESIGN.md 5).

    python server.py [--host 127.0.0.1] [--port 8053] [--validity 300]
"""
from __future__ import annotations

import argparse
import logging
import os
import socket
import socketserver
import sys
import threading
from pathlib import Path

from dnssec import keys
from dnssec.protocol import ProtocolError, error_response, recv_msg, send_msg, success_response
from dnssec.signer import DEFAULT_VALIDITY, sign_record
from dnssec.validator import ALGORITHM
from dnssec.zone import load_zone, lookup

log = logging.getLogger("dnssec.server")
LOG_FILE = Path(__file__).resolve().parent / "server.log"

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
    """Threaded TCP server holding the zone and the signing key."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64  # room for bursts of clients; the default of 5 resets connections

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
        except Exception as exc:
            # Type only: a traceback or message could echo key material.
            log.error("[ERROR]    SERVFAIL caused by %s", type(exc).__name__)
            return error_response(query, "SERVFAIL", "internal server error")

    def answer(self, query) -> dict:
        """Look up a well-formed query and sign the record, or return an unsigned error."""
        status, record = lookup(self.zone, query["name"], query["record_type"])
        if status != "SUCCESS":
            return error_response(query, status, ERRORS[status])
        rrsig = sign_record(record, self.private_key, self.key_id, self.validity)
        return success_response(query, record, rrsig, self.dnskey)


class DNSHandler(socketserver.BaseRequestHandler):
    """One thread per connection: one query in, one response out, then close."""

    def handle(self):
        """Serve one exchange under a total connection deadline."""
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
        peer = "%s:%s" % self.client_address[:2]
        try:
            query = recv_msg(self.request)
        except (ValueError, RecursionError):  # framed fine, but not JSON (or nested too deep to parse)
            log.info("[QUERY]    %s <invalid JSON>", peer)
            self._send(error_response(None, "FORMERR", "message is not valid JSON"))
            return
        except (ProtocolError, OSError) as exc:  # oversized, truncated or timed out: just close
            log.info("[DROP]     %s %s", peer, _clean(exc))
            return
        if query is None:
            return
        q = query if isinstance(query, dict) else {}
        log.info("[QUERY]    %s txid=%s %s %s", peer, _clean(q.get("transaction_id")),
                 _clean(q.get("name")), _clean(q.get("record_type")))
        self._send(self.server.respond(query))

    def _send(self, response: dict):
        try:
            send_msg(self.request, response)
        except ProtocolError:
            # Echoing the client's fields made the reply too big for one frame.
            response = error_response(None, "FORMERR", "query fields too large to echo back")
            send_msg(self.request, response)
        except OSError as exc:  # client already hung up
            log.info("[DROP]     txid=%s %s", _clean(response["transaction_id"]), _clean(exc))
            return
        txid, status = _clean(response["transaction_id"]), response["status"]
        if status == "SUCCESS":
            rrsig = response["rrsig"]
            log.info("[RESPONSE] txid=%s SUCCESS %s key_id=%s... sig=%s...(trunc)", txid,
                     response["answer"]["address"], rrsig["key_id"][:8], rrsig["signature"][:12])
        else:
            log.info("[RESPONSE] txid=%s %s %s", txid, status, response["error"])


def _clean(value, limit: int = 80) -> str:
    """Make an untrusted value safe for one log line (no newlines or escapes)."""
    return str(value).encode("unicode_escape").decode("ascii")[:limit]


def setup_logging(path=LOG_FILE) -> logging.Logger:
    """Log to stdout and to server.log, message only, as in docs/DESIGN.md 5."""
    log.setLevel(logging.INFO)
    for handler in (logging.StreamHandler(sys.stdout), logging.FileHandler(path, encoding="utf-8")):
        handler.setFormatter(logging.Formatter("%(message)s"))
        log.addHandler(handler)
    return log


def startup_banner(host: str, port: int, key_id: str, validity: int) -> str:
    """Startup text: address, key and a table of which response fields are signed."""
    return "\n".join([
        f"DNS server listening on {host}:{port}",
        f"  algorithm : {ALGORITHM}",
        f"  key_id    : {key_id}",
        f"  validity  : {validity} s per signature",
        "",
        "  Field                                   | Signed? | Why",
        "  ----------------------------------------|---------|-------------------------------------------",
        "  answer.name, answer.record_type         | SIGNED  | the DNS data",
        "  answer.address, answer.ttl              | SIGNED  | the DNS data",
        "  rrsig.inception, rrsig.expiration       | SIGNED  | an old signature cannot be extended",
        "  rrsig.key_id                            | SIGNED  | binds the signature to one key",
        "  rrsig.signature                         | n/a     | it is the signature",
        "  dnskey.public_key_pem                   | ROUTING | checked against the client trust anchor",
        "  type, transaction_id, nonce             | ROUTING | matched by equality with the query",
        "  status, question                        | ROUTING | matched by equality with the query",
        "",
        "  signed bytes: owner|type|rdata|ttl|inception|expiration|key_id",
    ])


def _positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be a positive number of seconds")
    return value


def main(argv=None) -> None:
    """CLI entry point: load the key and zone, then serve until Ctrl+C."""
    parser = argparse.ArgumentParser(description="Signed DNS server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8053)
    parser.add_argument("--validity", type=_positive_int, default=DEFAULT_VALIDITY,
                        help="signature lifetime in seconds")
    args = parser.parse_args(argv)

    private_key = keys.load_or_create(password=os.environ.get(keys.PASSWORD_ENV) or None)
    setup_logging()
    with DNSServer((args.host, args.port), load_zone(), private_key, args.validity) as srv:
        log.info(startup_banner(args.host, args.port, srv.key_id, args.validity))
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
