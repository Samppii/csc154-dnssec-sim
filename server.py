"""Authoritative DNS server that signs every answer (docs/DESIGN.md 5).

    python server.py [--host 127.0.0.1] [--port 8053] [--validity 300]
"""
from __future__ import annotations

import argparse
import os
import socketserver

from dnssec import keys
from dnssec.protocol import error_response, recv_msg, send_msg, success_response
from dnssec.signer import DEFAULT_VALIDITY, sign_record
from dnssec.zone import load_zone, lookup

CONNECTION_TIMEOUT = 10  # seconds a client may sit idle before we drop it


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

    def answer(self, query) -> dict:
        status, record = lookup(self.zone, query["name"], query["record_type"])
        if status != "SUCCESS":
            return error_response(query, status, status)
        rrsig = sign_record(record, self.private_key, self.key_id, self.validity)
        return success_response(query, record, rrsig, self.dnskey)


class DNSHandler(socketserver.BaseRequestHandler):
    """One thread per connection: one query in, one response out, then close."""

    def handle(self):
        self.request.settimeout(CONNECTION_TIMEOUT)
        query = recv_msg(self.request)
        if query is None:
            return
        send_msg(self.request, self.server.answer(query))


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
