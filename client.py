"""DNS client: sends a query and shows the address only if every validation check passes.

    python client.py NAME [TYPE] [--server 127.0.0.1:8053] [--label alice]
    python client.py --interactive [--label bob]

See docs/DESIGN.md sections 6 and 7.
"""
from __future__ import annotations

import argparse
import socket
import sys

from dnssec.keys import TRUST_ANCHOR
from dnssec.protocol import ProtocolError, make_query, recv_msg, send_msg
from dnssec.validator import load_trust_anchor, validate_response

TIMEOUT = 5  # seconds for connect and for each receive
HONEST_ERRORS = {"NXDOMAIN", "NOTIMP", "FORMERR", "SERVFAIL"}  # documented in docs/DESIGN.md 4.3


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


def resolve(name: str, record_type: str, server, trust_anchor: str, label: str | None = None,
            out=print, timeout: float = TIMEOUT) -> str | None:
    """Query, validate and print every check. Returns the address only if all checks passed."""
    out(f"[{label}] {name} {record_type}" if label else f"{name} {record_type}")
    try:
        query, response = ask(server, name, record_type, timeout)
        if response is None:
            raise ProtocolError("server closed the connection without replying")
    except (OSError, ProtocolError, ValueError, RecursionError) as exc:
        out(f"  ERROR: no usable reply from {server[0]}:{server[1]} ({exc or type(exc).__name__}), no address")
        return None

    result = validate_response(response, query, trust_anchor)
    for check in result.checks:
        out(f"  {'✅' if check.passed else '❌'} {check.message}")
    if result.ok:
        out(f"  {name} {record_type} {result.address} (validated)")
        return result.address
    if result.checks[-1].name == "status" and result.status in HONEST_ERRORS:  # not an attack
        out("  no address returned")
    else:
        out(f"  UNTRUSTED RESPONSE: {result.reason}, address NOT accepted")
    return None


def interactive(server, trust_anchor: str, label: str | None = None, out=print) -> None:
    """Read "NAME [TYPE]" lines and resolve each one until quit, exit or end of input."""
    prompt = f"{label}> " if label else "> "
    while True:
        try:
            words = input(prompt).split()
        except (EOFError, KeyboardInterrupt):
            out("")
            return
        if not words:
            continue
        if words[0].lower() in ("quit", "exit"):
            return
        if len(words) > 2:
            out("usage: NAME [TYPE], or quit")
            continue
        resolve(words[0], words[1] if len(words) == 2 else "A", server, trust_anchor, label, out)


def main(argv=None) -> int:
    """CLI entry point. Exit code 0 only if a validated address was shown."""
    sys.stdout.reconfigure(errors="replace")  # consoles without emoji support must not crash the client
    parser = argparse.ArgumentParser(description="DNSSEC-style validating DNS client")
    parser.add_argument("name", nargs="?", help="domain name, e.g. www.example.com")
    parser.add_argument("record_type", nargs="?", default="A", help="record type (default A)")
    parser.add_argument("--server", type=parse_server, default=("127.0.0.1", 8053),
                        help="server or MITM proxy as HOST:PORT or PORT (default 127.0.0.1:8053)")
    parser.add_argument("--label", help="name shown on each answer, e.g. alice (handy with two terminals)")
    parser.add_argument("--interactive", action="store_true", help="keep asking for NAME [TYPE] lines")
    args = parser.parse_args(argv)
    if not args.name and not args.interactive:
        parser.error("NAME is required unless --interactive is given")

    try:
        anchor = load_trust_anchor(TRUST_ANCHOR)
    except (OSError, ValueError) as exc:
        print(f"ERROR: cannot load trust anchor {TRUST_ANCHOR} ({exc}). Run: python -m dnssec.keys")
        return 1
    if args.interactive:
        interactive(args.server, anchor, args.label)
        return 0
    return 0 if resolve(args.name, args.record_type, args.server, anchor, args.label) else 1


if __name__ == "__main__":
    sys.exit(main())
