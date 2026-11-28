"""Man-in-the-middle proxy for the attack demos. It IS the attacker.

    python mitm_proxy.py --mode MODE [--listen 8054] [--upstream 127.0.0.1:8053]

Sits between a client and the server, forwards the query, then rewrites the
response according to MODE and prints what it changed.
For replay-stale, start the server with a short --validity (e.g. 10), query
once to capture, wait for it to expire, then query again.
"""
from __future__ import annotations

import argparse
import base64
import socket
import socketserver
import threading
import time

from cryptography.hazmat.primitives.asymmetric import ec

from dnssec import keys
from dnssec.canonical import normalize_name, normalize_type
from dnssec.protocol import ProtocolError, recv_msg, send_msg
from dnssec.signer import sign_record

MODES = ("pass", "modify-ip", "modify-name", "corrupt-sig", "key-substitution",
         "replay-stale", "wrong-txid", "wrong-nonce", "strip-signature")
EVIL_IP = "6.6.6.6"
EVIL_NAME = "evil.example.com"
TIMEOUT = 10


class Tamperer:
    """Applies one attack mode to responses. Holds the state replay and key substitution need."""

    def __init__(self, mode: str):
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}")
        self.mode = mode
        self.attacker_key = ec.generate_private_key(ec.SECP256R1()) if mode == "key-substitution" else None
        self.captured = {}  # (name, type) -> (time captured, response)
        self.lock = threading.Lock()

    def __call__(self, response):
        """Return (possibly modified response, one-line description of the change)."""
        if self.mode == "pass":
            return response, "pass: forwarded unchanged"
        if not isinstance(response, dict) or response.get("status") != "SUCCESS":
            status = response.get("status") if isinstance(response, dict) else "?"
            return response, f"{self.mode}: nothing to tamper with ({status}), forwarded unchanged"
        return getattr(self, "_" + self.mode.replace("-", "_"))(response)

    def _modify_ip(self, r):
        old, r["answer"]["address"] = r["answer"]["address"], EVIL_IP
        return r, f"modify-ip: answer.address {old} -> {EVIL_IP} (signature left as is)"

    def _modify_name(self, r):
        old, r["answer"]["name"] = r["answer"]["name"], EVIL_NAME
        return r, f"modify-name: answer.name {old} -> {EVIL_NAME}"

    def _corrupt_sig(self, r):
        sig = bytearray(base64.b64decode(r["rrsig"]["signature"]))
        sig[len(sig) // 2] ^= 0x01
        r["rrsig"]["signature"] = base64.b64encode(bytes(sig)).decode("ascii")
        return r, f"corrupt-sig: flipped one bit in signature byte {len(sig) // 2}"

    def _key_substitution(self, r):
        attacker_id = keys.key_id(self.attacker_key.public_key())
        old_ip, r["answer"]["address"] = r["answer"]["address"], EVIL_IP
        validity = r["rrsig"]["expiration"] - r["rrsig"]["inception"]
        r["rrsig"] = sign_record(r["answer"], self.attacker_key, attacker_id, validity)
        r["dnskey"] = {"key_id": attacker_id, "public_key_pem": keys.public_pem(self.attacker_key.public_key())}
        return r, (f"key-substitution: address {old_ip} -> {EVIL_IP}, re-signed with attacker key "
                   f"{attacker_id[:8]}... and swapped in the attacker public key")

    def _replay_stale(self, r):
        key = (normalize_name(r["answer"]["name"]), normalize_type(r["answer"]["record_type"]))
        with self.lock:
            if key not in self.captured:
                self.captured[key] = (time.time(), r)
                expires_in = r["rrsig"]["expiration"] - int(time.time())
                return r, (f"replay-stale: captured {key[0]} {key[1]} (expires in {expires_in} s), "
                           "forwarded unchanged; query again after it expires")
            captured_at, old = self.captured[key]
        replay = dict(old, transaction_id=r["transaction_id"], nonce=r["nonce"])
        return replay, (f"replay-stale: replayed response captured {int(time.time() - captured_at)} s ago "
                        "with fresh txid/nonce copied in")

    def _wrong_txid(self, r):
        old = r["transaction_id"]
        r["transaction_id"] = "feedface" if old == "deadbeef" else "deadbeef"
        return r, f"wrong-txid: transaction_id {old} -> {r['transaction_id']}"

    def _wrong_nonce(self, r):
        old, r["nonce"] = r["nonce"], "attacker-nonce"
        return r, f"wrong-nonce: nonce {old} -> attacker-nonce"

    def _strip_signature(self, r):
        del r["rrsig"]
        return r, "strip-signature: removed rrsig (downgrade to unsigned)"


class MITMProxy(socketserver.ThreadingTCPServer):
    """Threaded TCP server that relays to upstream and tampers with the replies."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64  # room for bursts of clients; the default of 5 resets connections

    def __init__(self, listen, upstream, mode: str):
        super().__init__(listen, ProxyHandler)
        self.upstream = upstream
        self.tamper = Tamperer(mode)


class ProxyHandler(socketserver.BaseRequestHandler):
    """One connection: relay the query upstream, tamper with the reply, send it back."""

    def handle(self):
        """Relay one query and reply. Any broken message just drops the connection."""
        self.request.settimeout(TIMEOUT)
        try:
            query = recv_msg(self.request)
            if query is None:
                return
            with socket.create_connection(self.server.upstream, timeout=TIMEOUT) as up:
                send_msg(up, query)
                response = recv_msg(up)
            if response is None:
                return
            if not isinstance(response, dict):  # not a DNS message (some Pythons parse absurd nesting fine)
                raise ValueError("upstream reply is not a JSON object")
            response, note = self.server.tamper(response)
            print(f"[MITM] {note}", flush=True)
            send_msg(self.request, response)
        # A malformed upstream reply (missing fields, wrong types, absurd nesting) is dropped, not a crash.
        except (ProtocolError, ValueError, OSError, RecursionError, KeyError, TypeError, IndexError) as exc:
            print(f"[MITM] dropped connection: {type(exc).__name__}", flush=True)


def parse_upstream(text: str):
    """Turn "HOST:PORT" or "PORT" into a (host, port) tuple, host defaulting to 127.0.0.1."""
    host, _, port = text.rpartition(":")
    return (host or "127.0.0.1", int(port))


def main(argv=None) -> None:
    """CLI entry point: start the proxy in the chosen mode and serve until Ctrl+C."""
    parser = argparse.ArgumentParser(description="MITM tamper proxy (attack demo)")
    parser.add_argument("--mode", required=True, choices=MODES)
    parser.add_argument("--listen", type=int, default=8054, help="port to listen on (127.0.0.1)")
    parser.add_argument("--upstream", default="127.0.0.1:8053", help="server as HOST:PORT or PORT")
    args = parser.parse_args(argv)
    upstream = parse_upstream(args.upstream)
    with MITMProxy(("127.0.0.1", args.listen), upstream, args.mode) as proxy:
        print(f"[MITM] mode={args.mode} listening on 127.0.0.1:{args.listen} -> {upstream[0]}:{upstream[1]}",
              flush=True)
        try:
            proxy.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
