"""End to end: real server, real MITM proxy and the real client, over localhost sockets (#18).

Every attack mode must be rejected with the right reason and no address; honest
traffic (direct, through the pass proxy, many clients at once) must be accepted.
"""
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from client import ask, resolve
from dnssec.validator import validate_response
from dnssec.zone import load_zone
from mitm_proxy import MODES, MITMProxy
from server import DNSServer

ATTACKS = {  # mode -> reason the validator gives (copied from a real run of each mode)
    "modify-ip": "invalid signature (data was modified)",
    "modify-name": "answer does not match question",
    "corrupt-sig": "invalid signature (data was modified)",
    "key-substitution": "untrusted key (fingerprint ≠ trust anchor)",
    "wrong-txid": "transaction ID mismatch",
    "wrong-nonce": "nonce mismatch (possible replay)",
    "strip-signature": "unsigned response rejected",
}
ZONE = {"www.example.com": "192.168.1.10", "mail.example.com": "192.168.1.20"}


@pytest.fixture
def network(server_key):
    """Return start(mode=None, validity=300): a fresh server, optionally behind a proxy in that mode.

    start() returns the address the client should query. Same thread pattern as
    the chain fixture in tests/test_mitm_proxy.py.
    """
    started = []

    def run(srv):
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        started.append(srv)
        return srv.server_address

    def start(mode=None, validity=300):
        dns = run(DNSServer(("127.0.0.1", 0), load_zone(), server_key, validity=validity))
        return run(MITMProxy(("127.0.0.1", 0), dns, mode)) if mode else dns

    yield start
    for srv in started:
        srv.shutdown()
        srv.server_close()


def query(address, trust_anchor, name="www.example.com", record_type="A"):
    """One client exchange: send with ask(), check with validate_response()."""
    sent, response = ask(address, name, record_type)
    return validate_response(response, sent, trust_anchor)


# --------------------------------------------------------------------------- #
# Honest traffic is accepted
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", sorted(ZONE))
def test_direct_query_is_accepted(network, trust_anchor, name):
    result = query(network(), trust_anchor, name)
    assert result.ok and result.address == ZONE[name]


@pytest.mark.parametrize("name", sorted(ZONE))
def test_pass_proxy_gives_the_same_address_as_a_direct_query(network, trust_anchor, name):
    direct = query(network(), trust_anchor, name)
    proxied = query(network("pass"), trust_anchor, name)
    assert proxied.ok and proxied.address == direct.address == ZONE[name]


# --------------------------------------------------------------------------- #
# Every attack is rejected, with the right reason and no address
# --------------------------------------------------------------------------- #
def test_every_mode_is_covered():
    assert set(MODES) == set(ATTACKS) | {"pass", "replay-stale"}


@pytest.mark.parametrize("mode", sorted(ATTACKS))
def test_attack_is_rejected_with_the_right_reason(network, trust_anchor, mode):
    result = query(network(mode), trust_anchor)
    assert not result.ok and result.address is None
    assert result.reason == ATTACKS[mode]


@pytest.mark.parametrize("mode", sorted(ATTACKS))
def test_client_output_never_shows_an_address_under_attack(network, trust_anchor, mode):
    lines = []
    assert resolve("www.example.com", "A", network(mode), trust_anchor, out=lines.append) is None
    assert lines[-1] == f"  UNTRUSTED RESPONSE: {ATTACKS[mode]}, address NOT accepted"
    assert not any("6.6.6.6" in line or "192.168.1.10" in line for line in lines)


def test_replayed_stale_response_is_rejected_once_expired(network, trust_anchor):
    proxy = network("replay-stale", validity=1)
    first = query(proxy, trust_anchor)  # the proxy captures this genuine reply
    assert first.ok and first.address == "192.168.1.10"
    time.sleep(2)  # let the 1 second signature expire
    replay = query(proxy, trust_anchor)  # old reply with our fresh txid and nonce copied in
    assert not replay.ok and replay.address is None
    assert replay.reason == "signature expired (stale)"


# --------------------------------------------------------------------------- #
# Honest errors give no address
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name, record_type, status", [
    ("nope.example.com", "A", "NXDOMAIN"),
    ("www.example.com", "AAAA", "NOTIMP"),
])
def test_honest_error_gives_no_address(network, trust_anchor, name, record_type, status):
    result = query(network(), trust_anchor, name, record_type)
    assert not result.ok and result.address is None
    assert result.status == status


# --------------------------------------------------------------------------- #
# Several clients at once
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("mode", [None, "pass"], ids=["direct", "through-pass-proxy"])
def test_ten_clients_at_once_are_all_accepted(network, trust_anchor, mode):
    address = network(mode)
    names = sorted(ZONE) * 5
    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(lambda name: query(address, trust_anchor, name), names))
    assert [r.address for r in results] == [ZONE[name] for name in names]
    assert all(r.ok for r in results)
