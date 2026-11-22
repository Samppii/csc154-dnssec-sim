"""Client tests: sending queries (#14), validating replies (#15), interactive mode and labels (#16)."""
import socket
import threading

import pytest

import client
from client import ask, parse_server, resolve
from dnssec.protocol import ProtocolError, error_response, recv_msg, send_msg
from mitm_proxy import MITMProxy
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


# --------------------------------------------------------------------------- #
# #15 full validation; the address is shown only if every check passes
# --------------------------------------------------------------------------- #
def run(name, record_type, server, anchor, **kwargs):
    """resolve() with its output captured as a list of lines."""
    lines = []
    address = resolve(name, record_type, server, anchor, out=lines.append, **kwargs)
    return address, lines


@pytest.fixture
def proxy(running_server):  # noqa: F811
    """Start a MITM proxy in front of the running server; call it with a mode."""
    started = []

    def start(mode):
        srv = MITMProxy(("127.0.0.1", 0), running_server.server_address, mode)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        started.append(srv)
        return srv.server_address

    yield start
    for srv in started:
        srv.shutdown()
        srv.server_close()


def test_valid_answer_shows_the_address_after_all_checks(running_server, trust_anchor):  # noqa: F811
    address, lines = run("www.example.com", "A", running_server.server_address, trust_anchor)
    assert address == "192.168.1.10"
    checks = [line for line in lines if line.startswith("  ✅") or line.startswith("  ❌")]
    assert len(checks) == 11 and all(line.startswith("  ✅") for line in checks)
    assert lines[-1] == "  www.example.com A 192.168.1.10 (validated)"


def test_unknown_name_shows_the_error_and_no_address(running_server, trust_anchor):  # noqa: F811
    address, lines = run("nope.example.com", "A", running_server.server_address, trust_anchor)
    assert address is None
    assert "  ❌ server returned NXDOMAIN: name does not exist in zone" in lines
    assert lines[-1] == "  no address returned"


def test_tampered_answer_is_untrusted_and_the_forged_ip_is_never_printed(proxy, trust_anchor):
    address, lines = run("www.example.com", "A", proxy("modify-ip"), trust_anchor)
    assert address is None
    assert lines[-1] == "  UNTRUSTED RESPONSE: invalid signature (data was modified), address NOT accepted"
    assert not any("192.168.1.10" in line or "6.6.6.6" in line for line in lines)


def test_unsigned_answer_is_untrusted(proxy, trust_anchor):
    address, lines = run("www.example.com", "A", proxy("strip-signature"), trust_anchor)
    assert address is None
    assert "UNTRUSTED RESPONSE: unsigned response rejected" in lines[-1]


def test_unreachable_server_is_a_clear_error_with_no_address(trust_anchor):
    host, port = closed_port()
    address, lines = run("www.example.com", "A", (host, port), trust_anchor, timeout=2)
    assert address is None
    assert lines[-1].startswith(f"  ERROR: no usable reply from {host}:{port}")
    assert lines[-1].endswith(", no address")


@pytest.mark.parametrize("reply", [None, b"\x00\x00\x00\x03abc", b"\x00\x00\x00\x10{}"])
def test_broken_reply_is_a_clear_error_not_a_crash(reply, trust_anchor):
    address, lines = run("www.example.com", "A", one_shot_server(reply), trust_anchor, timeout=2)
    assert address is None
    assert lines[-1].startswith("  ERROR: no usable reply")


def run_against_fake_server(build_reply, trust_anchor):
    """Run resolve() against a one-shot server whose reply is build_reply(query)."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def serve():
            conn, _ = listener.accept()
            with conn:
                send_msg(conn, build_reply(recv_msg(conn)))
        threading.Thread(target=serve, daemon=True).start()
        return run("www.example.com", "A", listener.getsockname(), trust_anchor, timeout=2)


def test_reply_that_is_not_a_response_is_untrusted(trust_anchor):
    address, lines = run_against_fake_server(lambda query: ["not", "a", "response"], trust_anchor)
    assert address is None
    assert lines[-1] == "  UNTRUSTED RESPONSE: bad message type, address NOT accepted"


def test_unknown_status_is_untrusted_not_an_honest_error(trust_anchor):
    """Only NXDOMAIN, NOTIMP, FORMERR and SERVFAIL are honest errors; anything else is tampering."""
    def hacked(query):
        return {**error_response(query, "NXDOMAIN", "x"), "status": "HACKED"}
    address, lines = run_against_fake_server(hacked, trust_anchor)
    assert address is None
    assert lines[-1] == "  UNTRUSTED RESPONSE: server returned HACKED: x, address NOT accepted"


# CLI
def write_anchor(tmp_path, monkeypatch, anchor):
    path = tmp_path / "trust_anchor.txt"
    path.write_text(anchor + "\n", encoding="utf-8")
    monkeypatch.setattr(client, "TRUST_ANCHOR", path)


def test_cli_prints_the_validated_address(running_server, trust_anchor, tmp_path, monkeypatch, capsys):  # noqa: F811
    write_anchor(tmp_path, monkeypatch, trust_anchor)
    host, port = running_server.server_address
    assert client.main(["www.example.com", "--server", f"{host}:{port}"]) == 0
    assert "www.example.com A 192.168.1.10 (validated)" in capsys.readouterr().out


def test_cli_exit_code_is_1_without_an_address(running_server, trust_anchor, tmp_path, monkeypatch):  # noqa: F811
    write_anchor(tmp_path, monkeypatch, trust_anchor)
    host, port = running_server.server_address
    assert client.main(["nope.example.com", "--server", f"{host}:{port}"]) == 1


def test_cli_without_trust_anchor_says_how_to_make_one(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(client, "TRUST_ANCHOR", tmp_path / "missing.txt")
    assert client.main(["www.example.com"]) == 1
    assert "python -m dnssec.keys" in capsys.readouterr().out


def test_cli_needs_a_name():
    with pytest.raises(SystemExit):
        client.main([])


# --------------------------------------------------------------------------- #
# #16 labels, interactive mode, several clients at once
# --------------------------------------------------------------------------- #
def test_label_goes_on_the_header_line(running_server, trust_anchor):  # noqa: F811
    _, lines = run("www.example.com", "A", running_server.server_address, trust_anchor, label="alice")
    assert lines[0] == "[alice] www.example.com A"


def test_interactive_answers_each_line_until_quit(running_server, trust_anchor, monkeypatch):  # noqa: F811
    typed = iter(["www.example.com", "", "mail.example.com A", "too many words here", "quit", "never.read"])
    prompts = []
    monkeypatch.setattr("builtins.input", lambda prompt: prompts.append(prompt) or next(typed))
    lines = []
    client.interactive(running_server.server_address, trust_anchor, label="bob", out=lines.append)
    assert "  www.example.com A 192.168.1.10 (validated)" in lines
    assert "  mail.example.com A 192.168.1.20 (validated)" in lines
    assert "usage: NAME [TYPE], or quit" in lines
    assert prompts == ["bob> "] * 5  # stopped at quit, never read the last line


def test_interactive_ends_cleanly_on_end_of_input(running_server, trust_anchor, monkeypatch):  # noqa: F811
    def no_more_input(prompt):
        raise EOFError
    monkeypatch.setattr("builtins.input", no_more_input)
    client.interactive(running_server.server_address, trust_anchor, out=lambda line: None)


def test_cli_interactive_with_label(running_server, trust_anchor, tmp_path, monkeypatch, capsys):  # noqa: F811
    write_anchor(tmp_path, monkeypatch, trust_anchor)
    typed = iter(["www.example.com", "exit"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(typed))
    host, port = running_server.server_address
    assert client.main(["--interactive", "--label", "bob", "--server", f"{host}:{port}"]) == 0
    out = capsys.readouterr().out
    assert "[bob] www.example.com A" in out and "192.168.1.10 (validated)" in out


def test_two_labelled_clients_at_once_both_validate(running_server, trust_anchor):  # noqa: F811
    results = {}
    start = threading.Barrier(2)

    def client_thread(label, name):
        start.wait()
        results[label] = run(name, "A", running_server.server_address, trust_anchor, label=label)

    threads = [threading.Thread(target=client_thread, args=args)
               for args in (("alice", "www.example.com"), ("bob", "mail.example.com"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert results["alice"][0] == "192.168.1.10" and results["alice"][1][0].startswith("[alice]")
    assert results["bob"][0] == "192.168.1.20" and results["bob"][1][0].startswith("[bob]")
