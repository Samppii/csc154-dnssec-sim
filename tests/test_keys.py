"""Key generation, loading, file permissions and the keys CLI."""
import os

import pytest
from cryptography.hazmat.primitives import serialization

from dnssec import keys
from dnssec.validator import load_trust_anchor, public_key_id


def paths(tmp_path):
    """Key directory and trust anchor path inside tmp_path."""
    return tmp_path / "keys", tmp_path / "client_config" / "trust_anchor.txt"


def test_creates_key_files_and_trust_anchor(tmp_path):
    keys_dir, anchor = paths(tmp_path)
    private_key = keys.load_or_create(keys_dir, anchor, password=None)
    assert (keys_dir / "zsk_private.pem").exists()
    assert (keys_dir / "zsk_public.pem").exists()
    assert load_trust_anchor(anchor) == keys.key_id(private_key.public_key())
    assert keys.key_id is public_key_id  # one implementation shared with the client


def test_second_call_loads_the_same_key(tmp_path):
    first = keys.load_or_create(*paths(tmp_path), password=None)
    second = keys.load_or_create(*paths(tmp_path), password=None)
    assert keys.key_id(first.public_key()) == keys.key_id(second.public_key())


def test_private_key_is_encrypted_when_password_given(tmp_path):
    keys_dir, anchor = paths(tmp_path)
    keys.load_or_create(keys_dir, anchor, password="hunter2")
    assert b"ENCRYPTED" in (keys_dir / "zsk_private.pem").read_bytes()
    assert keys.load_or_create(keys_dir, anchor, password="hunter2") is not None


@pytest.mark.skipif(os.name == "nt", reason="Windows has no Unix file permission bits")
def test_private_key_is_owner_only(tmp_path):
    keys_dir, anchor = paths(tmp_path)
    keys.load_or_create(keys_dir, anchor, password=None)
    assert (keys_dir / "zsk_private.pem").stat().st_mode & 0o077 == 0


def test_public_pem_round_trips(tmp_path):
    private_key = keys.load_or_create(*paths(tmp_path), password=None)
    pem = keys.public_pem(private_key.public_key())
    assert serialization.load_pem_public_key(pem.encode()).public_numbers() == \
        private_key.public_key().public_numbers()


def test_cli_prints_key_id_but_never_the_private_key(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(keys, "KEYS_DIR", tmp_path / "keys")
    monkeypatch.setattr(keys, "TRUST_ANCHOR", tmp_path / "trust_anchor.txt")
    monkeypatch.setenv("DNSSEC_KEY_PASSWORD", "hunter2")
    keys.main([])
    out = capsys.readouterr().out
    assert load_trust_anchor(tmp_path / "trust_anchor.txt") in out
    assert "PRIVATE KEY" not in out and "hunter2" not in out


def test_cli_force_makes_a_new_key(tmp_path, monkeypatch):
    monkeypatch.setattr(keys, "KEYS_DIR", tmp_path / "keys")
    monkeypatch.setattr(keys, "TRUST_ANCHOR", tmp_path / "trust_anchor.txt")
    monkeypatch.delenv("DNSSEC_KEY_PASSWORD", raising=False)
    keys.main([])
    before = load_trust_anchor(tmp_path / "trust_anchor.txt")
    keys.main([])
    assert load_trust_anchor(tmp_path / "trust_anchor.txt") == before
    keys.main(["--force"])
    assert load_trust_anchor(tmp_path / "trust_anchor.txt") != before


@pytest.mark.skipif(os.name == "nt", reason="Windows has no Unix file permission bits")
def test_force_over_world_readable_file_is_never_readable_by_others(tmp_path, monkeypatch):
    keys_dir, anchor = paths(tmp_path)
    keys_dir.mkdir()
    old = keys_dir / "zsk_private.pem"
    old.write_text("old key")
    old.chmod(0o644)
    modes = []
    real_fdopen = keys.os.fdopen

    def spy(fd, *args, **kwargs):  # mode of the file at the moment the key bytes are written
        modes.append(keys.os.fstat(fd).st_mode & 0o777)
        return real_fdopen(fd, *args, **kwargs)

    monkeypatch.setattr(keys.os, "fdopen", spy)
    keys.generate(keys_dir, anchor, password=None)
    assert modes == [0o600]
