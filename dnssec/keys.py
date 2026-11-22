"""Key management for the zone signing key (ECDSA P-256).

    python -m dnssec.keys [--force]

Writes keys/zsk_private.pem, keys/zsk_public.pem and client_config/trust_anchor.txt.
If DNSSEC_KEY_PASSWORD is set, the private key PEM is encrypted with it.
The private key and the password are never printed, logged or sent.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

# One implementation of the key ID for both sides (server key_id == client trust anchor).
from .validator import public_key_id as key_id

ROOT = Path(__file__).resolve().parent.parent
KEYS_DIR = ROOT / "keys"
TRUST_ANCHOR = ROOT / "client_config" / "trust_anchor.txt"
PASSWORD_ENV = "DNSSEC_KEY_PASSWORD"


def public_pem(public_key) -> str:
    """Return the public key as a SubjectPublicKeyInfo PEM string."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def _encryption(password: str | None):
    if password:
        return serialization.BestAvailableEncryption(password.encode("utf-8"))
    return serialization.NoEncryption()


def generate(keys_dir: Path, anchor_path: Path, password: str | None):
    """Make a new key pair, write both PEMs and the trust anchor, return the private key."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    keys_dir.mkdir(parents=True, exist_ok=True)
    private_path = keys_dir / "zsk_private.pem"
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=_encryption(password),
    )
    # Owner-only from the moment the file exists. O_CREAT keeps the mode of an existing
    # file, so remove any old one (--force) and create a fresh file with O_EXCL.
    private_path.unlink(missing_ok=True)
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(private_bytes)
    (keys_dir / "zsk_public.pem").write_text(public_pem(private_key.public_key()), encoding="ascii")
    write_trust_anchor(private_key.public_key(), anchor_path)
    return private_key


def write_trust_anchor(public_key, anchor_path: Path) -> str:
    """Write the key ID of public_key to anchor_path and return it."""
    anchor_path.parent.mkdir(parents=True, exist_ok=True)
    anchor = key_id(public_key)
    anchor_path.write_text(anchor + "\n", encoding="ascii")
    return anchor


def load(keys_dir: Path, password: str | None):
    """Load keys_dir/zsk_private.pem. Exits with a short message if the password is wrong."""
    data = (keys_dir / "zsk_private.pem").read_bytes()
    pw = password.encode("utf-8") if password else None
    try:
        return serialization.load_pem_private_key(data, password=pw)
    except (TypeError, ValueError):
        # Do not echo the password or key bytes in the error.
        raise SystemExit(f"cannot load {keys_dir / 'zsk_private.pem'}: wrong or missing {PASSWORD_ENV}") from None


def load_or_create(keys_dir: Path = None, anchor_path: Path = None, password: str | None = None):
    """Load the existing private key, or generate one. Always (re)writes the trust anchor."""
    keys_dir = keys_dir or KEYS_DIR
    anchor_path = anchor_path or TRUST_ANCHOR
    if (keys_dir / "zsk_private.pem").exists():
        private_key = load(keys_dir, password)
        write_trust_anchor(private_key.public_key(), anchor_path)
        return private_key
    return generate(keys_dir, anchor_path, password)


def main(argv=None) -> None:
    """CLI entry point: create or load the key, then print the file paths and key ID."""
    parser = argparse.ArgumentParser(description="Create the zone signing key and the client trust anchor.")
    parser.add_argument("--force", action="store_true", help="replace any existing key pair")
    args = parser.parse_args(argv)
    password = os.environ.get(PASSWORD_ENV) or None
    if args.force:
        private_key = generate(KEYS_DIR, TRUST_ANCHOR, password)
    else:
        private_key = load_or_create(KEYS_DIR, TRUST_ANCHOR, password)
    print(f"private key : {KEYS_DIR / 'zsk_private.pem'} ({'encrypted' if password else 'NOT encrypted'})")
    print(f"public key  : {KEYS_DIR / 'zsk_public.pem'}")
    print(f"trust anchor: {TRUST_ANCHOR}")
    print(f"key_id      : {key_id(private_key.public_key())}")


if __name__ == "__main__":
    main()
