"""Server-side signing: one rrsig per answer, over the shared canonical record."""
from __future__ import annotations

import base64
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .canonical import canonical
from .validator import ALGORITHM

DEFAULT_VALIDITY = 300


def sign_record(record: dict, private_key, key_id: str,
                validity_seconds: int = DEFAULT_VALIDITY, now: int | None = None) -> dict:
    """Sign canonical(record, key_id, inception, expiration) with ECDSA P-256 + SHA-256.

    Returns the rrsig dict exactly as docs/DESIGN.md 4.2 and the validator expect.
    """
    inception = int(time.time()) if now is None else now
    expiration = inception + validity_seconds
    data = canonical(record, key_id, inception, expiration)
    signature = private_key.sign(data, ec.ECDSA(hashes.SHA256()))
    return {
        "algorithm": ALGORITHM,
        "key_id": key_id,
        "inception": inception,
        "expiration": expiration,
        "signature": base64.b64encode(signature).decode("ascii"),
    }
