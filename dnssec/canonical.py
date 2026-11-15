"""Canonical record format: the exact bytes that get signed.

Shared by the server (signing) and the client (verifying). Both sides MUST use
this one function; if they each had their own copy, one tiny difference would
break every signature. See docs/DESIGN.md section 2.

Format (UTF-8, no trailing newline):

    <owner>|<type>|<rdata>|<ttl>|<inception>|<expiration>|<key_id>

Example:

    www.example.com|A|192.168.1.10|300|1764300000|1764300300|3f9a...c21e
"""
from __future__ import annotations

SEPARATOR = "|"


def normalize_name(name: str) -> str:
    """Lowercase, strip surrounding whitespace, drop one trailing dot."""
    if not isinstance(name, str):
        raise ValueError("name must be a string")
    name = name.strip().lower()
    if name.endswith("."):
        name = name[:-1]
    return name


def normalize_type(record_type: str) -> str:
    """Record types are compared and signed in uppercase (e.g. "A")."""
    if not isinstance(record_type, str):
        raise ValueError("record_type must be a string")
    return record_type.strip().upper()


def _text(value, field_name: str) -> str:
    if not isinstance(value, str) or value == "":
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


def _integer(value, field_name: str) -> str:
    # bool is a subclass of int in Python, so rule it out explicitly.
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer")
    if value < 0:
        raise ValueError(f"{field_name} must not be negative")
    return str(value)


def canonical(record: dict, key_id: str, inception: int, expiration: int) -> bytes:
    """Return the deterministic bytes that are signed for one DNS record.

    `record` is the answer dict: {"name", "record_type", "address", "ttl"}.
    Raises ValueError if any field is missing, has the wrong type, or contains
    the "|" separator (we never escape silently).
    """
    if not isinstance(record, dict):
        raise ValueError("record must be a dict")
    try:
        name, record_type = record["name"], record["record_type"]
        address, ttl = record["address"], record["ttl"]
    except KeyError as missing:
        raise ValueError(f"record is missing field {missing}") from None

    fields = [
        _text(normalize_name(name), "name"),
        _text(normalize_type(record_type), "record_type"),
        _text(address, "address"),  # rdata exactly as stored in the zone
        _integer(ttl, "ttl"),
        _integer(inception, "inception"),
        _integer(expiration, "expiration"),
        _text(key_id, "key_id").lower(),
    ]
    for value in fields:
        if SEPARATOR in value:
            raise ValueError(f"field contains the '{SEPARATOR}' separator: {value!r}")
    return SEPARATOR.join(fields).encode("utf-8")
