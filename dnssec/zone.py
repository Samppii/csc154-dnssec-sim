"""Zone loader: zone.json holds the A records this server is authoritative for."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path

from .canonical import normalize_name, normalize_type

ZONE_FILE = Path(__file__).resolve().parent.parent / "zone.json"
SUPPORTED_TYPES = {"A"}


def load_zone(path: Path = ZONE_FILE) -> dict:
    """Return {normalized name: record}. Raises ValueError on a bad record."""
    zone = {}
    for raw in json.loads(Path(path).read_text(encoding="utf-8"))["records"]:
        try:
            name, record_type = normalize_name(raw["name"]), normalize_type(raw["record_type"])
            address, ttl = raw["address"], raw["ttl"]
        except KeyError as missing:
            raise ValueError(f"zone record {raw!r} is missing {missing}") from None
        if record_type not in SUPPORTED_TYPES:
            raise ValueError(f"unsupported record type in zone: {record_type}")
        ipaddress.IPv4Address(address)  # raises ValueError if not dotted-quad IPv4
        if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl < 0:
            raise ValueError(f"bad ttl for {name}: {ttl!r}")
        zone[name] = {"name": name, "record_type": record_type, "address": address, "ttl": ttl}
    return zone


def lookup(zone: dict, name: str, record_type: str):
    """Return ("SUCCESS", record copy), ("NOTIMP", None) or ("NXDOMAIN", None)."""
    if normalize_type(record_type) not in SUPPORTED_TYPES:
        return "NOTIMP", None
    record = zone.get(normalize_name(name))
    if record is None:
        return "NXDOMAIN", None
    return "SUCCESS", dict(record)
