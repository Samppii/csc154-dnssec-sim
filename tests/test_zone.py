"""Zone loading, validation and lookup against zone.json."""
import json

import pytest

from dnssec.zone import ZONE_FILE, load_zone, lookup


@pytest.fixture(scope="module")
def zone():
    """The repo's zone.json, loaded once."""
    return load_zone(ZONE_FILE)


def test_repo_zone_has_www_and_mail(zone):
    assert lookup(zone, "www.example.com", "A") == ("SUCCESS", {
        "name": "www.example.com", "record_type": "A", "address": "192.168.1.10", "ttl": 300})
    assert lookup(zone, "mail.example.com", "A")[1]["address"] == "192.168.1.20"


def test_lookup_normalizes_the_name(zone):
    assert lookup(zone, "  WWW.Example.COM. ", "a")[0] == "SUCCESS"


def test_unknown_name_is_nxdomain(zone):
    assert lookup(zone, "nope.example.com", "A") == ("NXDOMAIN", None)


@pytest.mark.parametrize("record_type", ["AAAA", "MX", "TXT"])
def test_other_types_are_notimp(zone, record_type):
    assert lookup(zone, "www.example.com", record_type) == ("NOTIMP", None)


def test_returned_record_is_a_copy(zone):
    lookup(zone, "www.example.com", "A")[1]["address"] = "6.6.6.6"
    assert lookup(zone, "www.example.com", "A")[1]["address"] == "192.168.1.10"


def test_loader_normalizes_names_in_the_file(tmp_path):
    path = tmp_path / "zone.json"
    path.write_text(json.dumps({"records": [
        {"name": "WWW.Example.com.", "record_type": "a", "address": "10.0.0.1", "ttl": 60}]}))
    assert lookup(load_zone(path), "www.example.com", "A")[1]["name"] == "www.example.com"


@pytest.mark.parametrize("bad", [
    {"name": "x.example.com", "record_type": "A", "address": "not-an-ip", "ttl": 60},
    {"name": "x.example.com", "record_type": "A", "address": "10.0.0.1", "ttl": "60"},
    {"name": "x.example.com", "record_type": "A", "address": "10.0.0.1"},
])
def test_loader_rejects_bad_records(tmp_path, bad):
    path = tmp_path / "zone.json"
    path.write_text(json.dumps({"records": [bad]}))
    with pytest.raises(ValueError):
        load_zone(path)
