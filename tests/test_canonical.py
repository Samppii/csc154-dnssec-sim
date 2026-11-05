import pytest

from dnssec.canonical import canonical, normalize_name

KEY_ID = "3f9a" + "0" * 56 + "c21e"
RECORD = {"name": "www.example.com", "record_type": "A", "address": "192.168.1.10", "ttl": 300}


def test_exact_format():
    assert canonical(RECORD, KEY_ID, 1764300000, 1764300300) == (
        f"www.example.com|A|192.168.1.10|300|1764300000|1764300300|{KEY_ID}".encode("utf-8")
    )


def test_deterministic():
    assert canonical(dict(RECORD), KEY_ID, 1, 2) == canonical(dict(RECORD), KEY_ID, 1, 2)


def test_normalization():
    messy = dict(RECORD, name="  WWW.Example.COM. ", record_type="a")
    assert canonical(messy, KEY_ID.upper(), 1, 2) == canonical(RECORD, KEY_ID, 1, 2)
    assert normalize_name("Mail.Example.com.") == "mail.example.com"


@pytest.mark.parametrize("change", [
    {"name": "mail.example.com"},
    {"record_type": "AAAA"},
    {"address": "6.6.6.6"},
    {"ttl": 301},
])
def test_any_record_change_changes_bytes(change):
    assert canonical(dict(RECORD, **change), KEY_ID, 1, 2) != canonical(RECORD, KEY_ID, 1, 2)


def test_key_id_and_validity_are_covered():
    base = canonical(RECORD, KEY_ID, 1, 2)
    assert canonical(RECORD, "f" * 64, 1, 2) != base
    assert canonical(RECORD, KEY_ID, 0, 2) != base
    assert canonical(RECORD, KEY_ID, 1, 3) != base


@pytest.mark.parametrize("field", ["name", "record_type", "address"])
def test_separator_inside_a_field_is_rejected(field):
    with pytest.raises(ValueError):
        canonical(dict(RECORD, **{field: "x|y"}), KEY_ID, 1, 2)


def test_separator_in_key_id_is_rejected():
    with pytest.raises(ValueError):
        canonical(RECORD, "ab|cd", 1, 2)


@pytest.mark.parametrize("bad", ["300", 300.0, True, None, -1])
def test_ttl_must_be_a_non_negative_integer(bad):
    with pytest.raises(ValueError):
        canonical(dict(RECORD, ttl=bad), KEY_ID, 1, 2)


def test_missing_field_is_rejected():
    record = dict(RECORD)
    del record["address"]
    with pytest.raises(ValueError):
        canonical(record, KEY_ID, 1, 2)
