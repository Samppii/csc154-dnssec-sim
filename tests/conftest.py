import pytest

from dnssec.validator import public_key_id
from tests.helpers import make_query, make_response, new_key


@pytest.fixture(scope="session")
def server_key():
    return new_key()


@pytest.fixture(scope="session")
def attacker_key():
    return new_key()


@pytest.fixture(scope="session")
def trust_anchor(server_key):
    return public_key_id(server_key.public_key())


@pytest.fixture
def query():
    return make_query()


@pytest.fixture
def response(server_key, query):
    """A fresh, genuine signed response for www.example.com A (safe to modify)."""
    return make_response(server_key, query)
