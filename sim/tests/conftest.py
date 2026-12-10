import pytest

from sim import mldsa


@pytest.fixture(scope="session")
def keypair():
    return mldsa.keygen()
