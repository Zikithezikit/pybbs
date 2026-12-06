"""Shared fixtures of the test suite."""

from __future__ import annotations

import pytest
import vector_files
from libbbs_oracle import Oracle

SUITE_DIRECTORIES = vector_files.SUITE_DIRECTORIES


@pytest.fixture(params=SUITE_DIRECTORIES)
def suite_directory(request: pytest.FixtureRequest) -> str:
    """Name of a ciphersuite's fixture directory; tests run once per suite."""
    value: str = request.param
    return value


@pytest.fixture
def oracle(suite_directory: str) -> Oracle:
    """Libbbs for the current ciphersuite. Use with the 'oracle' marker."""
    return Oracle(suite_directory)
