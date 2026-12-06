"""Shared fixtures and options of the test suite."""

from __future__ import annotations

import native_hooks
import pytest
import vector_files
from libbbs_oracle import Oracle
from native_hooks import Hooks

from pybbs import Ciphersuite

SUITE_DIRECTORIES = vector_files.SUITE_DIRECTORIES
# The numbers the native module uses for the two ciphersuites.
SUITE_NUMBERS = {"bls12-381-sha-256": 0, "bls12-381-shake-256": 1}
SUITES = {
    "bls12-381-sha-256": Ciphersuite.BLS12_381_SHA_256,
    "bls12-381-shake-256": Ciphersuite.BLS12_381_SHAKE_256,
}


def pytest_addoption(parser: pytest.Parser) -> None:
    """Add --release-build, for testing a wheel instead of a development build."""
    parser.addoption(
        "--release-build",
        action="store_true",
        help="the installed pybbs is a release build: it has no test hooks and no oracle",
    )


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Deselect what a release build cannot run. Nothing is skipped silently."""
    if not config.getoption("--release-build"):
        return
    unavailable = [item for item in items if {"hooks", "oracle"} & set(item.keywords)]
    if unavailable:
        config.hook.pytest_deselected(items=unavailable)
        items[:] = [item for item in items if item not in unavailable]


@pytest.fixture(scope="session")
def release_build(pytestconfig: pytest.Config) -> bool:
    """Whether the run was started with --release-build."""
    return bool(pytestconfig.getoption("--release-build"))


# The ciphersuite fixtures are session-scoped so that Hypothesis tests can use
# them: they hold no state that a test could change.
@pytest.fixture(scope="session", params=SUITE_DIRECTORIES)
def suite_directory(request: pytest.FixtureRequest) -> str:
    """Name of a ciphersuite's fixture directory; tests run once per suite."""
    value: str = request.param
    return value


@pytest.fixture(scope="session")
def suite_number(suite_directory: str) -> int:
    """Return the native module's number for the current ciphersuite."""
    return SUITE_NUMBERS[suite_directory]


@pytest.fixture(scope="session")
def suite(suite_directory: str) -> Ciphersuite:
    """Return the public Ciphersuite value for the current ciphersuite."""
    return SUITES[suite_directory]


@pytest.fixture(scope="session")
def oracle(suite_directory: str) -> Oracle:
    """Return libbbs for the current ciphersuite. Use with the 'oracle' marker."""
    return Oracle(suite_directory)


@pytest.fixture(scope="session")
def hooks() -> Hooks:
    """Return the test-only submodule of the native module. Use with the 'hooks' marker."""
    return native_hooks.load()
