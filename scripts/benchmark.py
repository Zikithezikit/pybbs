#!/usr/bin/env python3
"""Time pybbs against libbbs and, where it installs, ursa-bbs-signatures.

    python scripts/benchmark.py [--counts 1,10,100] [--seconds 1.0]
    python scripts/benchmark.py --caps

Each operation runs on the same random 32-byte messages with half of them
disclosed, and the median of many runs is reported in milliseconds, with
the machine details. Install pybbs as a release build first (pip install .).

libbbs is called through the ctypes wrapper of the tests, which adds a few
microseconds per call. It loads build/dev/oracle/libbbs_oracle.so from
scripts/check.sh, or the library PYBBS_ORACLE_LIBRARY names; build it with
CMAKE_BUILD_TYPE=Release for numbers that compare with a pybbs wheel.
ursa-bbs-signatures implements an older draft with a different encoding and
no header, so only its timings compare. pybbs keeps the generators it has
computed, so its numbers are for a warm cache; libbbs and ursa compute them
on every call.

--caps times single pybbs calls at its limits instead, for SECURITY.md.
"""

from __future__ import annotations

import argparse
import importlib
import os
import platform
import secrets
import statistics
import sys
import time
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pybbs

if TYPE_CHECKING:
    from collections.abc import Callable

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

from libbbs_oracle import Oracle  # noqa: E402 - found through the path set above

SUITE = pybbs.Ciphersuite.BLS12_381_SHA_256
SUITE_DIRECTORY = "bls12-381-sha-256"
HEADER = bytes(range(16))
PRESENTATION_HEADER = bytes(range(16, 32))
MESSAGE_SIZE = 32
OPERATIONS = ("sign", "verify", "proof_gen", "proof_verify")
MIN_RUNS = 5
MAX_MESSAGES = 65_535
MAX_MESSAGE_SIZE = 16 * 1024 * 1024
MAX_TOTAL_MESSAGE_SIZE = 256 * 1024 * 1024
MAX_RUNS = 10_000


@dataclass(frozen=True)
class Case:
    """The inputs shared by every library for one message count."""

    messages: list[bytes]
    disclosed: list[int]

    @classmethod
    def random(cls, count: int) -> Case:
        """Return count random messages with every other one disclosed."""
        if count < 1:
            msg = "the message count has to be at least 1"
            raise ValueError(msg)
        messages = [secrets.token_bytes(MESSAGE_SIZE) for _ in range(count)]
        return cls(messages, list(range(0, count, 2)))


def median_ms(operation: Callable[[], object], seconds: float) -> float:
    """Run operation for about seconds, 5 to 10,000 times, and return the median."""
    if seconds <= 0:
        msg = "seconds has to be positive"
        raise ValueError(msg)
    operation()
    times: list[int] = []
    deadline = time.perf_counter_ns() + int(seconds * 1e9)
    for _ in range(MAX_RUNS):
        start = time.perf_counter_ns()
        operation()
        times.append(time.perf_counter_ns() - start)
        if len(times) >= MIN_RUNS and time.perf_counter_ns() >= deadline:
            break
    return statistics.median(times) / 1e6


def pybbs_operations(case: Case) -> dict[str, Callable[[], object]]:
    """Return the four operations of pybbs on the case."""
    secret_key = pybbs.generate_secret_key(ciphersuite=SUITE)
    public_key = pybbs.sk_to_pk(secret_key)
    messages, indexes = case.messages, case.disclosed
    signature = pybbs.sign(secret_key, public_key, messages, header=HEADER, ciphersuite=SUITE)
    proof = pybbs.proof_gen(
        public_key,
        signature,
        messages,
        indexes,
        header=HEADER,
        presentation_header=PRESENTATION_HEADER,
        ciphersuite=SUITE,
    )
    disclosed = [messages[i] for i in indexes]
    return {
        "sign": lambda: pybbs.sign(
            secret_key, public_key, messages, header=HEADER, ciphersuite=SUITE
        ),
        "verify": lambda: pybbs.verify(
            public_key, signature, messages, header=HEADER, ciphersuite=SUITE
        ),
        "proof_gen": lambda: pybbs.proof_gen(
            public_key,
            signature,
            messages,
            indexes,
            header=HEADER,
            presentation_header=PRESENTATION_HEADER,
            ciphersuite=SUITE,
        ),
        "proof_verify": lambda: pybbs.proof_verify(
            public_key,
            proof,
            disclosed,
            indexes,
            header=HEADER,
            presentation_header=PRESENTATION_HEADER,
            ciphersuite=SUITE,
        ),
    }


def libbbs_operations(case: Case) -> dict[str, Callable[[], object]]:
    """Return the four operations of libbbs on the case."""
    oracle = Oracle(SUITE_DIRECTORY)
    secret_key = oracle.keygen(secrets.token_bytes(32))
    public_key = oracle.sk_to_pk(secret_key)
    signature = oracle.sign(secret_key, public_key, HEADER, case.messages)
    proof = oracle.proof_gen(
        public_key, signature, HEADER, PRESENTATION_HEADER, case.messages, case.disclosed
    )
    disclosed = [case.messages[i] for i in case.disclosed]
    return {
        "sign": lambda: oracle.sign(secret_key, public_key, HEADER, case.messages),
        "verify": lambda: oracle.verify(public_key, signature, HEADER, case.messages),
        "proof_gen": lambda: oracle.proof_gen(
            public_key, signature, HEADER, PRESENTATION_HEADER, case.messages, case.disclosed
        ),
        "proof_verify": lambda: oracle.proof_verify(
            public_key, proof, HEADER, PRESENTATION_HEADER, disclosed, case.disclosed
        ),
    }


def ursa_operations(ursa: Any, case: Case) -> dict[str, Callable[[], object]]:  # noqa: ANN401 - untyped module
    """Return the four operations of ursa-bbs-signatures on the case."""
    if not case.messages:
        msg = "ursa needs at least one message"
        raise ValueError(msg)
    messages = [message.hex() for message in case.messages]
    key_pair = ursa.BlsKeyPair.generate_g2()
    bbs_key = key_pair.get_bbs_key(len(messages))
    signature = ursa.sign(ursa.SignRequest(key_pair, messages))
    revealed = ursa.ProofMessageType.Revealed
    hidden = ursa.ProofMessageType.HiddenProofSpecificBlinding
    proof_messages = [
        ursa.ProofMessage(message, revealed if index in case.disclosed else hidden)
        for index, message in enumerate(messages)
    ]
    proof_request = ursa.CreateProofRequest(bbs_key, proof_messages, signature, PRESENTATION_HEADER)
    proof = ursa.create_proof(proof_request)
    disclosed = [messages[i] for i in case.disclosed]
    verify_request = ursa.VerifyProofRequest(bbs_key, proof, disclosed, PRESENTATION_HEADER)
    return {
        "sign": lambda: ursa.sign(ursa.SignRequest(key_pair, messages)),
        "verify": lambda: ursa.verify(ursa.VerifyRequest(key_pair, signature, messages)),
        "proof_gen": lambda: ursa.create_proof(proof_request),
        "proof_verify": lambda: ursa.verify_proof(verify_request),
    }


def cpu_model() -> str:
    """Return the processor name, from /proc/cpuinfo where it exists."""
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    return platform.processor() or platform.machine()


def libraries() -> dict[str, Callable[[Case], dict[str, Callable[[], object]]]]:
    """Return the libraries to time; ursa only where it imports."""
    found: dict[str, Callable[[Case], dict[str, Callable[[], object]]]] = {
        f"pybbs {pybbs.__version__}": pybbs_operations,
        "libbbs a584c13": libbbs_operations,
    }
    try:
        ursa = importlib.import_module("ursa_bbs_signatures")
    except ImportError:
        print("ursa-bbs-signatures is not installed; leaving it out.\n")
    else:
        version = importlib.import_module("ursa_bbs_signatures.version")
        found[f"ursa-bbs-signatures {version.__version__}"] = lambda case: ursa_operations(
            ursa, case
        )
    return found


def seconds_once(operation: Callable[[], object]) -> float:
    """Return the time one call takes, in seconds."""
    start = time.perf_counter()
    operation()
    return time.perf_counter() - start


def time_caps() -> None:
    """Time single pybbs calls at its limits, as a verifier would face them.

    The first Sign computes and caches the generators for 65,535 messages.
    Every later call finds them in the cache.
    """
    secret_key = pybbs.generate_secret_key(ciphersuite=SUITE)
    public_key = pybbs.sk_to_pk(secret_key)
    many = [b"\x00"] * MAX_MESSAGES
    sign_many = partial(pybbs.sign, secret_key, public_key, many, ciphersuite=SUITE)
    rows = [("Sign, first call (computes the generators)", seconds_once(sign_many))]
    signature = sign_many()
    rows.append(("Sign, generators cached", seconds_once(sign_many)))
    verify_many = partial(pybbs.verify, public_key, signature, many, ciphersuite=SUITE)
    rows.append(("Verify", seconds_once(verify_many)))
    prove = partial(pybbs.proof_gen, public_key, signature, many, [], ciphersuite=SUITE)
    rows.append(("ProofGen, none disclosed", seconds_once(prove)))
    proof = prove()
    check = partial(pybbs.proof_verify, public_key, proof, [], [], ciphersuite=SUITE)
    rows.append((f"ProofVerify, {len(proof):,}-byte proof", seconds_once(check)))
    print(f"\n{MAX_MESSAGES:,} one-byte messages, one call each, in seconds.\n")
    print("| Call | Seconds |\n|---|---:|")
    for name, seconds in rows:
        print(f"| {name} | {seconds:.2f} |")

    big = [b"\xa5" * MAX_MESSAGE_SIZE] * (MAX_TOTAL_MESSAGE_SIZE // MAX_MESSAGE_SIZE)
    signature = pybbs.sign(secret_key, public_key, big, ciphersuite=SUITE)
    verify_big = partial(pybbs.verify, public_key, signature, big, ciphersuite=SUITE)
    print(f"\nVerify of {len(big)} messages of 16 MiB (256 MiB in total), in seconds.\n")
    print(f"| Call | Seconds |\n|---|---:|\n| Verify | {seconds_once(verify_big):.2f} |")


def main() -> int:
    """Time every library and print a Markdown table with the machine details."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--counts", default="1,10,100", help="message counts, comma separated")
    parser.add_argument("--seconds", type=float, default=1.0, help="time per measurement")
    parser.add_argument("--caps", action="store_true", help="time pybbs at its limits instead")
    arguments = parser.parse_args()
    counts = [int(count) for count in arguments.counts.split(",")]
    timed = {} if arguments.caps else libraries()
    print(f"- CPU: {cpu_model()}, {os.cpu_count()} logical cores")
    print(f"- OS: {platform.platform()}")
    print(f"- Python: {platform.python_implementation()} {platform.python_version()}")
    if arguments.caps:
        time_caps()
        return 0
    print(f"- Ciphersuite: {SUITE.name}, {MESSAGE_SIZE}-byte messages, every other one disclosed")
    print("\nMedian time per call, in milliseconds.\n")
    print("| Library | Messages | " + " | ".join(OPERATIONS) + " |")
    print("|---|---:|" + "---:|" * len(OPERATIONS))
    for count in counts:
        case = Case.random(count)
        for name, make in timed.items():
            operations = make(case)
            cells = [f"{median_ms(operations[o], arguments.seconds):.2f}" for o in OPERATIONS]
            print(f"| {name} | {count} | " + " | ".join(cells) + " |", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
