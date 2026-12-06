"""Calls from many threads at once.

The native functions release the GIL, and the free-threaded build runs
without one, so these tests run real work in parallel on both.
"""

from __future__ import annotations

import subprocess
import sys
import sysconfig
import textwrap
import threading
from concurrent.futures import ThreadPoolExecutor

import pybbs
from pybbs import Ciphersuite, SecretKey

THREADS = 16


def test_the_gil_stays_off_on_a_free_threaded_build() -> None:
    # An extension that does not declare free-threading support turns the
    # GIL back on when it is imported.
    free_threaded = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
    gil_enabled = getattr(sys, "_is_gil_enabled", lambda: True)()
    assert gil_enabled is not free_threaded


def test_every_operation_from_many_threads_at_once() -> None:
    keys = [
        SecretKey.from_key_material(bytes([seed]) * 32, ciphersuite=suite)
        for seed in range(4)
        for suite in Ciphersuite
    ]
    start = threading.Barrier(THREADS)

    def work(task: int) -> bool:
        if task < THREADS:
            start.wait()
        key = keys[task % len(keys)]
        public_key = key.public_key()
        messages = [bytes([task]) * (task % 50), b"shared", task.to_bytes(4, "big")]
        signature = key.sign(messages, header=b"header")
        indexes = [1] if task % 2 else [0, 2]
        proof = public_key.proof_gen(signature, messages, indexes, header=b"header")
        disclosed = [messages[index] for index in indexes]
        changed = [*messages[:2], b"changed"]
        try:
            public_key.proof_gen(signature, changed, indexes, header=b"header")
        except pybbs.InvalidSignatureError:
            refused = True
        else:
            refused = False
        return (
            refused
            and public_key.verify(signature, messages, header=b"header")
            and not public_key.verify(signature, changed, header=b"header")
            and public_key.proof_verify(proof, disclosed, indexes, header=b"header")
            and not public_key.proof_verify(proof, disclosed, indexes)
        )

    with ThreadPoolExecutor(max_workers=THREADS) as pool:
        results = list(pool.map(work, range(10 * THREADS)))
    assert all(results)


def test_many_threads_grow_a_cold_generator_cache() -> None:
    # The generators are cached per process, so a new interpreter is the
    # only way to start cold. Each thread asks for another number of
    # messages, which makes the cache grow while other threads read it.
    script = textwrap.dedent(
        f"""
        import threading
        from concurrent.futures import ThreadPoolExecutor

        from pybbs import Ciphersuite, SecretKey

        THREADS = {THREADS}
        start = threading.Barrier(THREADS)

        def work(task):
            start.wait()
            suite = list(Ciphersuite)[task % 2]
            key = SecretKey.from_key_material(bytes([task]) * 32, ciphersuite=suite)
            public_key = key.public_key()
            messages = [bytes([index]) for index in range(1 + 7 * task)]
            signature = key.sign(messages)
            proof = public_key.proof_gen(signature, messages, [0])
            return public_key.verify(signature, messages) and public_key.proof_verify(
                proof, messages[:1], [0]
            )

        with ThreadPoolExecutor(max_workers=THREADS) as pool:
            assert all(pool.map(work, range(THREADS)))
        print("ok")
        """
    )
    result = subprocess.run(  # noqa: S603 - runs this interpreter on a fixed script
        [sys.executable, "-W", "error", "-c", script],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "ok\n"
