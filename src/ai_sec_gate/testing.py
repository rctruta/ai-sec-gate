"""Behavioral security test helpers for password KDFs, CSPRNG tokens, and verifiers.

Downstream test suites import these helpers to prove behavioral invariants
(such as per-call random salting and length-safe constant-time verification)
without adding external runtime dependencies.
"""
from __future__ import annotations

from collections.abc import Callable
import hmac
import time
from typing import Any

HashOutput = bytes | str | tuple[bytes | str, ...]


def _normalize_kdf_output(value: HashOutput) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, tuple) and value:
        parts = [_normalize_kdf_output(part) for part in value]
        return b"|".join(parts)
    raise AssertionError(
        f"KDF output must be bytes, str, or non-empty tuple of bytes/str; got {type(value).__name__}."
    )


def _measured_output_length(value: HashOutput) -> int:
    if isinstance(value, (bytes, str)):
        return len(value)
    if isinstance(value, tuple):
        return sum(_measured_output_length(part) for part in value)
    return 0


def assert_salted_kdf(
    hash_fn: Callable[[Any], HashOutput],
    verify_fn: Callable[[Any, Any], bool] | None = None,
    *,
    sample_input: bytes | str = b"correct-horse-battery-staple",
    wrong_input: bytes | str = b"wrong-horse-battery-staple",
    min_output_len: int = 16,
    min_elapsed_ms: float = 0.0,
) -> tuple[HashOutput, HashOutput]:
    """Prove that `hash_fn` applies a fresh random salt per call and verifies cleanly.

    Raises AssertionError if:
    - hashing the same input twice yields identical output (unsalted or static salt),
    - output length is below `min_output_len`,
    - single-call duration falls below `min_elapsed_ms`, or
    - `verify_fn` fails to accept valid hashes or fails to reject `wrong_input`.
    """
    t0 = time.perf_counter()
    first_out = hash_fn(sample_input)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    second_out = hash_fn(sample_input)

    first_norm = _normalize_kdf_output(first_out)
    second_norm = _normalize_kdf_output(second_out)

    if _measured_output_length(first_out) < min_output_len:
        raise AssertionError(
            f"KDF output length ({_measured_output_length(first_out)}) is shorter than min_output_len={min_output_len}."
        )

    if hmac.compare_digest(first_norm, second_norm):
        raise AssertionError(
            "KDF produced identical outputs for the same input; password hashing must use a unique random salt per call."
        )

    if min_elapsed_ms > 0.0 and elapsed_ms < min_elapsed_ms:
        raise AssertionError(
            f"KDF completed in {elapsed_ms:.3f} ms, below min_elapsed_ms={min_elapsed_ms:.3f} ms work-factor floor."
        )

    if verify_fn is not None:
        if verify_fn(sample_input, first_out) is not True:
            raise AssertionError("verify_fn rejected first valid KDF output.")
        if verify_fn(sample_input, second_out) is not True:
            raise AssertionError("verify_fn rejected second valid KDF output.")
        if verify_fn(wrong_input, first_out) is not False:
            raise AssertionError("verify_fn failed to reject wrong_input against KDF output.")

    return first_out, second_out


def assert_token_entropy(
    token_fn: Callable[[], bytes | str],
    *,
    samples: int = 64,
    min_length: int = 16,
) -> list[bytes | str]:
    """Prove that a token generator yields unique, non-trivial outputs across `samples` calls."""
    if samples < 2:
        raise ValueError("samples must be >= 2")

    generated: list[bytes | str] = []
    seen: set[bytes] = set()
    alphabet: set[int] = set()

    for _ in range(samples):
        tok = token_fn()
        if not isinstance(tok, (bytes, str)):
            raise AssertionError(f"Token generator must return bytes or str; got {type(tok).__name__}.")
        if len(tok) < min_length:
            raise AssertionError(f"Generated token length {len(tok)} is below min_length={min_length}.")
        raw = tok if isinstance(tok, bytes) else tok.encode("utf-8")
        if raw in seen:
            raise AssertionError("Duplicate token observed; generator lacks cryptographic randomness.")
        seen.add(raw)
        alphabet.update(raw)
        generated.append(tok)

    if len(alphabet) < 8:
        raise AssertionError(
            f"Token alphabet diversity ({len(alphabet)} distinct byte values) is suspiciously low."
        )

    return generated


def assert_constant_time_verifier(
    verify_fn: Callable[[Any, Any], bool],
    *,
    expected: bytes | str,
    valid_candidate: bytes | str | None = None,
) -> None:
    """Prove a secret/MAC verifier accepts valid input and safely rejects mutations & length mismatches."""
    candidate = expected if valid_candidate is None else valid_candidate
    if not expected:
        raise ValueError("expected value must be non-empty")

    if verify_fn(expected, candidate) is not True:
        raise AssertionError("Verifier rejected matching expected and valid_candidate inputs.")

    mutations: list[bytes | str]
    if isinstance(candidate, bytes):
        first_flipped = bytes([candidate[0] ^ 0x01]) + candidate[1:]
        last_flipped = candidate[:-1] + bytes([candidate[-1] ^ 0x01])
        mutations = [first_flipped, last_flipped, candidate + b"\x00", candidate[:-1], b""]
    else:
        alt_first = ("B" if candidate[0] != "B" else "A") + candidate[1:]
        alt_last = candidate[:-1] + ("9" if candidate[-1] != "9" else "8")
        mutations = [alt_first, alt_last, candidate + "0", candidate[:-1], ""]

    for mutated in mutations:
        try:
            verdict = verify_fn(expected, mutated)
        except Exception as exc:  # noqa: BLE001
            raise AssertionError(
                f"Verifier raised {type(exc).__name__} on mutated/mismatched-length candidate instead of returning False."
            ) from exc
        if verdict is not False:
            raise AssertionError("Verifier failed to return False for tampered candidate.")
