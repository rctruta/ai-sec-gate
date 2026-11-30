"""ai-sec-gate: security posture verifier, semantic AST scanner, and hook prover."""
from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

from ai_sec_gate.testing import (
    assert_constant_time_verifier,
    assert_salted_kdf,
    assert_token_entropy,
)

try:
    __version__ = version("ai-sec-gate")
except PackageNotFoundError:
    __version__ = "0.0.0-dev"

__all__ = [
    "__version__",
    "assert_constant_time_verifier",
    "assert_salted_kdf",
    "assert_token_entropy",
]
