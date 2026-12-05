"""Validate the enforcement mode at service startup."""

import os

ENFORCE = "enforce"


def current(env=None) -> str:
    config = os.environ if env is None else env
    value = config.get("GATE_MODE", ENFORCE).strip().lower()
    if value != ENFORCE:
        raise RuntimeError("GATE_MODE must be enforce")
    return value
