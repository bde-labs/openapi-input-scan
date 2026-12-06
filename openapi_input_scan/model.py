"""Shared types."""

from typing import NamedTuple


class InputError(Exception):
    """Unusable input; the CLI prints it after `error: ` and exits 2."""


class Finding(NamedTuple):
    pointer: str
    rule: str
    severity: str
    message: str
