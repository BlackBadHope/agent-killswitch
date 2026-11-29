"""Local multi-vendor AI coding agent killswitch (stdlib only)."""

from __future__ import annotations

from .ancestry import detect_vendor, get_process_ancestor_names, web_actor
from .core import (
    EXIT_ALLOWED,
    EXIT_REFUSED,
    KillswitchRefusedError,
    check_or_refuse,
    is_allowed,
    load_state,
    save_state,
)

__version__ = "0.1.0"

__all__ = [
    "EXIT_ALLOWED",
    "EXIT_REFUSED",
    "KillswitchRefusedError",
    "__version__",
    "check_or_refuse",
    "detect_vendor",
    "get_process_ancestor_names",
    "is_allowed",
    "load_state",
    "save_state",
    "web_actor",
]
