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
from .hooks import install_hooks, uninstall_hooks
from .network import freeze_or_thaw_agents, harden_state, net_cut, net_restore, net_status

__version__ = "0.2.0"

__all__ = [
    "EXIT_ALLOWED",
    "EXIT_REFUSED",
    "KillswitchRefusedError",
    "__version__",
    "check_or_refuse",
    "detect_vendor",
    "freeze_or_thaw_agents",
    "get_process_ancestor_names",
    "harden_state",
    "install_hooks",
    "is_allowed",
    "load_state",
    "net_cut",
    "net_restore",
    "net_status",
    "save_state",
    "uninstall_hooks",
    "web_actor",
]
