"""Local multi-vendor AI coding agent killswitch (stdlib only)."""

from __future__ import annotations

from .ancestry import detect_vendor, get_process_ancestor_names, web_actor
from .cloud import sync_cloud_state
from .core import (
    EXIT_ALLOWED,
    EXIT_HOOK_BLOCK,
    EXIT_REFUSED,
    KillswitchRefusedError,
    check_or_refuse,
    format_hook_refusal,
    is_allowed,
    load_state,
    save_state,
)
from .hooks import install_hooks, uninstall_hooks
from .network import (
    default_hardened_state_path,
    freeze_or_thaw_agents,
    harden_state,
    net_cut,
    net_restore,
    net_status,
)

__version__ = "0.3.3"

__all__ = [
    "EXIT_ALLOWED",
    "EXIT_HOOK_BLOCK",
    "EXIT_REFUSED",
    "KillswitchRefusedError",
    "MCPServer",
    "__version__",
    "check_or_refuse",
    "default_hardened_state_path",
    "detect_vendor",
    "format_hook_refusal",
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
    "serve_stdio",
    "sync_cloud_state",
    "uninstall_hooks",
    "web_actor",
]


def __getattr__(name: str):
    if name in ("MCPServer", "serve_stdio"):
        from . import mcp_server

        return getattr(mcp_server, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
