"""Cloud Control Plane PANIC sync & local cache for agent-killswitch (stdlib only).

Polls `GET <cloud_url>/api/v1/killswitch/state` with `Authorization: Bearer <key>`
and caches the remote killswitch policy locally. If remote `master_panic` is true,
immediately latches local `state.json` (fail-safe tighten-only) so Dashboard's
Big Red PANIC button genuinely halts local agents even if the host goes offline.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_CLOUD_URL = "https://integrity.subnet.zp.ua"
DEFAULT_CLOUD_TIMEOUT = 3.0
DEFAULT_CLOUD_TTL = 15.0
USER_AGENT = "integrity-harness-cli/1.2"
CLOUD_CACHE_SCHEMA = "agent-killswitch-cloud-cache/v1"

CloudFetcher = Callable[[str, str, float], dict[str, Any]]


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_cloud_url(cloud_url: str | None = None, *, default_if_empty: bool = False) -> str | None:
    """Resolves cloud base URL from CLI argument or `INTEGRITY_CLOUD_URL`."""
    raw = (cloud_url or os.environ.get("INTEGRITY_CLOUD_URL") or "").strip()
    if not raw:
        return DEFAULT_CLOUD_URL if default_if_empty else None
    clean = raw.rstrip("/")
    if not (clean.startswith("https://") or clean.startswith("http://")):
        raise ValueError("Cloud URL must start with https:// or http://")
    return clean


def resolve_license_key(license_key: str | None = None) -> str | None:
    """Resolves API license key from CLI argument or `INTEGRITY_LICENSE_KEY`."""
    raw = (license_key or os.environ.get("INTEGRITY_LICENSE_KEY") or "").strip()
    return raw or None


def resolve_cloud_ttl(ttl: float | None = None) -> float:
    """Resolves cache TTL in seconds from argument or `INTEGRITY_CLOUD_TTL` (default 15s)."""
    if ttl is not None:
        return max(0.0, float(ttl))
    raw = (os.environ.get("INTEGRITY_CLOUD_TTL") or "").strip()
    if not raw:
        return DEFAULT_CLOUD_TTL
    try:
        return max(0.0, float(raw))
    except ValueError:
        return DEFAULT_CLOUD_TTL


def cloud_cache_path(state_file: Path) -> Path:
    """Returns local cache file path for cloud killswitch state."""
    override = (os.environ.get("AGENT_KILLSWITCH_CLOUD_CACHE") or "").strip()
    if override:
        return Path(override)
    return state_file.with_name("cloud_cache.json")


def _fallback_cache_path() -> Path:
    return Path.home() / ".agent-killswitch" / "cloud_cache.json"


def load_cloud_cache(state_file: Path) -> dict[str, Any] | None:
    """Reads cached remote killswitch state if present and valid."""
    primary = cloud_cache_path(state_file)
    candidates = [primary]
    # Only fall back to ~/.agent-killswitch/cloud_cache.json when state_file lives
    # in a hardened read-only directory (e.g. /etc/agent-killswitch or ProgramData).
    if not (primary.parent.exists() and os.access(primary.parent, os.W_OK)):
        fallback = _fallback_cache_path()
        if fallback not in candidates:
            candidates.append(fallback)
    for path in candidates:
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and isinstance(data.get("state"), dict):
            return data
    return None


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def save_cloud_cache(state_file: Path, payload: dict[str, Any]) -> Path | None:
    """Atomically writes cloud cache next to state_file (or ~/.agent-killswitch if read-only)."""
    primary = cloud_cache_path(state_file)
    try:
        _atomic_write_json(primary, payload)
        return primary
    except OSError:
        fallback = _fallback_cache_path()
        if fallback == primary:
            return None
        try:
            _atomic_write_json(fallback, payload)
            return fallback
        except OSError:
            return None


def normalize_remote_state(raw_payload: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """Extracts normalized killswitch state dict and optional tenant_id from cloud API JSON."""
    tenant_id = raw_payload.get("tenant_id")
    inner = raw_payload.get("state") if isinstance(raw_payload.get("state"), dict) else raw_payload
    if not isinstance(inner, dict):
        raise ValueError("Cloud killswitch response missing 'state' object")
    disabled_vendors = inner.get("disabled_vendors") or []
    disabled_scopes = inner.get("disabled_scopes") or []
    if not isinstance(disabled_vendors, list) or not isinstance(disabled_scopes, list):
        raise ValueError("Cloud killswitch disabled_vendors/disabled_scopes must be lists")
    normalized = {
        "schema": str(inner.get("schema") or "integrity-fleet-killswitch/v1"),
        "version": int(inner.get("version") or 0),
        "master_panic": bool(inner.get("master_panic", False)),
        "reason": str(inner.get("reason") or ""),
        "disabled_vendors": sorted({str(v).strip().lower() for v in disabled_vendors if str(v).strip()}),
        "disabled_scopes": sorted({str(s).strip().lower() for s in disabled_scopes if str(s).strip()}),
        "updated_utc": inner.get("updated_utc"),
        "updated_by": inner.get("updated_by"),
    }
    return normalized, (str(tenant_id) if tenant_id is not None else None)


def default_cloud_fetcher(
    cloud_url: str,
    license_key: str,
    timeout: float = DEFAULT_CLOUD_TIMEOUT,
) -> dict[str, Any]:
    """Fetches `GET <cloud_url>/api/v1/killswitch/state` using stdlib `urllib.request`."""
    endpoint = f"{cloud_url.rstrip('/')}/api/v1/killswitch/state"
    if not (endpoint.startswith("https://") or endpoint.startswith("http://")):
        raise ValueError("Cloud endpoint must use http:// or https://")
    req = urllib.request.Request(  # noqa: S310
        endpoint,
        method="GET",
        headers={
            "Authorization": f"Bearer {license_key}",
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        body = resp.read().decode("utf-8", errors="replace")
    parsed = json.loads(body)
    if not isinstance(parsed, dict):
        raise ValueError("Cloud killswitch response must be a JSON object")
    if parsed.get("ok") is False:
        raise RuntimeError(str(parsed.get("error") or "Cloud killswitch API returned ok=false"))
    return parsed


def _latch_local_panic(state_file: Path, reason: str) -> bool:
    """Best-effort local fail-safe panic latch when remote master_panic is active."""
    from . import core

    note = f"Cloud PANIC latched: {reason}" if reason else "Cloud PANIC latched from Control Plane"
    try:
        local = core.load_state(state_file, create_if_missing=False)
        if not local.get("master_panic", False) or local.get("note") != note:
            local["master_panic"] = True
            local["note"] = note
            core.save_state(state_file, local, actor="cloud-sync")
            core.log_audit_event(
                "cloud_panic_latched",
                {"reason": note, "state_file": str(state_file)},
            )
        return True
    except OSError:
        return False


def sync_cloud_state(
    *,
    state_file: Path,
    cloud_url: str | None = None,
    license_key: str | None = None,
    ttl: float | None = None,
    force: bool = False,
    timeout: float = DEFAULT_CLOUD_TIMEOUT,
    fetcher: CloudFetcher | None = None,
    now_fn: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """Synchronizes remote killswitch state with TTL caching and offline fallback.

    Never persists or returns the license key.
    """
    active_fetcher = fetcher or default_cloud_fetcher
    resolved_key = resolve_license_key(license_key)
    resolved_url = resolve_cloud_url(cloud_url, default_if_empty=bool(resolved_key))
    effective_ttl = resolve_cloud_ttl(ttl)
    cached = load_cloud_cache(state_file)
    now = now_fn()

    if not resolved_url or not resolved_key:
        return {
            "configured": False,
            "ok": False,
            "online": False,
            "from_cache": bool(cached),
            "cloud_url": resolved_url,
            "state": cached["state"] if cached else None,
            "latched_local_panic": False,
            "error": "Cloud sync requires license key (INTEGRITY_LICENSE_KEY or --license-key).",
        }

    if (
        not force
        and cached is not None
        and cached.get("cloud_url") == resolved_url
        and isinstance(cached.get("fetched_at"), (int, float))
        and (now - float(cached["fetched_at"])) < effective_ttl
    ):
        cached_state = cached["state"]
        latched = False
        if cached_state.get("master_panic"):
            latched = _latch_local_panic(state_file, str(cached_state.get("reason") or ""))
        return {
            "configured": True,
            "ok": True,
            "online": False,
            "from_cache": True,
            "cloud_url": resolved_url,
            "tenant_id": cached.get("tenant_id"),
            "state": cached_state,
            "latched_local_panic": latched,
            "error": None,
        }

    try:
        raw = active_fetcher(resolved_url, resolved_key, timeout)
        remote_state, tenant_id = normalize_remote_state(raw)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, RuntimeError) as exc:
        cached_state = cached["state"] if cached else None
        latched = False
        if cached_state and cached_state.get("master_panic"):
            latched = _latch_local_panic(state_file, str(cached_state.get("reason") or ""))
        return {
            "configured": True,
            "ok": False,
            "online": False,
            "from_cache": cached_state is not None,
            "cloud_url": resolved_url,
            "tenant_id": cached.get("tenant_id") if cached else None,
            "state": cached_state,
            "latched_local_panic": latched,
            "error": f"{type(exc).__name__}: {exc}",
        }

    cache_payload = {
        "schema": CLOUD_CACHE_SCHEMA,
        "cloud_url": resolved_url,
        "tenant_id": tenant_id,
        "fetched_at": now,
        "fetched_utc": _utc_now(),
        "state": remote_state,
    }
    cache_written = save_cloud_cache(state_file, cache_payload)
    latched = False
    if remote_state.get("master_panic"):
        latched = _latch_local_panic(state_file, str(remote_state.get("reason") or ""))

    return {
        "configured": True,
        "ok": True,
        "online": True,
        "from_cache": False,
        "cloud_url": resolved_url,
        "tenant_id": tenant_id,
        "cache_file": str(cache_written) if cache_written else None,
        "state": remote_state,
        "latched_local_panic": latched,
        "error": None,
    }


def evaluate_cloud_state(
    *,
    detected_vendor: str,
    action: str,
    cloud_state: dict[str, Any] | None,
) -> tuple[bool, str | None]:
    """Evaluates cached/remote cloud policy against the caller vendor and action scope."""
    if not cloud_state or detected_vendor == "owner":
        return True, None
    if cloud_state.get("master_panic"):
        reason_detail = str(cloud_state.get("reason") or "Fleet panic active").strip()
        return False, f"CLOUD MASTER PANIC ACTIVE: all AI agent access is blocked ({reason_detail})"
    disabled_vendors = {str(v).strip().lower() for v in cloud_state.get("disabled_vendors") or []}
    if detected_vendor in disabled_vendors:
        return False, f"CLOUD KILLSWITCH OFF: access for vendor '{detected_vendor}' is disabled remotely"
    disabled_scopes = {str(s).strip().lower() for s in cloud_state.get("disabled_scopes") or []}
    if action and action != "any" and action.lower() in disabled_scopes:
        return False, f"CLOUD SCOPE DISABLED: scope '{action}' is disabled remotely for all agents"
    return True, None
