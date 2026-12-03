"""Cloud Control Plane PANIC sync & local cache for agent-killswitch (stdlib only).

Polls `GET <cloud_url>/api/v1/killswitch/state` with `Authorization: Bearer <key>`
and caches the remote killswitch policy locally. If remote `master_panic` is true,
immediately latches local `state.json` (fail-safe tighten-only) so Dashboard's
Big Red PANIC button genuinely halts local agents even if the host goes offline.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_CLOUD_URL = "https://integrityharness.dev"
DEFAULT_CLOUD_TIMEOUT = 3.0
DEFAULT_CLOUD_TTL = 15.0
DEFAULT_CLOUD_BACKOFF = 30.0
MAX_CLOUD_RESPONSE_BYTES = 1024 * 1024
USER_AGENT = "integrity-harness-cli/1.2"
CLOUD_CACHE_SCHEMA = "agent-killswitch-cloud-cache/v1"

CloudFetcher = Callable[[str, str, float], dict[str, Any]]


class CorruptCloudCacheError(ValueError):
    """Raised when an existing cloud_cache.json file is corrupt or malformed."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


def _allow_insecure_local_flag(allow_insecure_local: bool | None) -> bool:
    if allow_insecure_local is not None:
        return bool(allow_insecure_local)
    raw = (os.environ.get("AGENT_KILLSWITCH_ALLOW_INSECURE_LOCAL") or "").strip().lower()
    return raw in ("1", "true", "yes")


def _validate_cloud_base_url(url: str, *, allow_insecure_local: bool | None = None) -> str:
    """Enforces HTTPS-only cloud base URLs to protect Bearer tokens.

    Plaintext ``http://`` is rejected unless the target host is explicit loopback
    (``127.0.0.1``, ``localhost``, ``[::1]``) AND ``allow_insecure_local=True``
    (or ``AGENT_KILLSWITCH_ALLOW_INSECURE_LOCAL=1``) is explicitly opted in.
    """
    clean = url.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(clean)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("https", "http"):
        raise ValueError("Cloud URL must start with https://")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Cloud URL must include a valid hostname")
    if scheme == "https":
        return clean
    if host in _LOOPBACK_HOSTS and _allow_insecure_local_flag(allow_insecure_local):
        return clean
    raise ValueError(
        "Cloud URL must use https:// to protect Bearer tokens "
        "(plaintext http:// is rejected; loopback requires allow_insecure_local=True)"
    )


def resolve_cloud_url(
    cloud_url: str | None = None,
    *,
    default_if_empty: bool = False,
    allow_insecure_local: bool | None = None,
) -> str | None:
    """Resolves cloud base URL from CLI argument, `INTEGRITY_CLOUD_URL`, or `INTEGRITY_BASE_URL`."""
    raw = (
        cloud_url
        or os.environ.get("INTEGRITY_CLOUD_URL")
        or os.environ.get("INTEGRITY_BASE_URL")
        or ""
    ).strip()
    if not raw:
        return DEFAULT_CLOUD_URL if default_if_empty else None
    return _validate_cloud_base_url(raw, allow_insecure_local=allow_insecure_local)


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


def resolve_cloud_backoff(backoff: float | None = None) -> float:
    """Resolves negative-cache backoff in seconds from argument or `INTEGRITY_CLOUD_BACKOFF` (default 30s)."""
    if backoff is not None:
        return max(0.0, float(backoff))
    raw = (os.environ.get("INTEGRITY_CLOUD_BACKOFF") or "").strip()
    if not raw:
        return DEFAULT_CLOUD_BACKOFF
    try:
        return max(0.0, float(raw))
    except ValueError:
        return DEFAULT_CLOUD_BACKOFF


def cloud_cache_path(state_file: Path) -> Path:
    """Returns local cache file path for cloud killswitch state."""
    override = (os.environ.get("AGENT_KILLSWITCH_CLOUD_CACHE") or "").strip()
    if override:
        return Path(override)
    return state_file.with_name("cloud_cache.json")


def _fallback_cache_path() -> Path:
    return Path.home() / ".agent-killswitch" / "cloud_cache.json"


def _is_valid_cache_payload(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    state = data.get("state")
    if isinstance(state, dict):
        return True
    return state is None and isinstance(data.get("last_error_utc"), str)


def load_cloud_cache(state_file: Path, *, raise_on_corrupt: bool = False) -> dict[str, Any] | None:
    """Reads cached remote killswitch state if present and valid.

    Emits an explicit stderr warning if an existing cache file is corrupt or malformed,
    and raises `CorruptCloudCacheError` when `raise_on_corrupt=True`.
    """
    from . import core

    primary = cloud_cache_path(state_file)
    candidates = [primary]
    # Only fall back to ~/.agent-killswitch/cloud_cache.json when state_file lives
    # in a hardened read-only directory (e.g. /etc/agent-killswitch or ProgramData).
    if not (primary.parent.exists() and os.access(primary.parent, os.W_OK)):
        fallback = _fallback_cache_path()
        if fallback not in candidates:
            candidates.append(fallback)
    corrupt_exc: CorruptCloudCacheError | None = None
    for path in candidates:
        if not path.is_file():
            continue
        try:
            raw_text = core._read_text_retry(path)
        except OSError as exc:
            print(f"agent-killswitch: warning: unreadable cloud cache at {path}: {exc}", file=sys.stderr)
            corrupt_exc = CorruptCloudCacheError(f"Unreadable cloud cache at {path}: {exc}")
            continue
        try:
            data = json.loads(raw_text)
        except ValueError as exc:
            print(f"agent-killswitch: warning: corrupt cloud cache at {path}: {exc}", file=sys.stderr)
            corrupt_exc = CorruptCloudCacheError(f"Corrupt JSON in cloud cache at {path}: {exc}")
            continue
        if _is_valid_cache_payload(data):
            return data
        print(
            f"agent-killswitch: warning: malformed cloud cache at {path}: missing valid 'state' or backoff metadata",
            file=sys.stderr,
        )
        corrupt_exc = CorruptCloudCacheError(f"Malformed cloud cache at {path}")
    if raise_on_corrupt and corrupt_exc is not None:
        raise corrupt_exc
    return None


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    from . import core

    with core.state_lock(path):
        core._write_json_atomic(path, data)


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
    raw_version = inner.get("version")
    if isinstance(raw_version, bool) or raw_version is None:
        version = 0
    else:
        try:
            version = int(raw_version)
        except (TypeError, ValueError):
            version = 0
    normalized = {
        "schema": str(inner.get("schema") or "integrity-fleet-killswitch/v1"),
        "version": version,
        "master_panic": inner.get("master_panic", False) is True,
        "reason": str(inner.get("reason") or ""),
        "disabled_vendors": sorted({str(v).strip().lower() for v in disabled_vendors if str(v).strip()}),
        "disabled_scopes": sorted({str(s).strip().lower() for s in disabled_scopes if str(s).strip()}),
        "updated_utc": inner.get("updated_utc"),
        "updated_by": inner.get("updated_by"),
    }
    return normalized, (str(tenant_id) if tenant_id is not None else None)


def _extract_raw_socket(resp: Any) -> Any | None:
    fp = getattr(resp, "fp", None)
    raw = getattr(fp, "raw", None)
    sock = getattr(raw, "_sock", None)
    if sock is not None and hasattr(sock, "settimeout"):
        return sock
    sock = getattr(fp, "_sock", None)
    if sock is not None and hasattr(sock, "settimeout"):
        return sock
    return None


def default_cloud_fetcher(
    cloud_url: str,
    license_key: str,
    timeout: float = DEFAULT_CLOUD_TIMEOUT,
    *,
    allow_insecure_local: bool | None = None,
) -> dict[str, Any]:
    """Fetches `GET <cloud_url>/api/v1/killswitch/state` using stdlib `urllib.request`.

    Enforces HTTPS-only transport (except explicit loopback with `allow_insecure_local=True`)
    and a strict total wall-clock deadline across connection + chunk reads
    so slow-trickle responses cannot stall hook hot paths.
    """
    validated_base = _validate_cloud_base_url(cloud_url, allow_insecure_local=allow_insecure_local)
    endpoint = f"{validated_base}/api/v1/killswitch/state"
    total_timeout = max(0.01, float(timeout))
    deadline = time.monotonic() + total_timeout
    req = urllib.request.Request(  # noqa: S310
        endpoint,
        method="GET",
        headers={
            "Authorization": f"Bearer {license_key}",
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=total_timeout) as resp:  # noqa: S310
        raw_sock = _extract_raw_socket(resp)
        chunks: list[bytes] = []
        total_bytes = 0
        read_chunk = getattr(resp, "read1", None) or resp.read
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Cloud killswitch fetch exceeded {total_timeout:.2f}s wall-clock deadline")
            if raw_sock is not None:
                try:
                    raw_sock.settimeout(remaining)
                except OSError:
                    pass
            try:
                chunk = read_chunk(8192)
            except TypeError:
                chunk = resp.read()
                if chunk:
                    total_bytes += len(chunk)
                    if total_bytes > MAX_CLOUD_RESPONSE_BYTES:
                        raise ValueError("Cloud killswitch response exceeded maximum allowed size") from None
                    chunks.append(chunk)
                break
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > MAX_CLOUD_RESPONSE_BYTES:
                raise ValueError("Cloud killswitch response exceeded maximum allowed size")
            chunks.append(chunk)
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Cloud killswitch fetch exceeded {total_timeout:.2f}s wall-clock deadline")
        body = b"".join(chunks).decode("utf-8", errors="replace")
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
    changed = False

    def _apply_latch(local: dict[str, Any]) -> bool:
        nonlocal changed
        if not local.get("master_panic", False) or local.get("note") != note:
            local["master_panic"] = True
            local["note"] = note
            changed = True
            return True
        return False

    try:
        core.mutate_state(state_file, _apply_latch, actor="cloud-sync", allow_init=True)
        if changed:
            core.log_audit_event(
                "cloud_panic_latched",
                {"reason": note, "state_file": str(state_file)},
            )
        return True
    except (OSError, TimeoutError):
        return False


def sync_cloud_state(
    *,
    state_file: Path,
    cloud_url: str | None = None,
    license_key: str | None = None,
    ttl: float | None = None,
    backoff: float | None = None,
    force: bool = False,
    timeout: float = DEFAULT_CLOUD_TIMEOUT,
    fetcher: CloudFetcher | None = None,
    now_fn: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """Synchronizes remote killswitch state with TTL caching, negative-cache backoff, and offline fallback.

    Never persists or returns the license key.
    """
    active_fetcher = fetcher or default_cloud_fetcher
    resolved_key = resolve_license_key(license_key)
    resolved_url = resolve_cloud_url(cloud_url, default_if_empty=bool(resolved_key))
    effective_ttl = resolve_cloud_ttl(ttl)
    effective_backoff = resolve_cloud_backoff(backoff)
    cached = load_cloud_cache(state_file)
    cached_state = cached.get("state") if isinstance(cached, dict) and isinstance(cached.get("state"), dict) else None
    now = now_fn()

    if not resolved_url or not resolved_key:
        return {
            "configured": False,
            "ok": False,
            "online": False,
            "from_cache": cached_state is not None,
            "cloud_url": resolved_url,
            "state": cached_state,
            "latched_local_panic": False,
            "error": "Cloud sync requires license key (INTEGRITY_LICENSE_KEY or --license-key).",
        }

    if (
        not force
        and cached is not None
        and cached_state is not None
        and cached.get("cloud_url") == resolved_url
        and isinstance(cached.get("fetched_at"), (int, float))
        and (now - float(cached["fetched_at"])) < effective_ttl
    ):
        latched = False
        if cached_state.get("master_panic") is True:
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

    if (
        not force
        and cached is not None
        and cached.get("cloud_url") == resolved_url
        and effective_backoff > 0
        and isinstance(cached.get("last_error_at"), (int, float))
        and float(cached["last_error_at"]) >= float(cached.get("fetched_at") or 0.0)
        and (now - float(cached["last_error_at"])) < effective_backoff
    ):
        latched = False
        if cached_state and cached_state.get("master_panic") is True:
            latched = _latch_local_panic(state_file, str(cached_state.get("reason") or ""))
        return {
            "configured": True,
            "ok": False,
            "online": False,
            "from_cache": cached_state is not None,
            "backoff_active": True,
            "cloud_url": resolved_url,
            "tenant_id": cached.get("tenant_id"),
            "state": cached_state,
            "latched_local_panic": latched,
            "error": str(cached.get("last_error") or "Cloud backoff active"),
        }

    try:
        raw = active_fetcher(resolved_url, resolved_key, timeout)
        remote_state, tenant_id = normalize_remote_state(raw)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, RuntimeError) as exc:
        err_msg = f"{type(exc).__name__}: {exc}"
        same_url = cached is not None and cached.get("cloud_url") == resolved_url
        neg_payload: dict[str, Any] = {
            "schema": CLOUD_CACHE_SCHEMA,
            "cloud_url": resolved_url,
            "tenant_id": cached.get("tenant_id") if same_url else None,
            "fetched_at": cached.get("fetched_at") if same_url else None,
            "fetched_utc": cached.get("fetched_utc") if same_url else None,
            "state": cached_state if same_url else None,
            "last_error_at": now,
            "last_error_utc": _utc_now(),
            "last_error": err_msg,
        }
        save_cloud_cache(state_file, neg_payload)
        latched = False
        if cached_state and cached_state.get("master_panic") is True:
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
            "error": err_msg,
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
    if remote_state.get("master_panic") is True:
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
    if cloud_state.get("master_panic") is True:
        reason_detail = str(cloud_state.get("reason") or "Fleet panic active").strip()
        return False, f"CLOUD MASTER PANIC ACTIVE: all AI agent access is blocked ({reason_detail})"
    disabled_vendors = {str(v).strip().lower() for v in cloud_state.get("disabled_vendors") or []}
    if detected_vendor in disabled_vendors:
        return False, f"CLOUD KILLSWITCH OFF: access for vendor '{detected_vendor}' is disabled remotely"
    disabled_scopes = {str(s).strip().lower() for s in cloud_state.get("disabled_scopes") or []}
    if action and action != "any" and action.lower() in disabled_scopes:
        return False, f"CLOUD SCOPE DISABLED: scope '{action}' is disabled remotely for all agents"
    return True, None
