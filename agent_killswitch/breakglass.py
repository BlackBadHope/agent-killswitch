"""Vendor-agnostic Break-Glass: time-bounded, audited, per-vendor emergency grants.

Break-Glass lets the human owner temporarily re-admit ONE vendor (any name matching the
vendor pattern: 2, 3, 10+ vendors, custom ones) while that vendor's switch (or a scope) is
OFF, e.g. to let a fallback agent repair an incident after the primary vendor was cut.

Hard invariants (enforced by ``evaluate`` and covered by tests):
  * Feature is OFF by default (``enabled: false``); OFF always denies, even with grants.
  * ``master_panic`` is checked by the caller BEFORE this module and always wins.
  * Grants are time-bounded (``expires_at``), clamped to ``max_ttl_min``; expiry fails closed.
  * Any malformed section/grant is treated as "no grant" (fail closed).
  * A grant may narrow scope (``scopes``): only listed actions are re-admitted.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

DEFAULT_MAX_TTL_MIN = 120
HARD_MAX_TTL_MIN = 24 * 60
SKEW_SECONDS = 60
_TS_FMT = "%Y-%m-%dT%H:%M:%SZ"


def default_section() -> dict[str, Any]:
    return {"enabled": False, "max_ttl_min": DEFAULT_MAX_TTL_MIN, "grants": {}}


def normalize(state: dict[str, Any]) -> dict[str, Any]:
    """Ensure state['breakglass'] exists with safe types (never enables anything)."""
    raw = state.get("breakglass")
    sec = default_section()
    if isinstance(raw, dict):
        sec["enabled"] = raw.get("enabled") is True
        ttl = raw.get("max_ttl_min")
        if isinstance(ttl, int) and not isinstance(ttl, bool) and 1 <= ttl <= HARD_MAX_TTL_MIN:
            sec["max_ttl_min"] = ttl
        grants = raw.get("grants")
        if isinstance(grants, dict):
            sec["grants"] = grants
    state["breakglass"] = sec
    return sec


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value, _TS_FMT).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _now(now: datetime | None) -> datetime:
    return now or datetime.now(timezone.utc)


def grant_status(grant: Any, now: datetime | None = None) -> str:
    """Return 'active', 'expired' or 'invalid'."""
    if not isinstance(grant, dict):
        return "invalid"
    exp = _parse_ts(grant.get("expires_at"))
    if exp is None:
        return "invalid"
    return "active" if _now(now) < exp else "expired"


def evaluate(
    state: dict[str, Any], vendor: str, action: str, now: datetime | None = None
) -> tuple[bool, str]:
    """Decide whether Break-Glass re-admits ``vendor`` for ``action``.

    Caller MUST have already refused on ``master_panic``; this is re-checked here as
    defense in depth.
    """
    if state.get("master_panic", False):
        return False, "master_panic overrides break-glass"
    raw = state.get("breakglass")
    if not isinstance(raw, dict) or raw.get("enabled") is not True:
        return False, "break-glass disabled"
    grants = raw.get("grants")
    grant = grants.get(vendor) if isinstance(grants, dict) else None
    if grant is None:
        return False, "no break-glass grant"
    status = grant_status(grant, now)
    if status != "active":
        return False, f"break-glass grant {status}"
    exp = _parse_ts(grant.get("expires_at"))
    max_ttl = raw.get("max_ttl_min")
    if not isinstance(max_ttl, int) or isinstance(max_ttl, bool) or not 1 <= max_ttl <= HARD_MAX_TTL_MIN:
        max_ttl = DEFAULT_MAX_TTL_MIN
    if exp is None or exp > _now(now) + timedelta(minutes=max_ttl, seconds=SKEW_SECONDS):
        return False, "break-glass grant exceeds max_ttl_min"
    scopes = grant.get("scopes")
    if scopes:
        if not isinstance(scopes, list) or action not in scopes:
            return False, f"action '{action}' outside break-glass grant scope"
    return True, f"break-glass grant active until {grant.get('expires_at')}"


def make_grant(
    section: dict[str, Any],
    *,
    ttl_min: int,
    reason: str,
    actor: str,
    scopes: list[str] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build a grant; raises ValueError if ttl is out of range (never silently clamps up)."""
    max_ttl = int(section.get("max_ttl_min", DEFAULT_MAX_TTL_MIN))
    if ttl_min < 1 or ttl_min > max_ttl:
        raise ValueError(f"ttl must be between 1 and {max_ttl} minutes")
    start = _now(now).replace(microsecond=0)
    return {
        "granted_at": start.strftime(_TS_FMT),
        "expires_at": (start + timedelta(minutes=ttl_min)).strftime(_TS_FMT),
        "granted_by": actor,
        "reason": reason,
        "scopes": sorted(set(scopes or [])),
    }


def summarize(state: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
    sec = normalize(json.loads(json.dumps(state)))
    return {
        "enabled": sec["enabled"],
        "max_ttl_min": sec["max_ttl_min"],
        "master_panic": bool(state.get("master_panic", False)),
        "grants": {
            v: {**g, "status": grant_status(g, now)} if isinstance(g, dict) else {"status": "invalid"}
            for v, g in sec["grants"].items()
        },
    }
