# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.3.x` | Yes (`0.3.3`+ recommended) |
| `< 0.3.3` | No — please upgrade to `0.3.3`+ |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** ("Report a vulnerability" on the repository's **Security** tab) at:

- <https://github.com/BlackBadHope/agent-killswitch/security/advisories/new>

Include the affected version, OS/environment, reproduction steps or minimal PoC, and potential impact. We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Package Supply-Chain Notice

- The official PyPI distribution for this repository is **`integrity-killswitch`** (published by `BlackBadHope` via Trusted Publishing / OIDC).
- **Do NOT install `agent-killswitch` from PyPI** — that package name belongs to an unrelated third party.

## Security Model Highlights (`v0.3.3`)

- **Fail-Closed Missing & Corrupt State**: `load_state(..., allow_init=False)` fails closed with `master_panic=True` if `state.json` is missing, deleted, or unreadable. Only owner-authorized `init` / `resume` explicitly initialize or clear panic state.
- **Exclusive State Locking & Atomic Persistence**: `state_lock` uses cross-platform `O_CREAT | O_EXCL` lockfiles with 30-second stale-lock recovery, paired with `NamedTemporaryFile` + `fsync()` + atomic `os.replace()`.
- **Audit Log & Dashboard Sanitization**: `_sanitize_audit_text` strips ASCII control characters and angle brackets (`[\x00-\x1f\x7f<>]`) with bounded lengths across audit logs and Web UI responses.
- **HTTPS-Only Cloud Sync**: `cloud.py` rejects plaintext `http://` endpoints for Bearer-authenticated requests unless explicit loopback (`127.0.0.1`, `localhost`, `[::1]`) with opt-in `allow_insecure_local=True`.
