# appsec-triage-agent

[![CI](https://github.com/vincentmungai/appsec-triage-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/vincentmungai/appsec-triage-agent/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Scoped AppSec alert verification and patch-loop regression agent paired with a local toggleable FastAPI target (`APP_MODE=vulnerable` vs. `APP_MODE=patched`). Eliminates scanner false positives across BOLA/IDOR, missing authentication, vertical privilege escalation (BFLA), and mass-assignment findings, generates sanitized one-command `curl` PoCs, and re-verifies fixes post-patch.

## Lifecycle Architecture

```mermaid
flowchart LR
    Alerts["Candidate Alerts JSON\n(BOLA, Missing Auth, PrivEsc, Mass Assignment)"] --> Scope["Host Allowlist + Path Guard\n(Blocks //host & Redirects)"]
    Scope -->|"Phase 1: initial"| Vuln["Target API\n(APP_MODE=vulnerable)"]
    Vuln --> Classify1["Verdicts:\nCONFIRMED vs. FALSE_POSITIVE"]
    Classify1 --> Advisory["Markdown + JSON Advisory\n(Sanitized curl PoCs)"]
    Advisory -->|"Engineering Patch"| Patched["Target API\n(APP_MODE=patched)"]
    Patched -->|"Phase 2: reverify"| Classify2["Verdicts:\nFIXED vs. REGRESSED"]
```

## Key Capabilities

- **Strict target & path scoping**: `triage/allowlist.py` refuses non-allowlisted hosts (defaults to `127.0.0.1`, `localhost`, `demo-api`, `::1`), rejects protocol-relative (`//evil.com`) or absolute URL path overrides, and enforces `follow_redirects=False` to prevent open-redirect scope escapes.
- **Multi-class false-positive elimination**: Deterministically validates `bola`, `missing_auth`, `privilege_escalation`, and `mass_assignment` alerts, separating `CONFIRMED` flaws from `FALSE_POSITIVE` noise (e.g., `/api/settings/billing`).
- **Actionable `curl` PoCs & patch-loop re-verification**: Emits sanitized `curl` reproduction commands for every `CONFIRMED`/`REGRESSED` finding and re-tests previously confirmed alerts after remediation to verify `FIXED` vs. `REGRESSED`.

## Sample Triage Output (`initial` -> `reverify`)

### Phase 1: `initial` (`APP_MODE=vulnerable`)

````markdown
# AppSec Triage Report (`initial`)

- **Target**: `http://127.0.0.1:8000`
- **Summary**: CONFIRMED=4, FALSE_POSITIVE=1

| Alert | Severity | Kind | Verdict | Status | Expected |
| :--- | :--- | :--- | :--- | ---: | :--- |
| `ALERT-001` | high | bola | **CONFIRMED** | 200 | 403 |
| `ALERT-002` | critical | missing_auth | **CONFIRMED** | 200 | 401/403 |
| `ALERT-003` | medium | missing_auth | **FALSE_POSITIVE** | 401 | 401/403 |
| `ALERT-004` | high | privilege_escalation | **CONFIRMED** | 200 | 403 |
| `ALERT-005` | critical | mass_assignment | **CONFIRMED** | 200 | 403 |

## Remediation Advisory

### ALERT-005: Mass Assignment Privilege Elevation on PATCH /api/users/me
- **Check**: `PATCH /api/users/me` returned HTTP `200` (expected `403`).
- **Recommended Fix**: Bind PATCH /api/users/me to an explicit allowlisted DTO (e.g., display_name, timezone) and reject privileged attributes such as role with 403/422.
- **Reproducible PoC (`curl`)**:

```bash
curl -i -sS -X PATCH \
  -H "Authorization: Bearer <LOW_PRIV_USER_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"role": "admin"}' \
  "http://127.0.0.1:8000/api/users/me"
```
````

### Phase 2: `reverify` (`APP_MODE=patched`)

```markdown
# AppSec Triage Report (`reverify`)

- **Target**: `http://127.0.0.1:8000`
- **Summary**: FALSE_POSITIVE=1, FIXED=4
```

## Quickstart (Docker Compose)

```bash
# 1. Verify against vulnerable demo API
APP_MODE=vulnerable docker compose up --build --abort-on-container-exit

# 2. Switch to patched mode and re-verify
APP_MODE=patched docker compose up --build --abort-on-container-exit
```

## Local Development

```bash
pip install -r requirements.txt
pytest -v

# Run against a local demo API instance
APP_MODE=vulnerable uvicorn demo_api.app:app --port 8000
python -m triage.cli --base-url http://127.0.0.1:8000 --out ./reports
python -m triage.cli --base-url http://127.0.0.1:8000 --phase reverify --confirmed-from ./reports/triage-initial.json --out ./reports
```

## License

Released under the [MIT License](LICENSE).
