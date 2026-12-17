<p align="center">
  <img src="docs/assets/banner.png" alt="Doppel — AI-assisted API authorization assessment tool" width="100%">
</p>

# Doppel

**AI-assisted API authorization assessment tool for controlled, authorized security evaluations.**

[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![OWASP API Top 10](https://img.shields.io/badge/OWASP-API%20Top%2010%20%282023%29-000000.svg)](#owasp-api-top-10-2023-coverage)
[![Offline Demo](https://img.shields.io/badge/demo-offline%20cassette%20%26%20dashboard-2f855a.svg)](#offline-demo)

Doppel parses an OpenAPI 3.x specification, authenticates two distinct test principals (`userA` and `userB`), probes baseline API security controls, and tests for **Broken Object Level Authorization (BOLA / IDOR)** and **Broken Function Level Authorization (BFLA)**. Instead of relying solely on HTTP status codes or error strings, Doppel evaluates cross-user `200 OK` responses using deterministic gates first and a locally hosted, schema-constrained LLM oracle only when cheap checks are ambiguous.

> [!IMPORTANT]
> **Authorized Use Only:** Doppel sends active security probes and cross-user requests. Use it exclusively against systems you own or have explicit written authorization to assess. See [SECURITY.md](SECURITY.md) and [Safe-Use Guidance](#safe-use-and-limitations).

---

## The Problem — Leaks That Look Like Success

OWASP API1:2023 (**Broken Object Level Authorization**) occurs when an endpoint resolves an object by a client-supplied identifier without verifying that the authenticated caller owns or is permitted to access it. Automated status/error scanners often miss BOLA because a successful cross-user read returns a normal `200 OK` JSON response:

```http
# User B requests User A's object by ID using User B's valid token:
GET /books/v1/alices-private-note
Authorization: Bearer <User B token>

# Vulnerable API returns 200 OK with User A's data:
HTTP/1.1 200 OK
{ "book_title": "alices-private-note", "owner": "alice", "secret": "alice-only-data" }
```

Doppel pairs two-principal **access triples** with deterministic filtering, schema-constrained local LLM adjudication, and computed heuristic signal scoring so every flagged finding carries reproducible evidence.

---

## Architecture & Assessment Workflow

```mermaid
flowchart LR
    Spec["OpenAPI 3.x Spec"] --> Parse["Spec Parser ($ref resolution)"]
    Parse --> Scope["ScopeGuard (scheme / host / port / redirect)"]
    Scope --> Engine["Async HttpEngine + Rate Limiter"]
    Engine --> Auth["Two-User Identity Setup (userA, userB)"]
    Auth --> Base["Baseline Scanners (Injection, JWT, SSRF, Misconfig, Rate Limit)"]
    Auth --> BFLA["BFLA Engine (API5:2023)"]
    Auth --> BOLA["BOLA Discovery -> Access Triples (A own, B cross, B control)"]
    BOLA --> Gate{"Deterministic Gate"}
    Gate -- "401/403/404 or == control" --> Safe["Cleared (no LLM call)"]
    Gate -- "5xx / empty / missing A baseline" --> Inc["Inconclusive Check"]
    Gate -- "Ambiguous 200 OK" --> Oracle["Local LLM Oracle (schema JSON, temp=0, pinned seed)"]
    Oracle -- "Timeout / missing model / invalid JSON" --> Inc
    Oracle -- "is_leak=true" --> Score["Weighted Heuristic Signal Score [0, 1]"]
    Base & BFLA & Score & Inc --> Redact["Centralized Redactor -> JSON / HTML Report"]
```

### Core Security & Reliability Controls

1. **Privacy by Default (`doppel/core/privacy.py`)**
   - Credentials, cookies, Bearer/JWT tokens, API keys, sensitive query parameters, URL userinfo, and configurable personal data fields (`email`, `phone`, `ssn`, `address`, etc.) are automatically redacted across `Evidence`, `curl_repro`, JSON exports, HTML reports, newly recorded cassettes, LLM trace logs (`logs/llm/`), and Python logs.
   - Raw unredacted persistence requires explicit opt-in (`--raw-evidence`) and writes files with restrictive `0600` (`0700` directory) permissions.
2. **Transport-Boundary Scope Enforcement (`doppel/core/scope.py`, `doppel/core/http_engine.py`)**
   - Every outbound request (including spec loading and cassette replay) passes `ScopeGuard` validation on URL **scheme** (`http`/`https` only), **host**, **port** (including `host:port` allowlists and `allowed_ports`), userinfo rejection, and malformed-URL checks.
   - Non-localhost targets in the allowlist additionally require `--confirm-authorized`.
   - Redirects are never followed by default (`follow_redirects=False`), spec fetches refuse `3xx` redirects conservatively, and any explicitly enabled redirect path validates target host and blocks HTTPS-to-HTTP downgrades.
3. **Resilient & Honest AI Adjudication (`doppel/ai/`)**
   - Target responses and server errors are treated as **untrusted data**: control characters are stripped and prompt fence tokens are neutralized before prompt assembly.
   - All model responses are constrained with Pydantic JSON schemas (`extra="forbid"`), validated via `model_validate_json()`, and guarded against timeouts, missing models, and invalid JSON.
   - Insufficient evidence or model failures produce explicit **`inconclusive_checks`** rather than fabricated findings or crashes.
   - Deterministic operation (`--deterministic` or `--payloads static --no-bola`) works with Ollama completely offline.
   - Reported confidence values are **deterministic heuristic signal scores** in `[0.0, 1.0]` (weighted mean of `id_echo`, `field_overlap`, `body_divergence`, `status_match`, and `oracle_verdict`) — **never calibrated statistical probabilities**.

---

## Installation

**Supported Python versions:** Python **3.11+** (tested in this environment on Python 3.12.16; CI configured for 3.11, 3.12, and 3.13; `pyproject.toml` declares `>=3.11` with classifiers through 3.14).

### From source (editable, with test dependencies)

```bash
git clone https://github.com/Uzumaki-MK4/Doppel.git
cd Doppel
python -m venv .venv
source .venv/bin/activate        # Windows: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

### From a built wheel

```bash
pip install build
python -m build --wheel
pip install dist/doppel-1.2.0-py3-none-any.whl
```

> **Optional dependencies for live local-lab runs:** [Docker](https://www.docker.com/) (for local targets such as VAmPI or OWASP crAPI) and [Ollama](https://ollama.com/) (`ollama pull qwen3:8b`) for AI payload generation and BOLA oracle adjudication.

---

## Authorization Drift Monitor (`v1.2.0`)

Doppel compares authorization enforcement across two authorized local environments or saved assessment snapshots using a versioned policy manifest (`doppel/drift/`):

- **Versioned Policy Manifest & Strict Coverage (`DriftManifest`):** Rejects empty `identities` or `resources` (`ValidationError`, CLI exit `4`), declares mandatory vs. optional coverage (`policy_coverage`, `DriftResource.mandatory`, `DriftIdentity.mandatory`), resource evidence rules (`expected_resource_ids`, `required_fields`, `expected_fields`), explicit `expected_policies`, and `approved_changes` scoped to `identity_id`, `resource_id`, transition, and `policy_version`.
- **Evidence Completeness, Consistency & Sanitized Snapshot Attestation:** Every mandatory cell—including `unchanged_allow` and `unchanged_deny`—requires verified supporting HTTP `Evidence` consistent with `http_status`, HTTP method, resource path, and body classification (or else becomes incomplete under `--strict-complete`). Imported `"evidence_verified": true` claims without inline `Evidence` are never trusted directly; when response bodies must be stripped before storage, `write_snapshot(..., strip_evidence=True, attestation_key=...)` (`--strip-evidence`) emits an HMAC-SHA256 `SnapshotAttestation` over per-observation `evidence_sha256` digests, verified by `compare_snapshots(..., attestation_key=...)` (`--attestation-key` / `DOPPEL_DRIFT_ATTESTATION_KEY`).
- **Authentication Validity Controls:** Authenticated identities treat HTTP `401` and expired/invalid `whoami_path` / `identity_validity_path` sessions as `inconclusive`—never as verified authorization denial (`unchanged_deny`). Supports explicit `anonymous: true` identities (`401` verified as unauthenticated deny), `expected_subject`, `validity_fields`, and `require_identity_validity`. Live probes remain read-only (`GET`/`HEAD`/`OPTIONS`) unless `--allow-writes --confirm-authorized` are both set.
- **Strict Completeness & CI Gates:** `doppel drift compare` preserves advisory exit `0` by default, while separating verified policy violations (`1` via `--fail-on-violation`), scope refusal (`2`), incomplete assessments (`3` via `--strict-complete` when mandatory policies, observations, verified evidence, or identity validity fail, or `--fail-on-inconclusive`), and invalid/incompatible/tampered inputs (`4`). Renders auto-escaped self-contained HTML matrix reports (`doppel/drift/template.html`), redacted JSON reports, and an interactive **🔀 Drift Matrix** tab in `dashboard.py`. Optional `--ai-explain` attaches a strictly non-authoritative local Ollama summary.

```mermaid
flowchart LR
    Man["Versioned DriftManifest (identities, roles, tenants, expected_policies, approved_changes)"] --> Cmp["compare_snapshots()"]
    SnapA["Baseline Snapshot (env A)"] --> Cmp
    SnapB["Candidate Snapshot (env B)"] --> Cmp
    Cmp -- "missing / timeout / 5xx / ambiguous" --> Inc["inconclusive"]
    Cmp -- "matches approved_changes" --> App["approved_change"]
    Cmp -- "no expected_policy" --> Unm["unmodeled_change (no violation)"]
    Cmp -- "expected=deny & unapproved allow" --> Viol["unexpected_access_gain (VIOLATION)"]
    Cmp -- "expected=allow -> deny" --> Brk["broken_expected_access"]
    Cmp --> Out["Redacted JSON / HTML Matrix + Optional Advisory CLI/CI Gate"]
```

---

## Offline Demo

Every demonstration and verification workflow below runs **completely offline** without Docker, Ollama, or external network access:

```bash
# 1. Inspect CLI commands
doppel --help
doppel drift --help

# 2. Replay the VAmPI baseline HTTP cassette offline and render a redacted HTML report
doppel scan --replay cassettes/vampi/ --out out.json --report out.html

# 3. Compare two synthetic snapshots against explicit drift policies (advisory exit 0 by default;
#    add --fail-on-violation for exit 1, --fail-on-inconclusive for completeness exit 3)
doppel drift compare \
  --manifest benchmark/drift_fixtures/manifest.yaml \
  --baseline benchmark/drift_fixtures/baseline_snapshot.json \
  --candidate benchmark/drift_fixtures/candidate_snapshot.json \
  --out drift_report.json \
  --report drift_report.html

# 4. Run the authorization drift benchmark + independent negative controls (--strict blocks on regression)
python benchmark/drift_eval.py --strict

# 5. Run the isolated local authorized fixture + held-out negative-control evaluation
python benchmark/local_eval.py

# 6. Reproduce the historical v1.0 benchmark ablation table (VAmPI, crAPI, OWASP ZAP)
python benchmark/run_eval.py --details

# 7. Launch the read-only offline portfolio dashboard (incl. Drift Matrix tab)
streamlit run dashboard.py --browser.gatherUsageStats false

# 8. Run the offline mocked test suite
python -m pytest -q
```

### Authorized Local Lab Usage (Live Target)

Only run active scans against local disposable targets or explicitly authorized systems:

```bash
# Example with local VAmPI lab container
docker run -d -p 5000:5000 --name vampi erev0s/vampi
curl http://localhost:5000/createdb

# Inspect OpenAPI endpoints
doppel parse http://localhost:5000/openapi.json

# Deterministic scan (no Ollama required)
doppel scan --spec http://localhost:5000/openapi.json --deterministic --report out.html

# Full scan with local Ollama oracle (requires `ollama serve` + `qwen3:8b`)
doppel scan --spec http://localhost:5000/openapi.json --payloads ai --repair --bola --report out.html
```

---

## Screenshots

### Self-Contained HTML Report (Redacted Evidence & AI Oracle Trace)

<p align="center">
  <img src="docs/assets/report_screenshot.png" alt="Doppel HTML Report Summary and BFLA/JWT Findings" width="49%">
  <img src="docs/assets/report_bola_trace.png" alt="Doppel BOLA Finding with AI Oracle Trace and Heuristic Signal Bars" width="49%">
</p>

### Offline Read-Only Portfolio Dashboard (`dashboard.py`)

<p align="center">
  <img src="docs/assets/dashboard_screenshot.png" alt="Doppel Offline Streamlit Dashboard" width="96%">
</p>

---

## Verified Benchmark Results

### 1. Isolated Local Authorized Fixtures & Held-Out Controls (Current `v1.1.0`, Mocked Transport)

Executed via `python benchmark/local_eval.py` (`respx`-mocked local HTTP fixtures + mocked oracle, zero external network calls). Metrics are reported separately for **all matched findings** (`confirmed + suspected`) and **confirmed-only** (`status == "confirmed"`), while `inconclusive_checks` (e.g., `5xx` errors or invalid oracle output) and ambiguous ground-truth overlaps (`1:N` or `N:1` matchers) are tracked outside finding TP/FP counts:

| Suite & Target | Provenance | Counts (`Conf / Susp / Inc`) | All Matched (`TP/FP/FN` · `P/R/F1`) | Confirmed-Only (`TP/FP/FN` · `P/R/F1`) |
|---|---|---|---|---|
| **`local_fixture`** (`http://localhost:5999`) | Mocked transport + mocked oracle | `8 / 0 / 1` (`173` reqs) | `8 / 0 / 1` · `1.00 / 0.89 / 0.94` | `8 / 0 / 1` · `1.00 / 0.89 / 0.94` |
| **`heldout_eval`** (`http://localhost:5998`) | Mocked transport + mocked oracle | `1 / 3 / 1` (`196` reqs) | `4 / 0 / 0` · `1.00 / 1.00 / 1.00` | `1 / 0 / 3` · `1.00 / 0.25 / 0.40` |

### 2. Authorization Drift Benchmark (`v1.2.0`, Mocked Two-Environment & Negative-Control Suites)

Executed via `python benchmark/drift_eval.py --strict` against [manifest.yaml](benchmark/drift_fixtures/manifest.yaml) (`3` synthetic identities across `alpha`/`beta` tenants and `6` resources = `18` matrix cells, mocked `localhost:6101` baseline -> `localhost:6102` candidate):
- **Violation detection (`unexpected_access_gain`):** `TP=2 / FP=0 / FN=0` (`confirmed_violations=2`, `suspected_findings=3` unmodeled cells) · **Precision / Recall / F1:** `1.000 / 1.000 / 1.000`
- **All-category accuracy:** `18 / 18` (`1.000`), including `1` `broken_expected_access`, `1` `approved_change` (`SEC-204`), `1` `unmodeled_change` (no false violation), and `3 / 3` `inconclusive` (`500`, `ReadTimeout`, ambiguous empty `200`).
- **Independent negative controls (`44` mocked cells across `localhost:6103`/`6104`):** Clean tenant isolation (`allow`/`deny` confirmed via `whoami_path`), explicit `anonymous` `401` denial, expired `401` `whoami_path` session invalidation (`11` invalid identity cells never counted as `unchanged_deny`), plus `404` missing resources, `204` on GET JSON endpoints, empty `[]` collections, HTML `<form>` and JSON login prompts, generic wrapper `200` messages, arbitrary `200` JSON, mismatched resource IDs, soft-error `200` JSON, and malformed JSON all yield `0` false-positive violations (`clean_isolation_ok=true`, `ambiguous_all_inconclusive=true`).
- **Measured runtime:** deterministic snapshot comparison `< 1 ms` (`0.554 ms` on generated fixture run); full mocked probe + comparison `~0.29 s` (`288.226 ms`).

- **Metric definitions (`benchmark/run_eval.py`):**
  - **`confirmed`:** Finding backed by objective proof (e.g., `id_echo + high field_overlap + oracle_verdict`, SQL error/delay, weak JWT crack, BFLA credential exposure, or credentialed reflected CORS).
  - **`suspected`:** Lower-certainty or partial evidence (e.g., partial/opaque BOLA leak, non-credential BFLA path, boolean-differential 200-OK SQLi, or wildcard CORS).
  - **`inconclusive`:** Insufficient evidence, target `5xx`, model timeout, missing model, or malformed LLM output; recorded in `inconclusive_checks` without inflating TP or FP.
  - **Negative controls:** `/vaults/{vault_id}` (`403`), `/admin/audit` (`403`), `/safe-search`, `/flaky/{flaky_id}` (`500 -> inconclusive`), `/secrets/{secret_id}` (`403`), strong HS256 JWT, HTML-escaped `/echo`, and `429` rate-limited `/` produced `0` false positives across both suites.

> **Local container HTTP integration (`v1.1.0`):** Real TCP/HTTP execution verified against a disposable local OpenAPI app (`scripts/local_lab_app.py`) running in cached `python:3-alpine` Docker (`11` endpoints, `111` requests, `7/8` TP/known at `1.00` precision / `0` FP on negative controls, `1` expected mass-assignment FN) paired with a local HTTP Ollama wire-protocol stub (`scripts/local_ollama_stub.py`) verifying `ok`, `missing_model` (404), `invalid_output`, `timeout`, and `unavailable` states. Upstream `erev0s/vampi` container pull and live `qwen3:8b` Ollama inference remain **BLOCKED** pending external download authorization.

### 2. Historical v1.0 Benchmark Measurements (Recorded `2026-09-13`)

Preserved in `benchmark/results/*.json` (local-lab tokens/passwords replaced by `[REDACTED]` without altering any findings, severities, scores, or metrics) and scored by `python benchmark/run_eval.py` against `benchmark/ground_truth.yaml` (`qwen3:8b`, `seed=42`, Doppel `v1.0.0`, external baseline OWASP ZAP `2.17.0`). Because historical `v1.0` files predated the `confirmed`/`suspected` split, Pydantic defaults legacy findings to `confirmed` (so historical `confirmed-only` equals historical `all-matched`). **Historical comparison only — not re-executed live in `v1.1.0`:**

| Arm | Target | Known | TP | FP | FN | Precision | Recall | F1 | Requests |
|---|---|---|---|---|---|---|---|---|---|
| Static wordlist (`static.json`) | VAmPI | 12 | 5 | 0 | 7 | 1.00 | 0.42 | 0.59 | 71 |
| AI payloads (`ai.json`) | VAmPI | 12 | 5 | 0 | 7 | 1.00 | 0.42 | 0.59 | 63 |
| AI + self-repair (`ai_repair.json`) | VAmPI | 12 | 5 | 0 | 7 | 1.00 | 0.42 | 0.59 | 63 |
| **Full incl. BOLA/BFLA (`full.json`)** | **VAmPI** | **12** | **8** | **0** | **4** | **1.00** | **0.67** | **0.80** | **82** |
| OWASP ZAP `2.17.0` (`zap.json`) | VAmPI | 12 | 2 | 2 | 10 | 0.50 | 0.17 | 0.25 | n/a |
| crAPI driver (`crapi.json`) | crAPI | 5 | 1 | 0 | 4 | 1.00 | 0.20 | 0.33 | 15 |

**Audit notes & historical caveats:**
- The 4 VAmPI false negatives across all arms are unimplemented vulnerability classes (`detectable: false` in `benchmark/ground_truth.yaml`): mass assignment, unauthorized password change (write-side BOLA), login enumeration, and RegexDOS.
- The 3 additional findings in VAmPI `full.json` over `static.json` are `GET /books/v1/{book_title}` (authenticated BOLA), `GET /users/v1/{username}` (unauthenticated user-record exposure), and `GET /users/v1/_debug` (unauthenticated BFLA/password dump).
- On VAmPI, `ai.json` and `ai_repair.json` achieved identical recall (`0.42`) and request counts (`63`) because no AI payloads triggered 400/422 validation rejections.
- `crapi.json` is a targeted single-endpoint validation (`GET /identity/api/v2/vehicle/{vehicleId}/location`) driven by `benchmark/crapi_bola.py` rather than a full `doppel scan`.
- OWASP ZAP scoring excludes 6 informational alerts and 2 real out-of-scope passive disclosures on `/createdb` (`10099`, `90022`) as documented in `benchmark/zap_adapt.py`.

---

## OWASP API Top 10 (2023) Coverage

| Category | Status | Details & Verification Scope |
|---|---|---|
| **API1:2023** Broken Object Level Authorization | Supported (Read-side) | Two-user discovery + access triples + deterministic gate + LLM oracle (`GET /{id}` endpoints). Write-side BOLA is not yet supported. |
| **API2:2023** Broken Authentication | Supported (JWT) | Weak HS256 secret wordlist, `alg:none`, signature stripping, and expired-token replay. |
| **API3:2023** Broken Object Property Level Authorization | Partial | Public/debug over-exposure surfaced via BOLA/BFLA; no dedicated mass-assignment detector. |
| **API4:2023** Unrestricted Resource Consumption | Supported | Burst rate-limit probe on a no-parameter GET endpoint (paced by client rate limiter). |
| **API5:2023** Broken Function Level Authorization | Supported | Deterministic low-privilege GET probes against admin/debug/internal path segments. |
| **API6:2023** Unrestricted Access to Sensitive Business Flows | Not covered | Out of current scope. |
| **API7:2023** Server-Side Request Forgery | Mock-verified only | SSRF scanner checks URL-shaped parameters; positive path verified on local mocked fixtures only, not on a live vulnerable target. |
| **API8:2023** Security Misconfiguration | Supported | Security headers, server version disclosure, permissive CORS, verbose 5xx errors, plus GET-only SQLi/XSS checks. |
| **API9:2023** Improper Inventory Management | Not covered | Out of current scope. |
| **API10:2023** Unsafe Consumption of APIs | Not covered | Out of current scope. |

---

## Safe-Use and Limitations

- **Authorized testing only:** Never scan targets without explicit owner authorization. Doppel retains `--confirm-authorized` and `ScopeGuard` allowlists as mandatory safeguards.
- **Read-side BOLA focus:** Automated object discovery targets `GET` endpoints ending in `/{id}` backed by `POST`/`GET` collections; query-parameter IDs, email-gated provisioning (e.g. crAPI vehicles), and `PUT`/`PATCH`/`DELETE` BOLA require custom drivers or manual review.
- **Prompt injection residual risk:** Untrusted response bodies are stripped of control chars and delimiter-neutralized, which mitigates naive prompt injection but cannot provide a cryptographic guarantee against all adversarial model manipulations.
- **Offline replay scope:** `cassettes/vampi/` captures deterministic HTTP traffic only; Ollama LLM calls are not recorded in HTTP cassettes.
- **Authorization drift monitor boundaries (`v1.2.0`):** `compare_snapshots()` evaluates declared manifest `(identity, resource)` pairs only, validates `snapshot_version` / `policy_version` / identifiers / method-path / duplicates, and classifies ambiguous responses (`5xx`, timeout, unrequested `404`, GET `204`, empty `[]`, login HTML, soft errors, malformed JSON) as `inconclusive`; live probes default to read-only methods unless `--allow-writes --confirm-authorized` are both set; explicit `expected_policies` are required before flagging a security violation; cross-environment drift benchmarking has been verified against synthetic mocked environments and still lacks live multi-service and local Ollama end-to-end validation.
- **Legacy fixture identifiers:** `apiguard_a`, `apiguard_b`, `apiguard-*`, `@apiguard.test`, and `apiguardXSS` are intentionally retained fixture strings from before the APIGuard-to-Doppel rename so committed cassettes remain valid.

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for offline portfolio showcase deployment and future hosted architecture requirements.

---

## Authors & License

Joint project by **Mayurdhvajsinh** ([Uzumaki-MK4](https://github.com/Uzumaki-MK4)) and **Aachal** ([AachalGodse](https://github.com/AachalGodse)).

Released under the [MIT License](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party target and dependency attributions.
