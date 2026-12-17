# Release Preparation & Publication Package (v1.2.0 & v1.1.0)

> **Note:** Prepared for review only — not published externally. Verified `v1.1.0` clean release artifacts remain preserved separately.

---

## Release Highlights — Doppel `v1.2.0` (Authorization Drift Monitor — Correctness & Safety Hardening)

Adds cross-environment & snapshot **Authorization Drift Monitoring** on top of Doppel `v1.1.0` while preserving all `v1.1.0` scanning, privacy, and scope controls:

- **Versioned Policy, Empty-Manifest Rejection & Mandatory Coverage (`doppel/drift/models.py`, `doppel/cli.py`):** `DriftManifest` enforces non-empty `identities` and `resources` (`ValidationError`, CLI exit `4`), supports `mandatory` resources and `policy_coverage` (`mandatory_resources` / `all_cells`), resource-specific evidence rules (`expected_resource_ids`, `required_fields`, `expected_fields`), and `approved_changes` explicitly scoped to `(identity_id, resource_id, policy_version, from_decision -> to_decision)`. Duplicate approval IDs/transitions, conflicting targets, stale `policy_version` references, and approvals contradicting `expected_policies` fail validation loudly (`ValueError`).
- **Snapshot Compatibility Validation (`doppel/drift/comparator.py`):** `validate_snapshot_compatibility()` validates `snapshot_version` (`1.0`), `policy_version` compatibility, declared identity/resource identifiers, HTTP method/path agreement, and duplicate coordinates — never silently overwriting duplicate observations (duplicates and method/path mismatches degrade affected cells cleanly to `inconclusive` unless strict rejection is selected).
- **Mandatory Evidence Completeness & Stripped-Snapshot Attestation (`doppel/drift/comparator.py`, `doppel/drift/collector.py`, `doppel/drift/models.py`):** Mandatory cells—including `unchanged_allow` and `unchanged_deny`—now require independently verified supporting HTTP `Evidence` matching `http_status`, method, resource path, and body classification (`_verify_observation_evidence`). Unbacked `"evidence_verified": true` claims in imported JSON are rejected under `--strict-complete` (`exit 3`); when original response bodies must be stripped, `write_snapshot(..., strip_evidence=True, attestation_key=...)` (`--strip-evidence`) attaches a keyed HMAC-SHA256 `SnapshotAttestation` over per-observation `evidence_sha256` digests verified via `--attestation-key` / `DOPPEL_DRIFT_ATTESTATION_KEY`.
- **Authentication Validity & Anonymous Identity Support (`doppel/drift/collector.py`, `doppel/drift/comparator.py`):** Authenticated identities treat HTTP `401` and expired/mismatched `whoami_path` / `identity_validity_path` sessions as `inconclusive`, never reporting an expired credential as verified `unchanged_deny`. Supports `anonymous: true` identities (`401` verified as unauthenticated deny), `expected_subject`, `validity_fields`, and `require_identity_validity`, returning `exit 3` under `--strict-complete` (`mandatory_invalid_identity > 0`).
- **Safe Read-Only Probe Default & CI Exit Gates (`doppel/cli.py`, `.github/workflows/ci.yml`):** Live `doppel drift probe` permits read-only HTTP methods (`GET`/`HEAD`/`OPTIONS`) by default and refuses mutating methods unless both `--allow-writes` and `--confirm-authorized` are set. `doppel drift compare` enforces `ScopeGuard` + `Redactor` (`0600` on `--raw-evidence`), remains advisory by default (`0`), and returns distinct exit codes for verified policy violations (`1` with `--fail-on-violation`), scope refusal (`2`), incomplete assessments (`3` with `--strict-complete` when mandatory policies, observations, verified evidence, or identity validity fail, or `--fail-on-inconclusive`), and invalid/incompatible/tampered inputs (`4`).
- **Dashboard Access Matrix (`dashboard.py`):** Adds the read-only **🔀 Drift Matrix** tab with Identity x Resource grid, `Confirmed Violations` / `Suspected` / `Inconclusive` metrics, compatibility warnings, category/tenant filters, size-capped sanitized uploads, and downloadable redacted HTML reports.
- **Synthetic Drift & Negative-Control Evaluation (`benchmark/drift_eval.py`):** Scores `2/2` expected violations (`confirmed_violations=2`, `1.00` precision/recall), `18/18` category accuracy (including `SEC-204` approved change, broken expected access, unmodeled changes, and `3/3` inconclusive scenarios), plus `44` independent negative-control cells covering clean isolation (`whoami_path`), explicit `anonymous` `401`, expired `401` session invalidation (`11` cells), and `404`/`204`/`[]`/HTML/login-JSON/generic-msg/arbitrary-JSON/mismatched-ID/soft-error/malformed outcomes (`0` false positives).

---

## GitHub Release Notes Draft (`v1.1.0` — Preserved)

### Doppel v1.1.0 — Privacy, Scope Safety, AI Reliability & Distribution Upgrade

This release upgrades Doppel from its v1.0 academic baseline into a defensively engineered, cleanly packaged API authorization assessment tool suitable for controlled, authorized local evaluations and offline portfolio demonstrations.

#### Highlights
- **Privacy by default (`doppel/core/privacy.py`)**: Centralized redaction for credentials, cookies, Bearer/JWT tokens, API keys, sensitive query parameters, URL userinfo, and configurable personal data fields across `Evidence`, `curl_repro`, JSON exports, HTML reports, newly recorded cassettes, `logs/llm/` traces, and Python logs. Raw unredacted persistence is strictly opt-in (`--raw-evidence`) with `0600`/`0700` permissions.
- **Transport-boundary scope guard (`doppel/core/scope.py`, `doppel/core/http_engine.py`)**: Enforces URL scheme (`http`/`https`), host allowlist, optional port rules, userinfo blocking, malformed URL rejection, and conservative redirect validation directly at `HttpEngine` and `load_spec`.
- **Hardened AI reliability & inconclusive outcomes (`doppel/ai/`)**: Untrusted response bodies and server errors strip control characters and neutralize delimiter markers; structured outputs enforce `extra="forbid"`; timeouts, missing models, invalid JSON, and insufficient evidence cleanly produce `inconclusive_checks` instead of crashes or fabricated findings. Added `--deterministic` mode for offline/non-LLM runs, and documented confidence values as deterministic heuristic scores rather than calibrated probabilities.
- **Evaluation provenance, outcome definitions & ambiguous-match checks (`benchmark/run_eval.py`, `benchmark/local_eval.py`)**:
  - Separated **`confirmed`**, **`suspected`**, and **`inconclusive`** results across models, CLI, HTML report, dashboard, and benchmarks, reporting **confirmed-only** (`TP/FP/FN/P/R/F1`) alongside **all-matched** (`confirmed + suspected`) metrics.
  - Added dual ambiguity checks in `evaluate()`: finding-side overlaps (`1 finding -> >1 GT vulns`) and ground-truth overlaps (`>1 findings -> 1 GT vuln`).
  - Historical `2026-09-13` `v1.0` VAmPI/crAPI/ZAP measurements (evidence sanitized without changing scores/counts; legacy findings default to `confirmed`) remain strictly separate from current `v1.1.0` suites: `local_fixture` (`8/9` all-matched and confirmed-only recall at `1.00` precision, `1` inconclusive) and `heldout_eval` (`4/4` all-matched recall vs `1/4` confirmed-only recall at `1.00` precision across `1` confirmed, `3` suspected, `1` inconclusive).
- **Hardened release packaging & fail-closed CI privacy gate (`scripts/prepare_release.py`, `scripts/privacy_check.py`, `.github/workflows/ci.yml`)**: Allowlist export validates every path against project root (rejecting traversal, absolute paths, symlink escapes, and forbidden artifacts), stages in a temp directory without overwriting existing releases by default, runs an automated secret/PII scanner before finalizing, and CI now exports a clean release and runs `scripts/privacy_check.py` without suppression (`|| true` removed).
- **Audited synthetic literals (`8` reviewed `[AMBIGUOUS]` entries in clean release)**:
  1. `cassettes/vampi/cassette.json` (`3` entries): dummy local-lab HS256 login tokens (`sub=apiguard_a`, `apiguard_b`, `name1`, signed with public VAmPI secret `'random'`) preserved solely so offline `JwtScanner` replay verifies weak-secret detection.
  2. `tests/test_privacy.py` (`4` entries) & `tests/test_dashboard.py` (`1` entry): explicit synthetic JWT/API-key/cookie test fixtures verifying redaction across JSON/HTML/cassette/logs and upload sanitization. Unreviewed JWTs, passwords, keys, and user OS paths fail critically even inside `tests/`.

---

## 60–90 Second Offline Portfolio Demo Script

Designed for quick offline technical interviews or short portfolio videos (requires no internet, no Docker, no Ollama):

1. **[0:00–0:15] Problem Framing:** *"Status-code API scanners miss BOLA/IDOR because a successful cross-tenant read returns `200 OK`. Doppel tests endpoints using two authenticated principals (`userA` vs `userB`), filters safe/obvious cases deterministically first, and calls a schema-constrained local LLM oracle only on ambiguous `200 OK` responses."*
2. **[0:15–0:35] Offline Replay & Privacy-First HTML Report:**
   ```bash
   doppel scan --replay cassettes/vampi/ --deterministic --report /tmp/doppel-demo.html
   ```
   *"Running completely offline from our sanitized cassette reproduces 5 confirmed baseline findings across 71 requests while keeping credentials and tokens `[REDACTED]` in both JSON and HTML outputs."*
3. **[0:35–0:60] Confirmed / Suspected / Inconclusive & Negative Controls:**
   ```bash
   python benchmark/local_eval.py
   ```
   *"On both our local fixture (`8/9` recall, `1.00` precision) and independent held-out suite (`4/4` all-matched vs `1/4` confirmed-only recall at `1.00` precision), Doppel separates `confirmed`, `suspected`, and `inconclusive` outcomes—never guessing when an oracle returns invalid JSON or an endpoint returns 500."*
4. **[0:60–1:25] Offline Read-Only Portfolio Dashboard:**
   ```bash
   streamlit run dashboard.py --browser.gatherUsageStats false
   ```
   *"Finally, the showcase dashboard is strictly read-only—it imports zero active scanning or network modules, renders historical `v1.0` VAmPI/ZAP/crAPI comparisons alongside BOLA heuristic signal bars, and safely redacts any uploaded `ScanResult` JSON."*

---

## LinkedIn Portfolio Post Draft

> Most automated API scanners check status codes and error messages — which means **Broken Object Level Authorization (BOLA / IDOR)** leaks returning a normal `200 OK` often slip right past them.
>
> I upgraded **Doppel**, an OpenAPI-driven API authorization assessment tool built with Python, `httpx`, Pydantic v2, and a locally hosted LLM (`Ollama`), to focus on defensive engineering and reproducible evaluation:
>
> - **Deterministic first, LLM second:** Two-user access triples (`userA` own vs `userB` cross-access vs `userB` control) pass cheap deterministic gates first; only genuinely ambiguous `200 OK` responses reach a schema-constrained local oracle (`qwen3:8b`, `temp=0`, pinned seed).
> - **Confirmed, suspected & inconclusive states:** Confidence is computed deterministically from 5 measurable signals (never asked of the model), while partial indicators (`suspected`) and timeouts, missing models, or invalid model outputs (`inconclusive`) are cleanly separated rather than guessing.
> - **Privacy & scope safety by construction:** Default redaction strips tokens, cookies, credentials, sensitive query parameters, and personal data across JSON exports, HTML reports, cassettes, and logs; `ScopeGuard` validates scheme, host, port, and redirects at the HTTP transport boundary.
> - **Reproducible benchmarks:** Preserves historical v1.0 VAmPI measurements (`8/12` recall at `1.00` precision vs `2/12` for OWASP ZAP `2.17.0` on the same 12-vulnerability ground truth) alongside mocked local-fixture (`8/9`) and held-out negative-control (`4/4` all-matched, `1/4` confirmed-only at `1.00` precision) evaluations plus offline cassette/dashboard demos.
>
> Designed strictly for authorized security assessments and local lab environments. Feedback from AppSec and security engineering folks is always welcome!
>
> #AppSec #APISecurity #OWASP #BOLA #IDOR #Python #SecurityEngineering #LocalLLM

---

## Publication Checklist & Commands (Pending Explicit User Authorization)

- [ ] Inspect content changes ignoring pre-existing `100755` file modes:
  ```bash
  git -c core.fileMode=false status --short
  git -c core.fileMode=false diff --stat
  ```
- [ ] Export a fresh clean release and run fail-closed privacy verification (`critical=0` required):
  ```bash
  python scripts/prepare_release.py --out dist/release-v1.1.0-pub
  python scripts/privacy_check.py dist/release-v1.1.0-pub/doppel-1.1.0
  ```
- [ ] Review all diffs locally (`git -c core.fileMode=false diff`) before any `git add` / `git commit`.
- [ ] Push authorized branch and confirm GitHub Actions `.github/workflows/ci.yml` passes (Ruff lint, release privacy gate without `|| true`, `pytest -q` across Python `3.11`/`3.12`/`3.13`, `benchmark/local_eval.py`, and clean wheel replay).
- [ ] Optionally validate live Ollama (`ollama pull qwen3:8b`) and live `erev0s/vampi` container if external downloads are authorized.
- [ ] Create GitHub tag/release `v1.1.0` using the description, topics, and highlights above, keeping any public showcase strictly offline/read-only per `docs/DEPLOYMENT.md`.
