# Deployment Planning & Safe Portfolio Hosting

> **Status:** Design and operational plan only. No hosted service has been deployed; any external deployment remains pending explicit authorization.

---

## 1. Safe Offline Portfolio Deployment Option (Recommended for Showcase)

For portfolio demonstration (GitHub Pages, local interview demo, or a read-only container showcase), expose **only** pre-generated static artifacts or the read-only `dashboard.py` artifact viewer — **never** the active scanning engine.

### Properties of the Offline Showcase Mode

- **Active scanning disabled by design:** `dashboard.py` does not import `doppel.runner`, `doppel.core.http_engine`, `doppel.core.identity`, or `doppel.ai.client`. No outbound HTTP connections or LLM calls can be initiated from the UI.
- **Data source:** Reads only committed, synthetic-lab benchmark JSONs (`benchmark/results/*.json`) and `benchmark/ground_truth.yaml`, and applies `Redactor()` before rendering findings, curl strings, or downloadable HTML reports.
- **Bounded offline upload (optional):** If enabled in a local showcase, uploaded `ScanResult` JSON files are strictly schema-validated (`extra="forbid"`), size-capped (`5 MB`), and redacted in memory before display (nothing written to disk).
- **Static HTML alternative:** Export a redacted self-contained HTML report from a saved artifact and host it as a pure static page with zero server-side code:

  ```bash
  python -c "from pathlib import Path; from doppel.core.models import ScanResult; from doppel.report.generator import write_report; write_report(ScanResult.model_validate_json(Path('benchmark/results/full.json').read_text()), 'docs/demo_report.html')"
  ```

- **Recommended Streamlit flags for local read-only hosting:**

  ```bash
  streamlit run dashboard.py \
    --server.address 127.0.0.1 \
    --server.headless true \
    --browser.gatherUsageStats false
  ```

---

## 2. Requirements for Any Future Hosted Assessment Service

If Doppel is ever adapted into a multi-user or hosted assessment service in the future, the following controls are mandatory prerequisites before deployment:

### A. Authentication, Authorization & Target Ownership Verification
- **Strong authentication:** OIDC/SSO with MFA and per-tenant RBAC; no anonymous scan execution.
- **Proof of authorization:** Enforce verifiable domain/API ownership checks (e.g., DNS TXT challenge, `/.well-known/` verification token, or signed enterprise authorization ticket) before permitting non-local targets into a tenant allowlist.
- **Audit trail:** Immutable audit logs linking every scan job, target allowlist entry, and `--confirm-authorized` override to an authenticated actor and authorization ticket ID.

### B. Network Isolation & Egress Safety (and Current DNS/Scope Limitations)
- **Current CLI boundary & limitations:** `ScopeGuard` validates URL scheme, normalized hostname, port allowlist, authority syntax (rejecting userinfo/backslashes/control chars), and per-hop redirects before `HttpEngine` sends a request. Because in-process URL checks occur prior to OS name resolution, they do **not** prevent DNS rebinding, CNAME indirection, or split-horizon resolution pointing an allowlisted hostname at an internal IP.
- **Worker sandboxing:** For any future hosted service, run each scan worker in an isolated network namespace/ephemeral container with no shared localhost bridge and default-deny egress firewalling (allowing only approved target CIDR/ports and blocking `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `::1`, `fc00::/7`, and `169.254.0.0/16` after DNS resolution / at connect time).
- **SSRF / DNS-pinning transport:** Resolve DNS once per approved hop, validate the resolved IP against the deny/allow policy, and bind the HTTP connection directly to the validated IP (with TLS SNI preserved) so DNS TTL=0 rebinding cannot bypass scope.
- **Conservative redirects:** Keep `follow_redirects=False` or enforce same-origin, no-downgrade redirect validation per hop.

### C. Resource Limits & Abuse Prevention
- **Per-job budgets:** Hard caps on max OpenAPI spec size (e.g., 2 MB), max endpoint count, max requests per scan, rate limit (`rate_limit_per_s`), and total scan wall-clock timeout.
- **LLM isolation & quotas:** Dedicated local/private inference queue with per-call timeouts (`ollama_timeout_s`), max prompt token caps, and concurrency caps; never send tenant data to external third-party LLM APIs without explicit customer consent.
- **Queue backpressure:** Bounded job queues and per-tenant concurrency limits to prevent scanner-amplification DoS.

### D. Privacy, Secret Handling & Data Lifecycle
- **Redaction before persistence:** Keep centralized `Redactor` enabled unconditionally for multi-tenant exports, logs, and reports; disallow `--raw-evidence` in shared/hosted tiers or gate it behind tenant-owned KMS encryption and short TTL expiry.
- **Credential handling:** Never store target test credentials in plaintext config files; inject per-job secrets via ephemeral secret manager leases and scrub them from worker memory on completion.
- **Retention & deletion:** Defined retention schedule for scan reports, cassettes, and LLM traces (with automatic purge and user-initiated deletion).

### E. Operational Readiness
- Health/readiness checks, structured error telemetry (with `RedactingFilter` enforced), rate-limit and anomaly alerting, emergency global kill-switch for outbound scanning, and regular dependency vulnerability scanning.
