# Security Policy

## Authorized Use Only

Doppel is a security assessment and research tool that generates active HTTP test requests (injection payloads, forged JWT variants, cross-user object reads, and rate-limit bursts).

- **Authorization is mandatory.** Only run Doppel against systems you own or have explicit written permission to assess.
- **Transport-layer scope guard.** `ScopeGuard` (`doppel/core/scope.py`) enforces URL scheme (`http`/`https`), host allowlist, optional port restrictions, and redirect validation on every outbound request at the `HttpEngine` transport boundary. Non-localhost hosts require both explicit inclusion in `scope.allowlist` and `--confirm-authorized`.
- **No external targets in repository tests.** All automated tests run offline using `respx` HTTP mocks and mocked LLM clients.

## Privacy & Evidence Handling

- **Default redaction:** Credentials, cookies, Bearer/JWT tokens, API keys, sensitive query parameters, URL userinfo, and configurable personal data fields are redacted by default across HTTP `Evidence`, `curl_repro` strings, JSON exports, HTML reports, newly recorded cassettes, LLM trace logs (`logs/llm/`), and Python logs.
- **Opt-in raw capture:** Unredacted output requires explicit opt-in (`--raw-evidence` or `privacy.raw_evidence: true`), emits a CLI warning, and writes files with restrictive permissions (`0600` files, `0700` directories).
- **Do not commit real secrets:** Keep local credentials in gitignored `config.yaml` or environment variables (`DOPPEL_*`), never in committed artifacts.

## Fixture Credentials Notice

Committed offline demonstration files (`cassettes/vampi/cassette.json`, `benchmark/results/*.json`, `config.example.yaml`) contain **synthetic local-lab values only** (`VAmPI` disposable users `apiguard_a`/`apiguard_b` with HS256 secret `'random'`, and OWASP crAPI demo accounts `adam007@example.com`/`pogba006@example.com` on `127.0.0.1`). No real user or customer credentials are included.

## Reporting a Security Issue in Doppel

If you discover a security bug in Doppel itself (for example, a scope-guard bypass, HTML report injection/XSS, or redaction gap), please open a private security advisory or contact the maintainers directly rather than posting exploit payloads publicly against third-party systems.
