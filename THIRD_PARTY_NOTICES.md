# Third-Party Notices & Attributions

Doppel itself is licensed under the [MIT License](LICENSE) (Copyright (c) 2026 Mayurdhvajsinh and Aachal).

This repository references and includes outputs from authorized local security test targets and open-source software for offline demonstration and reproducible evaluation:

## Local Benchmark Targets & Baselines (Outputs / Schemas)

1. **VAmPI** (`erev0s/VAmPI`) — MIT License
   - Reference OpenAPI schema and recorded local HTTP interactions in `cassettes/vampi/cassette.json` and `benchmark/results/{static,ai,ai_repair,full}.json`.
   - Source: https://github.com/erev0s/VAmPI

2. **OWASP crAPI** (`OWASP/crAPI`) — Apache License 2.0
   - Target driver in `benchmark/crapi_bola.py`, ground-truth references in `benchmark/ground_truth.yaml`, and historical single-endpoint output in `benchmark/results/crapi.json`.
   - Source: https://github.com/OWASP/crAPI

3. **OWASP ZAP** (`zaproxy/zaproxy`, v2.17.0) — Apache License 2.0
   - Baseline scan report artifact in `benchmark/zap_report.json` and adapted evaluation output in `benchmark/results/zap.json`.
   - Source: https://www.zaproxy.org/

## Python Dependencies (Installed Separately via `pyproject.toml`)

- **httpx** (BSD-3-Clause) — Async HTTP client
- **pydantic** & **pydantic-settings** (MIT) — Data validation and configuration
- **openapi-spec-validator** (Apache-2.0) & **PyYAML** (MIT) — OpenAPI parsing and YAML loading
- **ollama** (MIT) — Local Ollama Python client
- **typer** & **rich** (MIT) — CLI and terminal formatting
- **streamlit** (Apache-2.0) — Offline artifact dashboard
- **jinja2** (BSD-3-Clause) — HTML report templating
- **pytest** (MIT) & **respx** (BSD-3-Clause) — Offline test suite and HTTP mocking (`[dev]`)
