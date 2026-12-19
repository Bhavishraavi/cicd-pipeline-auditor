# CI/CD Pipeline Auditor — GitHub Actions & Secret Scanner

A DevSecOps and software supply-chain security auditor that scans `.github/workflows/*.yml` for **10 GitHub Actions exploitation patterns** (`pull_request_target` RCE, expression injection, `write-all` tokens, unpinned third-party action tags, `GITHUB_ENV` injection, `self-hosted` PR runners, `workflow_run` artifact execution, OIDC over-scoping), detects leaked credentials using **token signatures + Shannon entropy + false-positive suppression**, synthesizes **hardened SHA-pinned YAML diffs** verified in-memory, and exports **SARIF v2.1.0** reports.

## Architecture

![CI/CD Pipeline Auditor Architecture](docs/architecture.svg)

## Key Capabilities

- **GitHub Actions Security Rules (`workflow_rules.py`, `GHA-001`–`GHA-010`):** Catches untrusted `${{ github.event.* }}` shell injection, `pull_request_target` PR head checkouts, excessive `permissions`, unpinned action `@v` tags, `GITHUB_ENV`/`GITHUB_PATH` writes, `self-hosted` PR exposure, `workflow_run` artifact execution, pipe-to-shell, CLI secret flags, and top-level `id-token: write`.
- **Shannon-Entropy Secret Scanner (`secret_scanner.py`):** Matches AWS, GitHub, Stripe, Slack, private-key, and high-entropy assigned credentials (`>= 3.4` bits/char) while suppressing UUIDs, SHA256 hashes, workflow `${{ secrets.* }}` references, and placeholder constants.
- **Auto-Patcher & Post-Fix Proof (`patcher.py`):** Converts `pull_request_target` -> `pull_request`, enforces `permissions: { contents: read }`, pins mutable action tags to 40-char commit SHAs, moves untrusted expressions/secrets into step `env:`, and re-scans patched YAML to verify `13 -> 0` workflow findings (`10 -> 0` Critical/High).
- **SARIF v2.1.0 & Workbench UI (`sarif.py`, `api.py`, `static/index.html`):** Exports exact file/line SARIF results and provides an interactive FastAPI workbench with a Live Workflow YAML Sandbox.

## Quickstart

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -e ".[dev]"
```

### CLI Commands

```bash
# Scan hardened repo (passes zero-finding CI gate)
cicd-audit scan --repo datasets/hardened_repo --max-critical 0 --max-high 0 --max-secrets 0

# Scan vulnerable fixture and export SARIF v2.1.0
cicd-audit scan --repo datasets/vulnerable_repo --max-critical 99 --max-high 99 --max-secrets 99 --sarif-out reports/output/vuln.sarif

# Auto-fix workflows and prove findings drop 13 -> 0
cicd-audit fix --repo datasets/vulnerable_repo --out reports/output/patches.json
```

### Launch the Web Workbench UI

```bash
cicd-audit serve --host 127.0.0.1 --port 8004
```

Open `http://127.0.0.1:8004` to inspect workflow/secret findings, test live auto-fix diffs, and audit custom YAML in the sandbox.

### Run Automated Tests

```bash
pytest -v
```
