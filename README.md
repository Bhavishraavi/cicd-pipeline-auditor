# CI/CD Pipeline Auditor — GitHub Actions & Secret Scanner

A DevSecOps and software supply-chain security auditor that scans `.github/workflows/*.yml` for **10 GitHub Actions exploitation patterns** (`pull_request_target` RCE, expression injection, `write-all` tokens, unpinned third-party action tags, `GITHUB_ENV` injection, `self-hosted` PR runners, `workflow_run` artifact execution, OIDC over-scoping), detects leaked credentials using **token signatures + Shannon entropy + false-positive suppression**, synthesizes **hardened SHA-pinned YAML diffs** verified in-memory, and exports **SARIF v2.1.0** reports.

## Architecture

![CI/CD Pipeline Auditor Architecture](docs/architecture.svg)

## Security Rule Coverage

### GitHub Actions Workflow Checks (`workflow_rules.py`)

| Rule ID | Severity | CWE | What It Detects | Automated Remediation |
| --- | --- | --- | --- | --- |
| `GHA-001` | Critical | `CWE-94` | Untrusted `${{ github.event.* }}` / `github.head_ref` interpolated in `run:` shell commands | Moves untrusted expressions into step `env:` and quotes `"$UNTRUSTED_INPUT_*"` |
| `GHA-002` | Critical | `CWE-829` | `pull_request_target` paired with PR head checkout (`actions/checkout` `ref`) | Switches trigger to `pull_request` and drops untrusted PR head `ref` |
| `GHA-003` | High / Medium | `CWE-269` | `permissions: write-all` or missing top-level `permissions` on PR/comment workflows | Sets top-level `permissions: { contents: read }` |
| `GHA-004` | High | `CWE-1357` | Third-party actions pinned to mutable tags/branches (`@v4`, `@main`) | Pins action `uses:` references to 40-char commit SHAs |
| `GHA-005` | High | `CWE-427` | Untrusted event data appended directly to `$GITHUB_ENV` or `$GITHUB_PATH` | Strips unsafe `GITHUB_ENV` / `GITHUB_PATH` append statements |
| `GHA-006` | Critical | `CWE-250` | `runs-on: self-hosted` on `pull_request`, `pull_request_target`, or `issue_comment` | Switches PR/comment jobs to ephemeral `ubuntu-latest` runners |
| `GHA-007` | High | `CWE-494` | Privileged `workflow_run` executing downloaded untrusted PR artifacts | Removes shell-context untrusted `actions/download-artifact` execution |
| `GHA-008` | Medium | `CWE-494` | Unverified `curl` / `wget` piped straight into `sh` / `bash` | Stages download to disk with checksum verification guard |
| `GHA-009` | Medium | `CWE-214` | `${{ secrets.* }}` passed directly in `echo`, `curl`, or `docker login -p` CLI args | Moves inline secret references into step `env:` variables |
| `GHA-010` | Medium | `CWE-269` | Top-level `id-token: write` exposed across non-deploy jobs | Scopes `id-token: write` down to the AWS OIDC deploy job |

### Secret Scanner & False-Positive Suppression (`secret_scanner.py`)

| Rule ID | Secret Class | Verification &amp; False-Positive Guard |
| --- | --- | --- |
| `SEC-001`–`SEC-005` | AWS (`AKIA`/`ASIA`), GitHub (`ghp_`/`github_pat_`), Stripe (`sk_live_`), Slack (`xox*`), PEM Private Keys | High-confidence token prefixes; masks matched values before emitting reports |
| `SEC-006` | High-Entropy Assigned Credentials (`*_API_KEY`, `*_PASSWORD`, `*_TOKEN`, `*_SECRET`) | Base-2 Shannon entropy `>= 3.4` bits/char; suppresses UUIDs, `>=32`-char hex hashes, `${{ secrets.* }}`, and placeholders |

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
