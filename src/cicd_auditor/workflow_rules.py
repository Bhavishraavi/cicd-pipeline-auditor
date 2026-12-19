"""Static security analyzer for GitHub Actions workflows (GHA-001 through GHA-010)."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

import yaml

from cicd_auditor.models import WorkflowFinding

UNTRUSTED_CONTEXT_RE = re.compile(
    r"\$\{\{\s*(github\.event\.(?:issue|pull_request|comment|discussion|review|review_comment|head_commit|commits|workflow_run)[^}]*|github\.head_ref)\s*\}\}",
    re.IGNORECASE,
)
ACTION_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
ENV_INJECTION_RE = re.compile(r">>\s*\"?\$\{?GITHUB_(?:ENV|PATH)\}?\"?")
PIPE_TO_SHELL_RE = re.compile(r"(?:curl|wget)[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.IGNORECASE)
SECRET_CLI_RE = re.compile(r"\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}")
SECRET_UNSAFE_CMD_RE = re.compile(
    r"(?:echo\s+[^\n]*\$\{\{\s*secrets\.|docker\s+login[^\n]*-p\s+[^\n]*\$\{\{\s*secrets\.|curl[^\n]*\$\{\{\s*secrets\.)",
    re.IGNORECASE,
)


def _find_line(lines: list[str], needle: str, start_idx: int = 0) -> int:
    if not needle:
        return start_idx + 1
    first_line = needle.splitlines()[0].strip()
    for idx in range(start_idx, len(lines)):
        if first_line in lines[idx]:
            return idx + 1
    for idx, line in enumerate(lines):
        if first_line in line:
            return idx + 1
    return 1


def _extract_triggers(doc: dict[str, Any]) -> set[str]:
    raw_on = doc.get("on") if "on" in doc else doc.get(True)
    if isinstance(raw_on, str):
        return {raw_on.strip()}
    if isinstance(raw_on, list):
        return {str(t).strip() for t in raw_on}
    if isinstance(raw_on, dict):
        return {str(k).strip() for k in raw_on}
    return set()


def _has_pr_head_ref(val: Any) -> bool:
    if not val:
        return False
    s = str(val)
    return (
        "github.event.pull_request.head" in s
        or "github.head_ref" in s
    )


def _is_self_hosted(runs_on: Any) -> bool:
    if isinstance(runs_on, str):
        return "self-hosted" in runs_on.lower()
    if isinstance(runs_on, list):
        return any("self-hosted" in str(item).lower() for item in runs_on)
    return False


def audit_workflow_yaml(yaml_text: str, file_path: str = "workflow.yml") -> list[WorkflowFinding]:
    """Run all 10 GitHub Actions CI/CD security checks against one workflow file."""
    try:
        doc = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        return [
            WorkflowFinding(
                rule_id="GHA-000",
                title="Invalid Workflow YAML Syntax",
                severity="HIGH",
                cwe="CWE-20",
                file_path=file_path,
                line_number=1,
                evidence=str(exc),
                description="Workflow file failed YAML parsing.",
                remediation="Fix YAML syntax errors before running CI.",
            )
        ]

    if not isinstance(doc, dict):
        return []

    lines = yaml_text.splitlines()
    findings: list[WorkflowFinding] = []
    triggers = _extract_triggers(doc)
    top_perms = doc.get("permissions")

    # GHA-003: Overbroad top-level permissions (`write-all` or missing permissions on risky workflows)
    if top_perms == "write-all" or (
        isinstance(top_perms, dict)
        and top_perms.get("contents") == "write"
        and top_perms.get("actions") == "write"
    ):
        findings.append(
            WorkflowFinding(
                rule_id="GHA-003",
                title="Excessive GITHUB_TOKEN Permissions (write-all)",
                severity="HIGH",
                cwe="CWE-269",
                file_path=file_path,
                line_number=_find_line(lines, "permissions"),
                evidence=f"permissions: {top_perms}",
                description="Workflow grants broad write-all permissions to GITHUB_TOKEN across all jobs.",
                remediation="Restrict top-level permissions to `permissions: { contents: read }` and scope writes per job.",
            )
        )
    elif top_perms is None and any(
        t in triggers for t in {"pull_request", "pull_request_target", "issue_comment", "workflow_run"}
    ):
        findings.append(
            WorkflowFinding(
                rule_id="GHA-003",
                title="Missing Explicit Least-Privilege GITHUB_TOKEN Permissions",
                severity="MEDIUM",
                cwe="CWE-269",
                file_path=file_path,
                line_number=_find_line(lines, "on:"),
                evidence="No top-level `permissions` block declared",
                description="Workflow relies on repository default GITHUB_TOKEN permissions instead of explicit `contents: read`.",
                remediation="Add `permissions: { contents: read }` at workflow root.",
            )
        )

    # GHA-010: Top-level id-token: write exposes OIDC tokens to every job
    if isinstance(top_perms, dict) and str(top_perms.get("id-token", "")).lower() == "write":
        findings.append(
            WorkflowFinding(
                rule_id="GHA-010",
                title="Overbroad Top-Level OIDC id-token: write Permission",
                severity="MEDIUM",
                cwe="CWE-269",
                file_path=file_path,
                line_number=_find_line(lines, "id-token"),
                evidence="top-level permissions.id-token: write",
                description="Top-level `id-token: write` allows non-deployment jobs to mint cloud OIDC JWT tokens.",
                remediation="Move `id-token: write` strictly onto the dedicated deployment job.",
            )
        )

    jobs = doc.get("jobs") or {}
    if not isinstance(jobs, dict):
        return findings

    for job_name, job_body in jobs.items():
        if not isinstance(job_body, dict):
            continue
        job_line_idx = max(0, _find_line(lines, f"{job_name}:") - 1)

        # GHA-006: Self-hosted runner on public PR/comment triggers
        if _is_self_hosted(job_body.get("runs-on")) and (
            triggers & {"pull_request", "pull_request_target", "issue_comment"}
        ):
            findings.append(
                WorkflowFinding(
                    rule_id="GHA-006",
                    title="Self-Hosted Runner Exposed to Untrusted PR/Comment Triggers",
                    severity="CRITICAL",
                    cwe="CWE-250",
                    file_path=file_path,
                    line_number=_find_line(lines, "self-hosted", job_line_idx),
                    job_name=str(job_name),
                    evidence=f"triggers={sorted(triggers)}, runs-on={job_body.get('runs-on')}",
                    description="Public pull requests or comments execute code on persistent self-hosted runners, risking host compromise.",
                    remediation="Use ephemeral GitHub-hosted runners (`ubuntu-latest`) for PR/comment-triggered jobs.",
                )
            )

        steps = job_body.get("steps") or []
        if not isinstance(steps, list):
            continue

        downloaded_artifact = False
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            step_name = str(step.get("name") or f"step[{idx}]")
            uses_val = str(step.get("uses") or "")
            run_val = str(step.get("run") or "")
            with_val = step.get("with") if isinstance(step.get("with"), dict) else {}

            # GHA-004: Unpinned third-party action reference
            if uses_val and not uses_val.startswith("./") and not uses_val.startswith("docker://"):
                if "@" in uses_val:
                    action_repo, ref = uses_val.rsplit("@", 1)
                    if not ACTION_SHA_RE.match(ref):
                        findings.append(
                            WorkflowFinding(
                                rule_id="GHA-004",
                                title="Unpinned Third-Party GitHub Action Reference",
                                severity="HIGH",
                                cwe="CWE-1357",
                                file_path=file_path,
                                line_number=_find_line(lines, uses_val, job_line_idx),
                                job_name=str(job_name),
                                step_name=step_name,
                                evidence=uses_val,
                                description=f"Action `{action_repo}` uses mutable tag/branch `{ref}` instead of an immutable 40-char commit SHA.",
                                remediation=f"Pin `{action_repo}` to a verified 40-character commit SHA with version comment.",
                            )
                        )

            # GHA-002: pull_request_target checking out PR head
            if "pull_request_target" in triggers and uses_val.startswith("actions/checkout"):
                if _has_pr_head_ref(with_val.get("ref")):
                    findings.append(
                        WorkflowFinding(
                            rule_id="GHA-002",
                            title="Unsafe pull_request_target Checking Out Untrusted PR Head",
                            severity="CRITICAL",
                            cwe="CWE-829",
                            file_path=file_path,
                            line_number=_find_line(lines, str(with_val.get("ref")), job_line_idx),
                            job_name=str(job_name),
                            step_name=step_name,
                            evidence=f"uses={uses_val}, with.ref={with_val.get('ref')}",
                            description="Checking out PR head code inside a privileged `pull_request_target` workflow exposes repo secrets and write tokens to attackers.",
                            remediation="Switch trigger to `pull_request` or remove PR head checkout ref in `pull_request_target`.",
                        )
                    )

            # Track artifact download in workflow_run
            if "workflow_run" in triggers and uses_val.startswith("actions/download-artifact"):
                downloaded_artifact = True

            if run_val:
                run_line = _find_line(lines, run_val.splitlines()[0].strip(), job_line_idx)

                # GHA-001: Untrusted expression injection inside run script
                inj_match = UNTRUSTED_CONTEXT_RE.search(run_val)
                if inj_match:
                    findings.append(
                        WorkflowFinding(
                            rule_id="GHA-001",
                            title="Untrusted GitHub Event Expression Injection in Shell Script",
                            severity="CRITICAL",
                            cwe="CWE-94",
                            file_path=file_path,
                            line_number=run_line,
                            job_name=str(job_name),
                            step_name=step_name,
                            evidence=inj_match.group(0),
                            description="Untrusted PR/issue/comment metadata is interpolated directly into shell `run:` script, enabling arbitrary command execution.",
                            remediation="Pass untrusted context via step `env:` and reference the quoted environment variable (`\"$VAR\"`).",
                        )
                    )

                # GHA-005: GITHUB_ENV / GITHUB_PATH injection
                if ENV_INJECTION_RE.search(run_val) and (inj_match or "github.event" in run_val):
                    findings.append(
                        WorkflowFinding(
                            rule_id="GHA-005",
                            title="Untrusted Write to GITHUB_ENV or GITHUB_PATH",
                            severity="HIGH",
                            cwe="CWE-427",
                            file_path=file_path,
                            line_number=run_line,
                            job_name=str(job_name),
                            step_name=step_name,
                            evidence="Write to GITHUB_ENV/GITHUB_PATH referencing event data",
                            description="Writing attacker-controlled values to GITHUB_ENV/GITHUB_PATH allows environment/PATH hijacking in subsequent steps.",
                            remediation="Sanitize values strictly or avoid writing event metadata into GITHUB_ENV/GITHUB_PATH.",
                        )
                    )

                # GHA-007: workflow_run executing downloaded untrusted artifact
                if downloaded_artifact:
                    findings.append(
                        WorkflowFinding(
                            rule_id="GHA-007",
                            title="Privileged workflow_run Executing Untrusted Artifact",
                            severity="HIGH",
                            cwe="CWE-494",
                            file_path=file_path,
                            line_number=run_line,
                            job_name=str(job_name),
                            step_name=step_name,
                            evidence="actions/download-artifact followed by shell execution in workflow_run",
                            description="Executing artifacts uploaded by unprivileged PR runs inside a privileged `workflow_run` leaks secrets and write access.",
                            remediation="Only inspect static data artifacts (JSON/SARIF) in `workflow_run`, never execute downloaded scripts.",
                        )
                    )
                    downloaded_artifact = False

                # GHA-008: curl/wget | sh pipe-to-shell
                pipe_match = PIPE_TO_SHELL_RE.search(run_val)
                if pipe_match:
                    findings.append(
                        WorkflowFinding(
                            rule_id="GHA-008",
                            title="Unverified Remote Pipe-to-Shell Execution (curl/wget | sh)",
                            severity="MEDIUM",
                            cwe="CWE-494",
                            file_path=file_path,
                            line_number=run_line,
                            job_name=str(job_name),
                            step_name=step_name,
                            evidence=pipe_match.group(0),
                            description="Piping remote downloads straight into a shell skips cryptographic checksum verification.",
                            remediation="Download binary/script to disk, verify SHA-256 checksum, then execute.",
                        )
                    )

                # GHA-009: Secret exposed in CLI args or echo
                if SECRET_UNSAFE_CMD_RE.search(run_val):
                    findings.append(
                        WorkflowFinding(
                            rule_id="GHA-009",
                            title="Secret Interpolated Directly in CLI Command or Echo",
                            severity="MEDIUM",
                            cwe="CWE-214",
                            file_path=file_path,
                            line_number=run_line,
                            job_name=str(job_name),
                            step_name=step_name,
                            evidence="Secret interpolated directly into echo/curl/docker login -p",
                            description="Passing secrets inline on CLI flags or echoing them risks process-table or log disclosure.",
                            remediation="Bind secret via step `env:` and pass via stdin (e.g., `--password-stdin`).",
                        )
                    )

    return findings


def scan_workflows_in_repo(repo_dir: Path) -> tuple[int, list[WorkflowFinding]]:
    """Scan all `.github/workflows/*.yml|yaml` files under a repository root."""
    wf_dir = repo_dir / ".github" / "workflows"
    if not wf_dir.exists():
        return 0, []
    files = sorted(
        p for p in wf_dir.iterdir() if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
    )
    all_findings: list[WorkflowFinding] = []
    for wf in files:
        rel = str(wf.relative_to(repo_dir)).replace("\\", "/")
        all_findings.extend(audit_workflow_yaml(wf.read_text(encoding="utf-8"), file_path=rel))
    return len(files), all_findings
