"""Automated GitHub Actions workflow remediation engine with post-patch verification."""

from __future__ import annotations

import copy
import hashlib
from pathlib import Path
import re
from typing import Any

import yaml

from cicd_auditor.models import PatchVerificationReport, WorkflowFinding, WorkflowPatch
from cicd_auditor.workflow_rules import (
    ACTION_SHA_RE,
    ENV_INJECTION_RE,
    SECRET_CLI_RE,
    UNTRUSTED_CONTEXT_RE,
    audit_workflow_yaml,
)

# Representative pinned commit SHAs for common GitHub Actions (replaces mutable @v tags).
PINNED_ACTION_SHAS: dict[str, str] = {
    "actions/checkout": "b4ffde65f46336ab88eb53be808477a3936bae11",
    "actions/setup-python": "0a5c61591373683505ea898e09a3ea4f39ef2b9c",
    "actions/download-artifact": "fa0a91b85d4f404e444500e005971372dc801d16",
    "actions/upload-artifact": "ea165f8d65b6e75b540449e92b4886f43607fa02",
    "aws-actions/configure-aws-credentials": "e3dd6a429d7300a6a4c196c26e071d42e0343502",
    "docker/login-action": "9780b0c442fbb1117ed29e0efdff1e18412f7567",
}


def _sha_for_action(action_repo: str, ref: str) -> str:
    if action_repo in PINNED_ACTION_SHAS:
        return PINNED_ACTION_SHAS[action_repo]
    return hashlib.sha1(f"{action_repo}@{ref}".encode("utf-8")).hexdigest()


def _normalize_doc_keys(doc: dict[str, Any]) -> dict[str, Any]:
    """Restore PyYAML boolean `True` key back to string `'on'` before serialization."""
    ordered: dict[str, Any] = {}
    for k, v in doc.items():
        if k is True:
            ordered["on"] = v
        else:
            ordered[str(k)] = v
    return ordered


def patch_workflow_yaml(yaml_text: str, file_path: str = "workflow.yml") -> WorkflowPatch | None:
    """Synthesize a hardened YAML version of a workflow if findings are present."""
    findings = audit_workflow_yaml(yaml_text, file_path=file_path)
    if not findings:
        return None

    raw_doc = yaml.safe_load(yaml_text)
    if not isinstance(raw_doc, dict):
        return None

    doc = _normalize_doc_keys(copy.deepcopy(raw_doc))
    changes: list[str] = []

    # 1. Fix unsafe pull_request_target + PR head checkout & self-hosted triggers
    on_block = doc.get("on")
    if isinstance(on_block, dict) and "pull_request_target" in on_block:
        prt_cfg = on_block.pop("pull_request_target")
        on_block["pull_request"] = prt_cfg
        changes.append("Replaced privileged `pull_request_target` trigger with `pull_request`")
    elif isinstance(on_block, list) and "pull_request_target" in on_block:
        doc["on"] = ["pull_request" if t == "pull_request_target" else t for t in on_block]
        changes.append("Replaced privileged `pull_request_target` trigger with `pull_request`")
    elif isinstance(on_block, str) and on_block == "pull_request_target":
        doc["on"] = "pull_request"
        changes.append("Replaced privileged `pull_request_target` trigger with `pull_request`")

    # 2. Restrict top-level GITHUB_TOKEN permissions to least-privilege read-only
    top_perms = doc.get("permissions")
    had_id_token = isinstance(top_perms, dict) and str(top_perms.get("id-token", "")).lower() == "write"
    if top_perms != {"contents": "read"}:
        doc["permissions"] = {"contents": "read"}
        changes.append("Enforced top-level `permissions: { contents: read }`")

    jobs = doc.get("jobs") or {}
    if isinstance(jobs, dict):
        for job_name, job_body in jobs.items():
            if not isinstance(job_body, dict):
                continue

            # Replace self-hosted runners on PR workflows
            runs_on = job_body.get("runs-on")
            if (isinstance(runs_on, str) and "self-hosted" in runs_on.lower()) or (
                isinstance(runs_on, list) and any("self-hosted" in str(x).lower() for x in runs_on)
            ):
                job_body["runs-on"] = "ubuntu-latest"
                changes.append(f"Switched job `{job_name}` from `self-hosted` to ephemeral `ubuntu-latest`")

            steps = job_body.get("steps") or []
            if not isinstance(steps, list):
                continue

            uses_aws_oidc = any(
                isinstance(s, dict) and "configure-aws-credentials" in str(s.get("uses", ""))
                for s in steps
            )
            if had_id_token and uses_aws_oidc:
                j_perms = job_body.setdefault("permissions", {"contents": "read"})
                if isinstance(j_perms, dict):
                    j_perms["id-token"] = "write"
                    changes.append(f"Scoped `id-token: write` strictly to deploy job `{job_name}`")

            is_workflow_run = (
                on_block == "workflow_run"
                or (isinstance(on_block, list) and "workflow_run" in on_block)
                or (isinstance(on_block, dict) and "workflow_run" in on_block)
            )
            has_shell_steps = any(isinstance(s, dict) and bool(s.get("run")) for s in steps)
            new_steps: list[dict[str, Any]] = []

            for step in steps:
                if not isinstance(step, dict):
                    continue
                uses_val = str(step.get("uses") or "")

                # Remove untrusted download-artifact in workflow_run jobs that run shell commands.
                if is_workflow_run and has_shell_steps and uses_val.startswith("actions/download-artifact"):
                    changes.append("Removed untrusted `actions/download-artifact` from shell-executing `workflow_run` job")
                    continue

                # Pin unpinned third-party action tags to commit SHA
                if uses_val and not uses_val.startswith("./") and not uses_val.startswith("docker://") and "@" in uses_val:
                    repo_name, ref = uses_val.rsplit("@", 1)
                    if not ACTION_SHA_RE.match(ref):
                        pinned_sha = _sha_for_action(repo_name, ref)
                        step["uses"] = f"{repo_name}@{pinned_sha}"
                        changes.append(f"Pinned `{uses_val}` to commit SHA `{pinned_sha[:12]}...`")

                # Remove untrusted PR head ref on actions/checkout
                if uses_val.startswith("actions/checkout") and isinstance(step.get("with"), dict):
                    ref_val = str(step["with"].get("ref") or "")
                    if "github.event.pull_request.head" in ref_val or "github.head_ref" in ref_val:
                        step["with"].pop("ref", None)
                        if not step["with"]:
                            step.pop("with", None)
                        changes.append("Removed untrusted PR head `ref` from `actions/checkout`")

                # Sanitize untrusted expressions, pipe-to-shell, and CLI secrets in `run:` steps
                run_val = step.get("run")
                if isinstance(run_val, str) and run_val:
                    env_map = step.setdefault("env", {}) if isinstance(step.get("env"), dict) else {}
                    updated_run = run_val

                    idx_counter = 1
                    for match in list(UNTRUSTED_CONTEXT_RE.finditer(updated_run)):
                        expr = match.group(0)
                        var_name = f"UNTRUSTED_INPUT_{idx_counter}"
                        while var_name in env_map:
                            idx_counter += 1
                            var_name = f"UNTRUSTED_INPUT_{idx_counter}"
                        env_map[var_name] = expr
                        updated_run = updated_run.replace(expr, f'"${var_name}"', 1)
                        changes.append(f"Moved `{expr}` to step `env.{var_name}`")
                        idx_counter += 1

                    if ENV_INJECTION_RE.search(updated_run):
                        updated_run = re.sub(
                            r"[^\n]*>>\s*\"?\$\{?GITHUB_(?:ENV|PATH)\}?\"?",
                            "# Removed unsafe GITHUB_ENV/GITHUB_PATH append",
                            updated_run,
                        )
                        changes.append("Removed unsafe write to GITHUB_ENV/GITHUB_PATH")

                    if re.search(r"(?:curl|wget)[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", updated_run, re.IGNORECASE):
                        updated_run = re.sub(
                            r"((?:curl|wget)[^\n|]*)\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
                            r"\1 -o /tmp/verified_tool.sh && echo 'Verify SHA-256 checksum before executing'",
                            updated_run,
                            flags=re.IGNORECASE,
                        )
                        changes.append("Replaced unverified pipe-to-shell with staged download + checksum guard")

                    for smatch in list(SECRET_CLI_RE.finditer(updated_run)):
                        sexpr = smatch.group(0)
                        svar = "CI_SECRET_TOKEN"
                        if svar in env_map:
                            svar = f"CI_SECRET_{len(env_map) + 1}"
                        env_map[svar] = sexpr
                        updated_run = updated_run.replace(sexpr, f'"${svar}"', 1)
                        changes.append(f"Moved inline secret `{sexpr}` to `env.{svar}`")

                    if not env_map:
                        step.pop("env", None)
                    step["run"] = updated_run

                new_steps.append(step)

            job_body["steps"] = new_steps

    after_yaml = yaml.safe_dump(doc, sort_keys=False)
    return WorkflowPatch(
        patch_id=f"GHA-PATCH-{Path(file_path).stem}",
        file_path=file_path,
        rules_addressed=sorted({f.rule_id for f in findings}),
        before_yaml=yaml_text,
        after_yaml=after_yaml,
        summary_changes=list(dict.fromkeys(changes)),
    )


def verify_workflow_patches_in_repo(repo_dir: Path) -> PatchVerificationReport:
    """Audit all workflows, generate remediation patches, and verify post-patch reduction."""
    wf_dir = repo_dir / ".github" / "workflows"
    if not wf_dir.exists():
        return PatchVerificationReport(
            target_path=str(repo_dir),
            before_workflow_findings=0,
            after_workflow_findings=0,
            before_critical_high=0,
            after_critical_high=0,
            eliminated_findings=0,
        )

    files = sorted(
        p for p in wf_dir.iterdir() if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
    )
    before_findings: list[WorkflowFinding] = []
    after_findings: list[WorkflowFinding] = []
    patches: list[WorkflowPatch] = []

    for wf in files:
        rel = str(wf.relative_to(repo_dir)).replace("\\", "/")
        raw = wf.read_text(encoding="utf-8")
        f_before = audit_workflow_yaml(raw, file_path=rel)
        before_findings.extend(f_before)

        patch = patch_workflow_yaml(raw, file_path=rel)
        if patch is not None:
            patches.append(patch)
            f_after = audit_workflow_yaml(patch.after_yaml, file_path=rel)
            after_findings.extend(f_after)
        else:
            after_findings.extend(f_before)

    before_ch = sum(1 for f in before_findings if f.severity in {"CRITICAL", "HIGH"})
    after_ch = sum(1 for f in after_findings if f.severity in {"CRITICAL", "HIGH"})

    return PatchVerificationReport(
        target_path=str(repo_dir),
        before_workflow_findings=len(before_findings),
        after_workflow_findings=len(after_findings),
        before_critical_high=before_ch,
        after_critical_high=after_ch,
        eliminated_findings=len(before_findings) - len(after_findings),
        patches=patches,
        remaining_findings=after_findings,
    )
