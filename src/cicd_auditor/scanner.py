"""Unified repository scanner combining workflow checks, secret scan, and patch synthesis."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from cicd_auditor.models import AuditReport, GateThresholds, WorkflowPatch
from cicd_auditor.patcher import patch_workflow_yaml
from cicd_auditor.secret_scanner import scan_repo_secrets
from cicd_auditor.workflow_rules import scan_workflows_in_repo


def run_repo_audit(
    repo_dir: Path,
    thresholds: GateThresholds | None = None,
) -> AuditReport:
    """Scan all workflows and source files in repo_dir and enforce CI security gates."""
    if not repo_dir.exists():
        raise FileNotFoundError(f"Target repository path not found: {repo_dir}")

    active_thresholds = thresholds or GateThresholds()
    workflows_count, wf_findings = scan_workflows_in_repo(repo_dir)
    files_scanned, sec_findings, suppressed_count = scan_repo_secrets(repo_dir)

    wf_dir = repo_dir / ".github" / "workflows"
    patches: list[WorkflowPatch] = []
    if wf_dir.exists():
        for wf in sorted(wf_dir.iterdir()):
            if wf.is_file() and wf.suffix.lower() in {".yml", ".yaml"}:
                rel = str(wf.relative_to(repo_dir)).replace("\\", "/")
                patch = patch_workflow_yaml(wf.read_text(encoding="utf-8"), file_path=rel)
                if patch is not None:
                    patches.append(patch)

    sev_counts: Counter[str] = Counter()
    for f in wf_findings:
        sev_counts[f.severity] += 1
    for s in sec_findings:
        sev_counts[s.severity] += 1

    crit_count = sev_counts.get("CRITICAL", 0)
    high_count = sev_counts.get("HIGH", 0)
    ci_passed = (
        crit_count <= active_thresholds.max_critical
        and high_count <= active_thresholds.max_high
        and len(sec_findings) <= active_thresholds.max_secrets
    )

    return AuditReport(
        target_path=str(repo_dir),
        workflows_scanned=workflows_count,
        files_scanned=files_scanned,
        workflow_findings_count=len(wf_findings),
        secret_findings_count=len(sec_findings),
        suppressed_secret_candidates=suppressed_count,
        severity_counts=dict(sev_counts),
        ci_passed=ci_passed,
        thresholds=active_thresholds,
        workflow_findings=wf_findings,
        secret_findings=sec_findings,
        patches=patches,
    )
