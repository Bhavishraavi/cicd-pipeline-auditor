"""Tests for live workflow auto-patch verification and SARIF v2.1.0 output."""

from __future__ import annotations

from pathlib import Path

from cicd_auditor.patcher import verify_workflow_patches_in_repo
from cicd_auditor.sarif import export_sarif_v210
from cicd_auditor.scanner import run_repo_audit

DATASETS_DIR = Path(__file__).resolve().parents[1] / "datasets"


def test_auto_patch_eliminates_critical_and_high_workflow_findings() -> None:
    ver = verify_workflow_patches_in_repo(DATASETS_DIR / "vulnerable_repo")
    assert ver.before_critical_high >= 8
    assert ver.after_critical_high == 0
    assert ver.eliminated_findings >= 8
    assert len(ver.patches) == 2


def test_sarif_and_hardened_repo_gate() -> None:
    vuln_report = run_repo_audit(DATASETS_DIR / "vulnerable_repo")
    assert vuln_report.ci_passed is False

    sarif = export_sarif_v210(vuln_report)
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == vuln_report.workflow_findings_count + vuln_report.secret_findings_count
    assert all(r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1 for r in results)

    hardened_report = run_repo_audit(DATASETS_DIR / "hardened_repo")
    assert hardened_report.ci_passed is True
    assert hardened_report.workflow_findings_count == 0
    assert hardened_report.secret_findings_count == 0
