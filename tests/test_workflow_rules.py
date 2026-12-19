"""Tests for GitHub Actions security checks (GHA-001 through GHA-010) and zero-FP baseline."""

from __future__ import annotations

from pathlib import Path

from cicd_auditor.workflow_rules import audit_workflow_yaml, scan_workflows_in_repo

DATASETS_DIR = Path(__file__).resolve().parents[1] / "datasets"


def test_vulnerable_repo_triggers_all_ten_gha_rules() -> None:
    vuln_dir = DATASETS_DIR / "vulnerable_repo"
    count, findings = scan_workflows_in_repo(vuln_dir)
    assert count == 3

    rule_ids = {f.rule_id for f in findings}
    expected = {f"GHA-{i:03d}" for i in range(1, 11)}
    assert expected.issubset(rule_ids)

    # Hardened workflow inside vulnerable_repo must produce ZERO findings.
    hardened_findings = [f for f in findings if "hardened_ci.yml" in f.file_path]
    assert hardened_findings == []


def test_hardened_repo_and_missing_permissions_detection() -> None:
    hardened_dir = DATASETS_DIR / "hardened_repo"
    count, findings = scan_workflows_in_repo(hardened_dir)
    assert count == 1
    assert findings == []

    missing_perm_wf = """
name: Missing Permissions
on: pull_request
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - run: echo ok
"""
    res = audit_workflow_yaml(missing_perm_wf)
    assert [f.rule_id for f in res] == ["GHA-003"]
