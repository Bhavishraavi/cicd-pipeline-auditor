"""Integration tests for FastAPI scan, auto-fix verification, sandbox, and SARIF endpoints."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from cicd_auditor.api import create_app

DATASETS_DIR = Path(__file__).resolve().parents[1] / "datasets"
client = TestClient(create_app(DATASETS_DIR))


def test_dashboard_targets_and_scan_endpoints() -> None:
    home = client.get("/")
    assert home.status_code == 200
    assert "CI/CD Pipeline Auditor" in home.text

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    targets = client.get("/api/targets").json()
    assert "vulnerable_repo" in targets
    assert "hardened_repo" in targets

    vuln = client.get("/api/scan", params={"target": "vulnerable_repo"}).json()
    assert vuln["ci_passed"] is False
    assert vuln["workflow_findings_count"] >= 10
    assert vuln["secret_findings_count"] == 2

    hard = client.get("/api/scan", params={"target": "hardened_repo"}).json()
    assert hard["ci_passed"] is True
    assert hard["workflow_findings_count"] == 0


def test_fix_verify_sandbox_and_sarif_endpoints() -> None:
    fix = client.post("/api/fix/verify", params={"target": "vulnerable_repo"})
    assert fix.status_code == 200
    f_data = fix.json()
    assert f_data["after_critical_high"] == 0
    assert f_data["eliminated_findings"] >= 8

    bad_wf = """
name: Demo
on: pull_request
jobs:
  run:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.pull_request.title }}"
"""
    sb = client.post("/api/sandbox/audit", json={"yaml_content": bad_wf})
    assert sb.status_code == 200
    s_data = sb.json()
    assert len(s_data["before_findings"]) >= 3
    assert len(s_data["after_findings"]) == 0

    sarif = client.get("/api/sarif", params={"target": "vulnerable_repo"})
    assert sarif.status_code == 200
    assert sarif.json()["version"] == "2.1.0"
