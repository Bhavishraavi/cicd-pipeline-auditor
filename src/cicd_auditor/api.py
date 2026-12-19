"""FastAPI server exposing CI/CD auditing, secret scanning, auto-patching, and SARIF."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from cicd_auditor.models import AuditReport, PatchVerificationReport
from cicd_auditor.patcher import patch_workflow_yaml, verify_workflow_patches_in_repo
from cicd_auditor.sarif import export_sarif_v210
from cicd_auditor.scanner import run_repo_audit
from cicd_auditor.workflow_rules import audit_workflow_yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]
STATIC_DIR = Path(__file__).resolve().parent / "static"


def _datasets_dir() -> Path:
    return Path(os.environ.get("CICD_DATASETS_DIR", str(PROJECT_ROOT / "datasets")))


class SandboxWorkflowRequest(BaseModel):
    """Inline GitHub Actions YAML input for live auditing and auto-patching."""

    yaml_content: str = Field(..., min_length=1)
    file_path: str = ".github/workflows/sandbox.yml"


def _resolve_target_repo(datasets_dir: Path, target: str) -> Path:
    candidate = (datasets_dir / target).resolve()
    if not candidate.exists() or not candidate.is_dir() or candidate.parent != datasets_dir.resolve():
        raise HTTPException(status_code=404, detail=f"Target fixture {target!r} not found")
    return candidate


def create_app(datasets_dir: Path | None = None) -> FastAPI:
    """Create the FastAPI application for CI/CD Pipeline Auditor."""
    d_dir = datasets_dir or _datasets_dir()

    app = FastAPI(
        title="CI/CD Pipeline Auditor — GitHub Actions & Secret Scanner",
        version="0.1.0",
        description="Audits GitHub Actions workflows for RCE/unpinned actions/OIDC flaws, detects leaked secrets with Shannon entropy, and verifies auto-patches.",
    )

    @app.get("/", response_class=HTMLResponse)
    def serve_dashboard() -> HTMLResponse:
        index_path = STATIC_DIR / "index.html"
        if not index_path.exists():
            raise HTTPException(status_code=404, detail="Dashboard UI not found")
        return HTMLResponse(index_path.read_text(encoding="utf-8"))

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "datasets_dir": str(d_dir)}

    @app.get("/api/targets")
    def list_targets() -> list[str]:
        if not d_dir.exists():
            return []
        return sorted(p.name for p in d_dir.iterdir() if p.is_dir())

    @app.get("/api/scan", response_model=AuditReport)
    def scan_target(target: str = Query("vulnerable_repo")) -> AuditReport:
        repo_path = _resolve_target_repo(d_dir, target)
        return run_repo_audit(repo_path)

    @app.post("/api/fix/verify", response_model=PatchVerificationReport)
    def verify_target_fixes(target: str = Query("vulnerable_repo")) -> PatchVerificationReport:
        repo_path = _resolve_target_repo(d_dir, target)
        return verify_workflow_patches_in_repo(repo_path)

    @app.get("/api/sarif")
    def get_sarif(target: str = Query("vulnerable_repo")) -> dict[str, Any]:
        repo_path = _resolve_target_repo(d_dir, target)
        report = run_repo_audit(repo_path)
        return export_sarif_v210(report)

    @app.post("/api/sandbox/audit")
    def sandbox_audit(req: SandboxWorkflowRequest) -> dict[str, Any]:
        before_findings = audit_workflow_yaml(req.yaml_content, file_path=req.file_path)
        patch = patch_workflow_yaml(req.yaml_content, file_path=req.file_path)
        after_findings = (
            audit_workflow_yaml(patch.after_yaml, file_path=req.file_path)
            if patch is not None
            else before_findings
        )
        return {
            "before_findings": [f.model_dump() for f in before_findings],
            "patch": patch.model_dump() if patch else None,
            "after_findings": [f.model_dump() for f in after_findings],
        }

    return app


app = create_app()
