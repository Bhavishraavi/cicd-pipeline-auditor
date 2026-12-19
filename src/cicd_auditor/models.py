"""Pydantic v2 models for GitHub Actions auditing, secret scanning, auto-patching, and SARIF."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

SeverityType = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]


class WorkflowFinding(BaseModel):
    """Security finding identified in a GitHub Actions workflow file."""

    rule_id: str
    title: str
    severity: SeverityType
    cwe: str
    file_path: str
    line_number: int = 1
    job_name: str = ""
    step_name: str = ""
    evidence: str
    description: str
    remediation: str


class SecretFinding(BaseModel):
    """Secret or high-entropy credential detected in repository files."""

    rule_id: str
    secret_type: str
    severity: SeverityType
    file_path: str
    line_number: int
    entropy: float
    redacted_preview: str
    rationale: str


class WorkflowPatch(BaseModel):
    """Concrete YAML remediation diff generated for a vulnerable workflow."""

    patch_id: str
    file_path: str
    rules_addressed: list[str] = Field(default_factory=list)
    before_yaml: str
    after_yaml: str
    summary_changes: list[str] = Field(default_factory=list)


class PatchVerificationReport(BaseModel):
    """Before-vs-after audit proving remediation reduces critical/high workflow findings."""

    target_path: str
    before_workflow_findings: int
    after_workflow_findings: int
    before_critical_high: int
    after_critical_high: int
    eliminated_findings: int
    patches: list[WorkflowPatch] = Field(default_factory=list)
    remaining_findings: list[WorkflowFinding] = Field(default_factory=list)


class GateThresholds(BaseModel):
    """CI/CD release gate thresholds."""

    max_critical: int = 0
    max_high: int = 0
    max_secrets: int = 0


class AuditReport(BaseModel):
    """Unified CI/CD workflow + secret audit report."""

    target_path: str
    workflows_scanned: int
    files_scanned: int
    workflow_findings_count: int
    secret_findings_count: int
    suppressed_secret_candidates: int
    severity_counts: dict[str, int] = Field(default_factory=dict)
    ci_passed: bool
    thresholds: GateThresholds
    workflow_findings: list[WorkflowFinding] = Field(default_factory=list)
    secret_findings: list[SecretFinding] = Field(default_factory=list)
    patches: list[WorkflowPatch] = Field(default_factory=list)
