"""SARIF v2.1.0 exporter for GitHub Actions workflow and secret findings."""

from __future__ import annotations

from cicd_auditor.models import AuditReport


def _sarif_level(severity: str) -> str:
    if severity in {"CRITICAL", "HIGH"}:
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"


def export_sarif_v210(report: AuditReport) -> dict[str, object]:
    """Build a valid SARIF v2.1.0 report with exact file paths and line numbers."""
    rules_map: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for wf in report.workflow_findings:
        if wf.rule_id not in rules_map:
            rules_map[wf.rule_id] = {
                "id": wf.rule_id,
                "name": wf.title,
                "shortDescription": {"text": wf.title},
                "fullDescription": {"text": wf.description},
                "properties": {"tags": ["security", "cicd", "github-actions", wf.cwe]},
            }
        results.append(
            {
                "ruleId": wf.rule_id,
                "level": _sarif_level(wf.severity),
                "message": {"text": f"{wf.title}: {wf.evidence} ({wf.remediation})"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": wf.file_path},
                            "region": {"startLine": max(1, wf.line_number)},
                        }
                    }
                ],
                "properties": {"cwe": wf.cwe, "severity": wf.severity, "job": wf.job_name},
            }
        )

    for sf in report.secret_findings:
        if sf.rule_id not in rules_map:
            rules_map[sf.rule_id] = {
                "id": sf.rule_id,
                "name": sf.secret_type,
                "shortDescription": {"text": f"Leaked {sf.secret_type}"},
                "fullDescription": {"text": sf.rationale},
                "properties": {"tags": ["security", "secrets", "CWE-798"]},
            }
        results.append(
            {
                "ruleId": sf.rule_id,
                "level": _sarif_level(sf.severity),
                "message": {
                    "text": f"Detected {sf.secret_type} ({sf.redacted_preview}, entropy={sf.entropy})"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": sf.file_path},
                            "region": {"startLine": max(1, sf.line_number)},
                        }
                    }
                ],
                "properties": {"entropy": sf.entropy, "severity": sf.severity},
            }
        )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cicd-pipeline-auditor",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/Bhavishraavi/cicd-pipeline-auditor",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
