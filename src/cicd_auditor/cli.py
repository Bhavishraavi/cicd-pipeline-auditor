"""CLI entry point for CI/CD workflow auditing, auto-fixing, SARIF export, and Web UI."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import uvicorn

from cicd_auditor.models import GateThresholds
from cicd_auditor.patcher import verify_workflow_patches_in_repo
from cicd_auditor.sarif import export_sarif_v210
from cicd_auditor.scanner import run_repo_audit


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cicd-audit",
        description="GitHub Actions CI/CD Security Auditor, Secret Scanner & Auto-Patcher",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a repository for workflow & secret risks")
    p_scan.add_argument("--repo", type=Path, default=Path("."))
    p_scan.add_argument("--max-critical", type=int, default=0)
    p_scan.add_argument("--max-high", type=int, default=0)
    p_scan.add_argument("--max-secrets", type=int, default=0)
    p_scan.add_argument("--json-out", type=Path, default=None)
    p_scan.add_argument("--sarif-out", type=Path, default=None)

    p_fix = sub.add_parser("fix", help="Generate workflow patches and verify finding reduction")
    p_fix.add_argument("--repo", type=Path, required=True)
    p_fix.add_argument("--out", type=Path, default=None)

    p_srv = sub.add_parser("serve", help="Run FastAPI server and interactive workbench UI")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8004)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        thresholds = GateThresholds(
            max_critical=args.max_critical,
            max_high=args.max_high,
            max_secrets=args.max_secrets,
        )
        report = run_repo_audit(args.repo, thresholds)
        print(
            f"Target={report.target_path} | Workflows={report.workflows_scanned} | "
            f"WorkflowFindings={report.workflow_findings_count} | Secrets={report.secret_findings_count} | "
            f"SuppressedFPs={report.suppressed_secret_candidates} | CI={'PASS' if report.ci_passed else 'FAIL'}"
        )
        for wf in report.workflow_findings:
            print(f"  [{wf.severity}] {wf.rule_id} {wf.file_path}:{wf.line_number} - {wf.title}")
        for sf in report.secret_findings:
            print(f"  [{sf.severity}] {sf.rule_id} {sf.file_path}:{sf.line_number} - {sf.secret_type} ({sf.redacted_preview})")

        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        if args.sarif_out:
            args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
            args.sarif_out.write_text(json.dumps(export_sarif_v210(report), indent=2), encoding="utf-8")
        return 0 if report.ci_passed else 2

    if args.command == "fix":
        ver = verify_workflow_patches_in_repo(args.repo)
        print(
            f"Patch Verification ({ver.target_path}): "
            f"Workflow Findings {ver.before_workflow_findings} -> {ver.after_workflow_findings} | "
            f"Critical/High {ver.before_critical_high} -> {ver.after_critical_high} | "
            f"Patches={len(ver.patches)}"
        )
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(ver.model_dump_json(indent=2), encoding="utf-8")
        return 0 if ver.after_critical_high == 0 else 2

    if args.command == "serve":
        uvicorn.run("cicd_auditor.api:app", host=args.host, port=args.port, reload=False)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
