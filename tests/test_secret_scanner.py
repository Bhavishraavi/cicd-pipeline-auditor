"""Tests for token signature matching, Shannon entropy, and FP suppression."""

from __future__ import annotations

from pathlib import Path

from cicd_auditor.secret_scanner import (
    scan_repo_secrets,
    scan_text_for_secrets,
    shannon_entropy,
)

DATASETS_DIR = Path(__file__).resolve().parents[1] / "datasets"


def test_secret_scanner_detects_prefixes_and_suppresses_false_positives() -> None:
    # Construct synthetic test strings dynamically so raw test prefixes do not sit verbatim on disk.
    aws_tok = "AKIA" + "IOSFODNN7SYNTH99"
    gh_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5"
    stripe_tok = "sk_live_" + "9x8y7z6w5v4u3t2s1r0q"
    slack_tok = "xoxb-" + "111222333444-555666777888-aBcDeFgHiJkL"
    priv_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"

    sample_code = "\n".join(
        [
            f'AWS_KEY = "{aws_tok}"',
            f'GH_TOKEN = "{gh_tok}"',
            f'STRIPE = "{stripe_tok}"',
            f'SLACK = "{slack_tok}"',
            f'KEY_PEM = "{priv_hdr}"',
            'SAFE_UUID = "550e8400-e29b-41d4-a716-446655440000"',
            'API_KEY = "YOUR_API_KEY_PLACEHOLDER"',
            'SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"',
            'TOKEN = "${{ secrets.PROD_TOKEN }}"',
        ]
    )

    findings, suppressed = scan_text_for_secrets(sample_code, "sample.py")
    found_rules = {f.rule_id for f in findings}
    assert {"SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005"}.issubset(found_rules)
    assert suppressed >= 2
    # Ensure secrets are masked in redacted_preview
    for f in findings:
        assert aws_tok not in f.redacted_preview
        assert gh_tok not in f.redacted_preview


def test_vulnerable_repo_secret_scan_and_entropy() -> None:
    files_scanned, findings, suppressed = scan_repo_secrets(DATASETS_DIR / "vulnerable_repo")
    assert files_scanned >= 4
    assert len(findings) == 2
    assert suppressed >= 2
    assert all(f.entropy >= 3.4 for f in findings)
    assert shannon_entropy("aaaaaaaaaaaa") == 0.0
