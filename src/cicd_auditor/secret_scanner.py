"""Multi-layer secret detector with Shannon entropy scoring and FP suppression."""

from __future__ import annotations

from collections import Counter
import math
from pathlib import Path
import re

from cicd_auditor.models import SecretFinding, SeverityType

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache"}
TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".yml", ".yaml", ".json", ".toml",
    ".env", ".sh", ".ps1", ".tf", ".tfvars", ".cfg", ".ini", ".txt", ".md",
}

TOKEN_PATTERNS: tuple[tuple[str, str, SeverityType, re.Pattern[str]], ...] = (
    (
        "SEC-001",
        "AWS Access Key ID",
        "CRITICAL",
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
    ),
    (
        "SEC-002",
        "GitHub Personal Access Token",
        "CRITICAL",
        re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    (
        "SEC-003",
        "Stripe Live Secret Key",
        "CRITICAL",
        re.compile(r"\b(sk_live_[A-Za-z0-9]{16,})\b"),
    ),
    (
        "SEC-004",
        "Slack API Token",
        "HIGH",
        re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{12,})\b"),
    ),
    (
        "SEC-005",
        "Private Key Material",
        "CRITICAL",
        re.compile(r"(-----BEGIN (?:RSA|EC|OPENSSH|DSA|PGP) PRIVATE KEY-----)"),
    ),
)

GENERIC_ASSIGN_RE = re.compile(
    r"""(?i)\b[A-Za-z0-9_]*(?:api_?key|secret(?:_?key)?|auth_?token|access_?token|password|passwd|private_?key|token)\b\s*[:=]\s*["']([^"'\r\n]{16,})["']"""
)
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
PLACEHOLDER_MARKERS = (
    "example",
    "dummy",
    "placeholder",
    "your_",
    "changeme",
    "replace_me",
    "test_token",
    "fake_",
    "sample",
    "xxxx",
)


def shannon_entropy(value: str) -> float:
    """Compute base-2 Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return round(
        -sum((c / length) * math.log2(c / length) for c in counts.values()),
        3,
    )


def redact_secret(value: str) -> str:
    """Safely mask secret material while keeping leading/trailing context."""
    if value.startswith("-----BEGIN"):
        return value[:32] + "...[REDACTED]"
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}****{value[-4:]}"


def is_false_positive_candidate(candidate: str, full_line: str) -> bool:
    """Filter UUIDs, hex checksums, workflow expressions, and explicit placeholders."""
    lower_cand = candidate.lower()
    lower_line = full_line.lower()
    if "${{" in full_line or candidate.startswith("$"):
        return True
    if UUID_RE.match(candidate) or HEX_HASH_RE.match(candidate):
        return True
    if any(marker in lower_cand for marker in PLACEHOLDER_MARKERS):
        return True
    if "noqa" in lower_line or "example" in lower_line or "checksum" in lower_line or "sha256" in lower_line:
        if not any(pat.search(candidate) for _, _, _, pat in TOKEN_PATTERNS):
            return True
    if len(set(candidate)) <= 3:
        return True
    return False


def scan_text_for_secrets(
    content: str, file_path: str
) -> tuple[list[SecretFinding], int]:
    """Scan file text for token prefixes and high-entropy credential assignments."""
    findings: list[SecretFinding] = []
    suppressed = 0
    seen_spans: set[tuple[int, str]] = set()

    for line_no, line in enumerate(content.splitlines(), start=1):
        # 1. Known high-confidence secret prefix patterns
        for rule_id, sec_type, severity, pat in TOKEN_PATTERNS:
            for m in pat.finditer(line):
                val = m.group(1)
                if is_false_positive_candidate(val, line) and "example" in line.lower():
                    suppressed += 1
                    continue
                key = (line_no, val)
                if key in seen_spans:
                    continue
                seen_spans.add(key)
                ent = shannon_entropy(val)
                findings.append(
                    SecretFinding(
                        rule_id=rule_id,
                        secret_type=sec_type,
                        severity=severity,
                        file_path=file_path,
                        line_number=line_no,
                        entropy=ent,
                        redacted_preview=redact_secret(val),
                        rationale=f"Matched {sec_type} signature (entropy={ent} bits/char)",
                    )
                )

        # 2. Generic secret/token/password assignments gated by Shannon entropy
        for m in GENERIC_ASSIGN_RE.finditer(line):
            val = m.group(1)
            if (line_no, val) in seen_spans:
                continue
            if is_false_positive_candidate(val, line):
                suppressed += 1
                continue
            ent = shannon_entropy(val)
            if ent < 3.4:
                suppressed += 1
                continue
            seen_spans.add((line_no, val))
            findings.append(
                SecretFinding(
                    rule_id="SEC-006",
                    secret_type="High-Entropy Assigned Credential",
                    severity="HIGH",
                    file_path=file_path,
                    line_number=line_no,
                    entropy=ent,
                    redacted_preview=redact_secret(val),
                    rationale=f"Credential assignment with high Shannon entropy ({ent} >= 3.4 bits/char)",
                )
            )

    return findings, suppressed


def scan_repo_secrets(repo_dir: Path) -> tuple[int, list[SecretFinding], int]:
    """Walk repository source files and detect leaked secrets with FP suppression."""
    files_scanned = 0
    all_findings: list[SecretFinding] = []
    total_suppressed = 0

    for path in sorted(repo_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in TEXT_EXTENSIONS and not path.name.startswith(".env"):
            continue
        files_scanned += 1
        rel = str(path.relative_to(repo_dir)).replace("\\", "/")
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        f_list, sup = scan_text_for_secrets(text, rel)
        all_findings.extend(f_list)
        total_suppressed += sup

    return files_scanned, all_findings, total_suppressed
