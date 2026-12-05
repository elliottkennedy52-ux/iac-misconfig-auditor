#!/usr/bin/env python3
"""Zero-dependency Terraform & Kubernetes IaC Security Misconfiguration Auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

RULES = [
    {
        "id": "IAC-TF-001",
        "severity": "CRITICAL",
        "platform": "Terraform",
        "title": "Public S3 Bucket ACL Detected",
        "pattern": re.compile(r'acl\s*=\s*"public-read(-write)?"', re.IGNORECASE),
        "remediation": 'Set acl = "private" and attach aws_s3_bucket_public_access_block.',
    },
    {
        "id": "IAC-TF-002",
        "severity": "HIGH",
        "platform": "Terraform",
        "title": "Unrestricted Ingress (0.0.0.0/0) on Administrative Port",
        "pattern": re.compile(r'cidr_blocks\s*=\s*\[.*"0\.0\.0\.0/0".*\]', re.IGNORECASE),
        "remediation": "Restrict ingress CIDR blocks to corporate VPN/bastion ranges.",
    },
    {
        "id": "IAC-TF-003",
        "severity": "HIGH",
        "platform": "Terraform",
        "title": "Unencrypted Storage Volume Configuration",
        "pattern": re.compile(r"encrypted\s*=\s*false", re.IGNORECASE),
        "remediation": "Set encrypted = true with a customer-managed KMS key.",
    },
    {
        "id": "IAC-K8S-001",
        "severity": "CRITICAL",
        "platform": "Kubernetes",
        "title": "Privileged Container Execution Enabled",
        "pattern": re.compile(r"privileged\s*:\s*true", re.IGNORECASE),
        "remediation": "Set securityContext.privileged: false and drop unnecessary capabilities.",
    },
    {
        "id": "IAC-K8S-002",
        "severity": "HIGH",
        "platform": "Kubernetes",
        "title": "Container Configured to Run as Root (UID 0)",
        "pattern": re.compile(r"runAsUser\s*:\s*0\b", re.IGNORECASE),
        "remediation": "Set runAsNonRoot: true and specify a non-zero UID (e.g., 10001).",
    },
    {
        "id": "IAC-K8S-003",
        "severity": "MEDIUM",
        "platform": "Kubernetes",
        "title": "Mutable Container Image Tag (:latest)",
        "pattern": re.compile(r"image\s*:\s*[^\s]+:latest\b", re.IGNORECASE),
        "remediation": "Pin container images to immutable semantic versions or SHA256 digests.",
    },
]


def scan_file(filepath: Path) -> list[dict]:
    findings: list[dict] = []
    content = filepath.read_text(encoding="utf-8", errors="ignore")
    for line_no, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for rule in RULES:
            if rule["pattern"].search(stripped):
                findings.append(
                    {
                        "rule_id": rule["id"],
                        "severity": rule["severity"],
                        "platform": rule["platform"],
                        "title": rule["title"],
                        "file": str(filepath),
                        "line": line_no,
                        "evidence": stripped,
                        "remediation": rule["remediation"],
                    }
                )
    return findings


def scan_path(target: Path) -> dict:
    files = (
        [target]
        if target.is_file()
        else sorted(
            p for p in target.rglob("*") if p.suffix.lower() in {".tf", ".yaml", ".yml"}
        )
    )
    all_findings: list[dict] = []
    for f in files:
        all_findings.extend(scan_file(f))

    return {
        "target": str(target),
        "files_scanned": len(files),
        "total_findings": len(all_findings),
        "critical_count": sum(1 for x in all_findings if x["severity"] == "CRITICAL"),
        "high_count": sum(1 for x in all_findings if x["severity"] == "HIGH"),
        "findings": all_findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit Terraform (.tf) and Kubernetes (.yaml) files for cloud misconfigurations."
    )
    parser.add_argument(
        "target",
        nargs="?",
        default="samples",
        help="File or directory to scan (default: samples)",
    )
    parser.add_argument("-o", "--output", help="Optional path to save JSON report")
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Exit with code 1 if CRITICAL findings are detected (for CI/CD gates)",
    )
    args = parser.parse_args()

    report = scan_path(Path(args.target))
    rendered = json.dumps(report, indent=2)
    print(rendered)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")

    if args.fail_on_critical and report["critical_count"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
