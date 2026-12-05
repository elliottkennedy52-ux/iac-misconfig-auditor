# iac-misconfig-auditor

Zero-dependency Python CLI policy-as-code auditor that scans **Terraform (`.tf`)** and **Kubernetes (`.yaml` / `.yml`)** Infrastructure-as-Code manifests for high-risk cloud security misconfigurations and enforces CI/CD quality gates.

## Security Rules Covered

| Rule ID | Platform | Severity | Check |
| :--- | :--- | :--- | :--- |
| `IAC-TF-001` | Terraform | CRITICAL | Public S3 bucket ACL (`public-read` / `public-read-write`) |
| `IAC-TF-002` | Terraform | HIGH | Unrestricted ingress (`0.0.0.0/0`) on security groups |
| `IAC-TF-003` | Terraform | HIGH | Unencrypted EBS/storage volume configuration (`encrypted = false`) |
| `IAC-K8S-001` | Kubernetes | CRITICAL | Privileged container execution (`privileged: true`) |
| `IAC-K8S-002` | Kubernetes | HIGH | Container configured to run as root (`runAsUser: 0`) |
| `IAC-K8S-003` | Kubernetes | MEDIUM | Mutable container image tag (`:latest`) |

## Quick Start
```bash
# Audit sample Terraform and Kubernetes manifests
python3 iac_auditor.py samples

# Enforce a CI/CD gate (exits non-zero on CRITICAL findings)
python3 iac_auditor.py samples --fail-on-critical

# Run unit tests and linter
python3 -m pytest -v
ruff check .
```
