from pathlib import Path

import iac_auditor


def test_samples_detect_all_six_misconfigurations():
    report = iac_auditor.scan_path(Path("samples"))
    assert report["files_scanned"] == 2
    assert report["total_findings"] == 6
    assert report["critical_count"] == 2


def test_clean_manifest_passes_with_zero_findings(tmp_path: Path):
    clean_tf = tmp_path / "secure.tf"
    clean_tf.write_text('resource "aws_s3_bucket" "ok" {\n  acl = "private"\n}\n')
    report = iac_auditor.scan_path(clean_tf)
    assert report["total_findings"] == 0
