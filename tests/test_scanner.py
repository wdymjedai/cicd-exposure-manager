import json
from pathlib import Path

from exposure_manager.cli import main
from exposure_manager.report import render_html, render_json, render_sarif
from exposure_manager.scanner import Finding, scan_directory


def test_scans_workflows_manifests_docker_and_secrets(tmp_path: Path) -> None:
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "build.yml").write_text(
        """name: build
on:
  pull_request_target:
jobs:
  build:
    permissions: write-all
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ secrets.DEPLOY_TOKEN }}"
""",
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text("FROM node:latest\n", encoding="utf-8")
    (tmp_path / "deployment.yaml").write_text(
        """apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      securityContext:
        privileged: true
""",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("API_TOKEN=example_token_value\n", encoding="utf-8")

    findings = scan_directory(tmp_path)
    rule_ids = {finding.rule_id for finding in findings}

    assert {"GHA001", "GHA002", "GHA003", "GHA004", "DOCKER001", "DOCKER002", "K8S001"} <= rule_ids
    assert "SECRET001" not in rule_ids


def test_secret_value_is_redacted_from_reports(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("API_TOKEN=supersecret_value_123\n", encoding="utf-8")

    findings = scan_directory(tmp_path)
    assert len(findings) == 1
    assert findings[0].rule_id == "SECRET001"
    assert "supersecret_value_123" not in render_json(findings)
    assert "supersecret_value_123" not in render_html(findings, str(tmp_path))


def test_ignores_build_artifacts_and_reports_clean_configs(tmp_path: Path) -> None:
    ignored = tmp_path / "node_modules"
    ignored.mkdir()
    (ignored / ".env").write_text("API_TOKEN=supersecret_value_123\n", encoding="utf-8")
    workflow = tmp_path / ".github" / "workflows"
    workflow.mkdir(parents=True)
    (workflow / "safe.yml").write_text(
        "permissions:\n  contents: read\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n",
        encoding="utf-8",
    )

    assert scan_directory(tmp_path) == []


def test_finds_untrusted_workflow_input_and_movable_action_refs(tmp_path: Path) -> None:
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "review.yml").write_text(
        """jobs:
  comment:
    steps:
      - uses: example/action@main
      - uses: example/pinned@0123456789abcdef0123456789abcdef01234567
      - run: |
          echo "${{ github.event.pull_request.title }}"
""",
        encoding="utf-8",
    )

    findings = scan_directory(tmp_path)
    assert [finding.rule_id for finding in findings] == ["GHA005", "GHA003"]
    assert findings[0].line == 7


def test_flags_dockerfile_secrets_in_final_stage_and_kubernetes_hardening(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        """FROM builder:1 AS build
USER nobody
FROM app@sha256:0123456789abcdef
ARG API_TOKEN=secret_example_value_123
""",
        encoding="utf-8",
    )
    (tmp_path / "pod.yaml").write_text(
        """apiVersion: v1
kind: Pod
spec:
  hostNetwork: true
  containers:
    - name: app
      image: nginx:latest
      securityContext:
        readOnlyRootFilesystem: false
""",
        encoding="utf-8",
    )

    findings = scan_directory(tmp_path)
    rule_ids = {finding.rule_id for finding in findings}
    assert {"DOCKER002", "DOCKER003", "K8S005", "K8S006", "K8S007"} <= rule_ids
    assert not any(finding.rule_id == "DOCKER001" for finding in findings)


def test_detects_private_key_marker_without_including_key_material(tmp_path: Path) -> None:
    private_key_text = "-----BEGIN PRIVATE KEY-----"
    (tmp_path / "config.yaml").write_text(
        f"apiVersion: v1\nkind: Secret\ndata:\n  key: {private_key_text}\n",
        encoding="utf-8",
    )

    findings = scan_directory(tmp_path)
    assert any(finding.rule_id == "SECRET001" for finding in findings)
    assert private_key_text not in render_json(findings)


def test_html_report_contains_dashboard_controls_and_safe_embedded_data(tmp_path: Path) -> None:
    finding = Finding(
        "TEST001",
        "high",
        "</script><script>alert(1)</script>",
        "Test finding",
        "config.yml",
        1,
        "Fix it",
    )
    report = render_html([finding], '<repo onmouseover="alert(1)">')

    assert 'id="finding-search"' in report
    assert 'data-filter="critical"' in report
    assert 'id="download-json"' in report
    assert 'id="visible-count"' in report
    assert "&lt;repo onmouseover=&quot;alert(1)&quot;&gt;" in report
    assert "</script><script>alert(1)</script>" not in report
    assert "\\u003c/script>" in report


def test_json_summary_includes_unique_files_rules_and_all_severities(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM node:latest\n", encoding="utf-8")
    (tmp_path / "Dockerfile.dev").write_text("FROM node:latest\n", encoding="utf-8")

    report = render_json(scan_directory(tmp_path))

    assert '"files": 2' in report
    assert '"rules": 2' in report
    assert '"by_severity"' in report
    assert '"critical": 0' in report


def test_sarif_report_has_locations_rules_and_redacts_secrets(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("API_TOKEN=supersecret_value_123\n", encoding="utf-8")
    findings = scan_directory(tmp_path)

    report = json.loads(render_sarif(findings))

    assert report["version"] == "2.1.0"
    run = report["runs"][0]
    assert run["tool"]["driver"]["name"] == "CI/CD Exposure Manager"
    assert run["tool"]["driver"]["rules"][0]["id"] == "SECRET001"
    assert run["results"][0]["ruleId"] == "SECRET001"
    assert run["results"][0]["level"] == "error"
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == ".env"
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    assert "supersecret_value_123" not in render_sarif(findings)


def test_cli_supports_sarif_output_and_default_extension(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    exit_code = main([str(tmp_path), "--format", "sarif", "--fail-on", "none"])

    assert exit_code == 0
    output = tmp_path / "exposure-report.sarif"
    assert output.is_file()
    assert json.loads(output.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_cli_writes_report_before_failing_on_threshold(tmp_path: Path, capsys) -> None:
    (tmp_path / ".env").write_text("API_TOKEN=supersecret_value_123\n", encoding="utf-8")
    report_path = tmp_path / "report.html"

    exit_code = main([str(tmp_path), "--output", str(report_path), "--fail-on", "high"])

    output = capsys.readouterr().out
    assert exit_code == 1
    assert report_path.is_file()
    assert "Findings: 1" in output
    assert "supersecret_value_123" not in report_path.read_text(encoding="utf-8")


def test_cli_reports_invalid_scan_target(capsys, tmp_path: Path) -> None:
    exit_code = main([str(tmp_path / "missing")])

    assert exit_code == 2
    assert "Scan target is not a directory" in capsys.readouterr().err


def test_scans_docker_compose_and_terraform_exposures(tmp_path: Path) -> None:
    (tmp_path / "compose.yaml").write_text(
        """services:
  app:
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
""",
        encoding="utf-8",
    )
    (tmp_path / "network.tf").write_text(
        """resource "aws_security_group" "app" {
  ingress {
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_s3_bucket_acl" "public" {
  acl = "public-read"
}
resource "aws_db_instance" "database" {
  publicly_accessible = true
}
""",
        encoding="utf-8",
    )

    findings = scan_directory(tmp_path)
    rule_ids = {finding.rule_id for finding in findings}

    assert {
        "COMPOSE001",
        "COMPOSE002",
        "COMPOSE003",
        "TF001",
        "TF002",
        "TF003",
    } <= rule_ids
    assert len([finding for finding in findings if finding.rule_id == "TF001"]) == 1
