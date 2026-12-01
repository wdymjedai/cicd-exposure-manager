"""Rule-based checks for common CI/CD configuration exposures."""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path


SEVERITIES = ("critical", "high", "medium", "low", "info")
IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".tox",
    "dist",
    "build",
}
SCANNED_SUFFIXES = {
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
    ".properties",
    ".env",
}
PLACEHOLDERS = {
    "changeme",
    "change-me",
    "example",
    "placeholder",
    "your-token",
    "your_token",
    "your-api-key",
    "your_api_key",
    "xxx",
}

SECRET_ASSIGNMENT = re.compile(
    r"""(?i)\b(?:api[_-]?(?:key|token)|secret|token|password|access[_-]?key)\b"""
    r"""\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{8,})"""
)
AWS_ACCESS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
GITHUB_TOKEN = re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")
VARIABLE_VALUE = re.compile(r"^(?:\$|<|{{|\*|redacted)", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    description: str
    file: str
    line: int
    remediation: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _is_placeholder(value: str) -> bool:
    normalized = value.strip("\"'`.,;: ").lower()
    return (
        normalized in PLACEHOLDERS
        or VARIABLE_VALUE.match(normalized) is not None
        or normalized.startswith(("example_", "test_", "dummy_"))
    )


def _workflow_findings(path: Path, lines: list[str], relative: str) -> list[Finding]:
    findings: list[Finding] = []
    content = "\n".join(lines)
    if "pull_request_target:" in content and re.search(r"uses:\s*actions/checkout@", content):
        line = next(
            (index for index, value in enumerate(lines, 1) if "pull_request_target:" in value),
            1,
        )
        findings.append(
            Finding(
                "GHA001",
                "critical",
                "Privileged pull request workflow checks out untrusted code",
                "A pull_request_target workflow combined with checkout can expose repository secrets to code from an external pull request.",
                relative,
                line,
                "Avoid checking out or executing pull request code in pull_request_target workflows. Use pull_request, or separate privileged steps from untrusted input.",
            )
        )

    in_permissions = False
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if re.match(r"permissions\s*:", stripped):
            in_permissions = True
            if re.search(r"permissions:\s*write-all", stripped):
                findings.append(
                    Finding(
                        "GHA002",
                        "high",
                        "Workflow grants write-all permissions",
                        "The workflow requests broad write permissions rather than the minimum permissions required.",
                        relative,
                        number,
                        "Set explicit, least-privilege permissions at workflow or job scope.",
                    )
                )
            continue
        if in_permissions:
            if stripped and not line.startswith((" ", "\t")):
                in_permissions = False
            elif re.search(r"\bwrite-all\b", stripped):
                findings.append(
                    Finding(
                        "GHA002",
                        "high",
                        "Workflow grants write-all permissions",
                        "The workflow requests broad write permissions rather than the minimum permissions required.",
                        relative,
                        number,
                        "Set explicit, least-privilege permissions at workflow or job scope.",
                    )
                )
        if re.search(r"\buses:\s*[^#\s]+@[vV]?\d+(?:\.\d+)?(?:\s|$)", line):
            findings.append(
                Finding(
                    "GHA003",
                    "medium",
                    "GitHub Action is not pinned to a commit SHA",
                    "A movable tag can change without notice, making the workflow's dependency less reproducible.",
                    relative,
                    number,
                    "Pin third-party actions to a full commit SHA and optionally keep the version in a comment.",
                )
            )
        if re.search(r"\$\{\{\s*secrets\.[^}]+\}\}", line) and re.search(r"\brun\s*:", line):
            findings.append(
                Finding(
                    "GHA004",
                    "high",
                    "Secret is interpolated directly into a shell command",
                    "Direct expression interpolation can allow untrusted input to alter the generated shell command.",
                    relative,
                    number,
                    "Pass secrets through environment variables and quote/validate untrusted inputs before using them in shell commands.",
                )
            )
    return findings


def _dockerfile_findings(lines: list[str], relative: str) -> list[Finding]:
    findings: list[Finding] = []
    has_non_root_user = any(
        re.match(r"\s*USER\s+(?!0(?:\s|$)|root(?:\s|$))", line, re.IGNORECASE)
        for line in lines
    )
    for number, line in enumerate(lines, 1):
        match = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)", line, re.IGNORECASE)
        if match:
            image = match.group(1).lower()
            last_component = image.rsplit("/", 1)[-1]
            if ":" not in last_component or last_component.endswith(":latest"):
                findings.append(
                    Finding(
                        "DOCKER001",
                        "medium",
                        "Base image is not pinned to a specific version",
                        "An untagged or latest image can change between builds and weaken reproducibility.",
                        relative,
                        number,
                        "Use an explicit immutable image version or digest and update it through a controlled process.",
                    )
                )
    if not has_non_root_user:
        findings.append(
            Finding(
                "DOCKER002",
                "medium",
                "Container may run as root",
                "No non-root USER instruction was found in this Dockerfile.",
                relative,
                1,
                "Create or select an unprivileged user and set it with a USER instruction after setup steps.",
            )
        )
    return findings


def _manifest_findings(lines: list[str], relative: str) -> list[Finding]:
    content = "\n".join(lines)
    if not re.search(r"(?m)^\s*(?:apiVersion|kind)\s*:", content):
        return []
    checks = (
        (
            "K8S001",
            "critical",
            r"(?i)\bprivileged\s*:\s*true\b",
            "Privileged container is enabled",
            "A privileged container can gain broad access to the host.",
            "Disable privileged mode and grant only the specific capabilities the workload needs.",
        ),
        (
            "K8S002",
            "high",
            r"(?i)\bhostPath\s*:",
            "Pod mounts a hostPath volume",
            "A hostPath mount can expose host files or sockets to a workload.",
            "Prefer a managed volume and restrict hostPath use with admission policies when it is unavoidable.",
        ),
        (
            "K8S003",
            "high",
            r"(?i)\brunAsNonRoot\s*:\s*false\b",
            "Workload explicitly allows root execution",
            "The pod security context disables the non-root execution safeguard.",
            "Set runAsNonRoot: true and configure an unprivileged runAsUser.",
        ),
        (
            "K8S004",
            "high",
            r"(?i)\ballowPrivilegeEscalation\s*:\s*true\b",
            "Privilege escalation is allowed",
            "The container may gain additional privileges while running.",
            "Set allowPrivilegeEscalation: false unless the workload has a documented requirement.",
        ),
    )
    findings: list[Finding] = []
    for rule_id, severity, pattern, title, description, remediation in checks:
        for number, line in enumerate(lines, 1):
            if re.search(pattern, line):
                findings.append(
                    Finding(
                        rule_id,
                        severity,
                        title,
                        description,
                        relative,
                        number,
                        remediation,
                    )
                )
    return findings


def _secret_findings(lines: list[str], relative: str) -> list[Finding]:
    findings: list[Finding] = []
    for number, line in enumerate(lines, 1):
        candidates = [
            match.group(1)
            for pattern in (SECRET_ASSIGNMENT, AWS_ACCESS_KEY, GITHUB_TOKEN)
            for match in pattern.finditer(line)
        ]
        if candidates and any(not _is_placeholder(value) for value in candidates):
            findings.append(
                Finding(
                    "SECRET001",
                    "critical",
                    "Possible hard-coded credential",
                    "A value resembling a credential is present. The detected value is intentionally omitted from this report.",
                    relative,
                    number,
                    "Remove the credential, rotate it if it was real, and load secrets from a protected secret manager or CI secret store.",
                )
            )
    return findings


def scan_directory(root: Path) -> list[Finding]:
    """Scan supported CI/CD and deployment files beneath a local directory."""
    root = root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Scan target is not a directory: {root}")

    findings: list[Finding] = []
    for current, directories, filenames in os.walk(root, followlinks=False):
        directories[:] = sorted(
            directory
            for directory in directories
            if directory not in IGNORED_DIRS and not (Path(current) / directory).is_symlink()
        )
        for filename in sorted(filenames):
            path = Path(current) / filename
            is_dockerfile = filename.lower() == "dockerfile" or filename.lower().startswith("dockerfile.")
            is_workflow = ".github" in path.relative_to(root).parts and "workflows" in path.relative_to(root).parts
            is_env_file = filename == ".env" or filename.startswith(".env.")
            if not (is_dockerfile or is_workflow or is_env_file or path.suffix.lower() in SCANNED_SUFFIXES):
                continue
            try:
                content = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            relative = path.relative_to(root).as_posix()
            lines = content.splitlines()
            findings.extend(_secret_findings(lines, relative))
            if is_workflow:
                findings.extend(_workflow_findings(path, lines, relative))
            if is_dockerfile:
                findings.extend(_dockerfile_findings(lines, relative))
            if path.suffix.lower() in {".yaml", ".yml"}:
                findings.extend(_manifest_findings(lines, relative))

    return sorted(
        findings,
        key=lambda finding: (
            SEVERITIES.index(finding.severity),
            finding.file,
            finding.line,
            finding.rule_id,
        ),
    )
