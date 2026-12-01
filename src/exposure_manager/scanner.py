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
    ".tf",
    ".tfvars",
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
    r"""(?i)\b(?:api[_-]?(?:key|token)|client[_-]?secret|secret|token|password|access[_-]?key|private[_-]?key)\b"""
    r"""\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{8,})"""
)
AWS_ACCESS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
GITHUB_TOKEN = re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")
PRIVATE_KEY_MARKER = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
VARIABLE_VALUE = re.compile(r"^(?:\$|<|{{|\*|redacted)", re.IGNORECASE)
ACTION_USE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)", re.IGNORECASE)
UNTRUSTED_GITHUB_CONTEXT = re.compile(
    r"\$\{\{\s*(?:github\.head_ref|github\.event\."
    r"(?:issue|pull_request|comment|review|discussion)\."
    r"(?:title|body|head\.ref|head\.label)|github\.event\.head_commit\.message)"
    r"\s*\}\}",
    re.IGNORECASE,
)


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


def _workflow_findings(lines: list[str], relative: str) -> list[Finding]:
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

    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if re.match(r"^\s*permissions\s*:\s*write-all\s*(?:#.*)?$", line, re.IGNORECASE):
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
        action_match = ACTION_USE.match(line)
        if action_match:
            action = action_match.group(1)
            if "@" in action and not action.startswith(("./", "docker://")):
                ref = action.rsplit("@", 1)[1]
                if not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", ref):
                    findings.append(
                        Finding(
                            "GHA003",
                            "medium",
                            "GitHub Action is not pinned to a commit SHA",
                            "A movable tag or branch can change without notice, making the workflow's dependency less reproducible.",
                            relative,
                            number,
                            "Pin third-party actions to a full commit SHA and optionally keep the version in a comment.",
                        )
                    )
        if re.match(r"^\s*(?:-\s*)?run\s*:", line, re.IGNORECASE):
            run_indent = len(line) - len(line.lstrip())
            command_lines = [(number, line.split(":", 1)[1])]
            for next_number, next_line in enumerate(lines[number:], number + 1):
                if next_line.strip() and len(next_line) - len(next_line.lstrip()) <= run_indent:
                    break
                command_lines.append((next_number, next_line))
            for command_number, command in command_lines:
                if re.search(r"\$\{\{\s*secrets\.[^}]+\}\}", command):
                    findings.append(
                        Finding(
                            "GHA004",
                            "high",
                            "Secret is interpolated directly into a shell command",
                            "Direct expression interpolation can allow shell metacharacters in an expanded value to alter the command.",
                            relative,
                            command_number,
                            "Pass secrets through environment variables rather than interpolating them into shell source.",
                        )
                    )
                if UNTRUSTED_GITHUB_CONTEXT.search(command):
                    findings.append(
                        Finding(
                            "GHA005",
                            "high",
                            "Untrusted pull request data is interpolated into a shell command",
                            "Pull request titles, bodies, refs, and comments are user-controlled and can contain shell syntax.",
                            relative,
                            command_number,
                            "Pass the value through an environment variable and validate or safely quote it before use.",
                        )
                    )
    return findings


def _dockerfile_findings(lines: list[str], relative: str) -> list[Finding]:
    findings: list[Finding] = []
    from_indexes = [
        number
        for number, line in enumerate(lines)
        if re.match(r"\s*FROM\s+", line, re.IGNORECASE)
    ]
    final_stage_start = from_indexes[-1] if from_indexes else 0
    final_stage = lines[final_stage_start:]
    has_non_root_user = any(
        re.match(r"\s*USER\s+(?!0(?:\s|$)|root(?:\s|$))", line, re.IGNORECASE)
        for line in final_stage
    )
    for number, line in enumerate(lines, 1):
        match = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)", line, re.IGNORECASE)
        if match:
            image = match.group(1).lower()
            last_component = image.rsplit("/", 1)[-1]
            has_digest = "@" in last_component
            has_version_tag = ":" in last_component
            if not has_digest and (not has_version_tag or last_component.endswith(":latest")):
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
        if re.match(r"\s*(?:ARG|ENV)\s+", line, re.IGNORECASE) and re.search(
            r"(?i)\b(?:api[_-]?(?:key|token)|client[_-]?secret|secret|token|password|access[_-]?key|private[_-]?key)\b\s*=",
            line,
        ):
            findings.append(
                Finding(
                    "DOCKER003",
                    "high",
                    "Credential-like value is defined in a Docker build instruction",
                    "ARG and ENV values can be retained in image metadata or layers and should not carry durable secrets.",
                    relative,
                    number,
                    "Use a build secret mount for build-time credentials and inject runtime secrets through a secret manager.",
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
        (
            "K8S005",
            "high",
            r"(?i)\b(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b",
            "Pod shares a host namespace",
            "Sharing host networking or process namespaces weakens workload isolation.",
            "Disable host namespace sharing unless it is required and tightly controlled.",
        ),
        (
            "K8S006",
            "high",
            r"(?i)\breadOnlyRootFilesystem\s*:\s*false\b",
            "Container root filesystem is writable",
            "A writable root filesystem can make post-compromise changes more persistent.",
            "Set readOnlyRootFilesystem: true and mount only the required writable paths.",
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
    for number, line in enumerate(lines, 1):
        image_match = re.match(r"\s*image\s*:\s*([^\s#]+)", line, re.IGNORECASE)
        if image_match:
            image = image_match.group(1).lower().strip("\"'")
            last_component = image.rsplit("/", 1)[-1]
            if "@" not in last_component and (
                ":" not in last_component or last_component.endswith(":latest")
            ):
                findings.append(
                    Finding(
                        "K8S007",
                        "medium",
                        "Container image is not pinned to a specific version",
                        "An untagged or latest image can change between deployments.",
                        relative,
                        number,
                        "Use an explicit image version or digest and update it through a controlled process.",
                    )
                )
    return findings


def _compose_findings(lines: list[str], relative: str) -> list[Finding]:
    if not any(re.match(r"^services\s*:", line) for line in lines):
        return []
    checks = (
        (
            "COMPOSE001",
            "high",
            r"(?i)\bprivileged\s*:\s*true\b",
            "Compose service runs in privileged mode",
            "A privileged service can gain broad access to the host.",
            "Disable privileged mode and grant only the specific capabilities the service requires.",
        ),
        (
            "COMPOSE002",
            "high",
            r"(?i)\bnetwork_mode\s*:\s*host\b",
            "Compose service shares the host network",
            "Host networking removes network isolation between the service and host.",
            "Use a dedicated bridge network and publish only required ports.",
        ),
        (
            "COMPOSE003",
            "critical",
            r"/var/run/docker\.sock\s*:",
            "Compose service mounts the Docker socket",
            "Access to the Docker socket can allow control of the host's container runtime.",
            "Remove the socket mount or replace it with a narrowly scoped, isolated build service.",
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


def _terraform_findings(lines: list[str], relative: str) -> list[Finding]:
    checks = (
        (
            "TF002",
            "critical",
            r"""(?i)\bacl\s*=\s*["']public-read(?:-write)?["']""",
            "S3 bucket ACL grants public access",
            "The bucket ACL makes objects publicly readable or writable.",
            "Use a private ACL and enforce S3 Block Public Access unless public access is explicitly required.",
        ),
        (
            "TF003",
            "high",
            r"(?i)\bpublicly_accessible\s*=\s*true\b",
            "Database is publicly accessible",
            "The database is configured to accept connections from public networks.",
            "Disable public accessibility and use private networking with restricted security-group rules.",
        ),
    )
    findings: list[Finding] = []
    depth = 0
    ingress_depths: set[int] = set()
    for number, line in enumerate(lines, 1):
        active_line = line.split("#", 1)[0]
        ingress_block = re.search(r"\bingress\s*\{", active_line) is not None
        in_ingress = ingress_block or depth in ingress_depths
        if in_ingress and re.search(
            r"""(?i)\b(?:ipv6_)?cidr_blocks?\s*=.*(?:0\.0\.0\.0/0|::/0)""",
            active_line,
        ):
            findings.append(
                Finding(
                    "TF001",
                    "high",
                    "Ingress rule allows traffic from any address",
                    "The Terraform ingress CIDR includes the entire IPv4 or IPv6 address space.",
                    relative,
                    number,
                    "Restrict the ingress CIDR to trusted source ranges and only the ports the service requires.",
                )
            )
        for rule_id, severity, pattern, title, description, remediation in checks:
            if re.search(pattern, active_line):
                findings.append(
                    Finding(rule_id, severity, title, description, relative, number, remediation)
                )
        depth += active_line.count("{") - active_line.count("}")
        ingress_depths = {value for value in ingress_depths if value <= depth}
        if ingress_block and "{" in active_line:
            ingress_depths.add(depth)
    return findings


def _secret_findings(lines: list[str], relative: str) -> list[Finding]:
    findings: list[Finding] = []
    for number, line in enumerate(lines, 1):
        candidates = [
            match.group(1)
            for pattern in (SECRET_ASSIGNMENT, AWS_ACCESS_KEY, GITHUB_TOKEN)
            for match in pattern.finditer(line)
        ]
        contains_private_key = PRIVATE_KEY_MARKER.search(line) is not None
        if contains_private_key or (candidates and any(not _is_placeholder(value) for value in candidates)):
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
            if path.is_symlink():
                continue
            is_dockerfile = filename.lower() == "dockerfile" or filename.lower().startswith("dockerfile.")
            is_workflow = ".github" in path.relative_to(root).parts and "workflows" in path.relative_to(root).parts
            is_env_file = filename == ".env" or filename.startswith(".env.")
            is_terraform = path.suffix.lower() in {".tf", ".tfvars"}
            if not (is_dockerfile or is_workflow or is_env_file or is_terraform or path.suffix.lower() in SCANNED_SUFFIXES):
                continue
            try:
                content = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            relative = path.relative_to(root).as_posix()
            lines = content.splitlines()
            findings.extend(_secret_findings(lines, relative))
            if is_workflow:
                findings.extend(_workflow_findings(lines, relative))
            if is_dockerfile:
                findings.extend(_dockerfile_findings(lines, relative))
            if path.suffix.lower() in {".yaml", ".yml"}:
                findings.extend(_manifest_findings(lines, relative))
                findings.extend(_compose_findings(lines, relative))
            if path.suffix.lower() == ".tf":
                findings.extend(_terraform_findings(lines, relative))

    return sorted(
        findings,
        key=lambda finding: (
            SEVERITIES.index(finding.severity),
            finding.file,
            finding.line,
            finding.rule_id,
        ),
    )
