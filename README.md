# CI/CD Exposure Manager

A local-first, dependency-free scanner for common CI/CD and deployment configuration exposures. It checks GitHub Actions workflows, Dockerfiles, Kubernetes YAML manifests, and environment files, then writes a self-contained HTML or JSON report.

The scanner only reads files under the directory you provide. It does not make network requests, execute repository code, or attempt to connect to external systems. Possible credential values are never copied into findings or reports.

The HTML report is an interactive dashboard with severity summary cards, text search, sortable findings, affected-file and rule counts, and a one-click JSON download. It works offline and has no external assets or runtime dependencies.

## Requirements

- Python 3.10+

## Run from a checkout

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
exposure-manager . --output exposure-report.html
```

Or, without installing the package:

```powershell
$env:PYTHONPATH = "src"
python -m exposure_manager.cli .
```

The default report is `exposure-report.html`. Use `--format json` for machine-readable output:

```powershell
exposure-manager . --format json --output exposure-report.json --fail-on high
```

The command exits with status `1` when findings at or above `--fail-on` are present. The default threshold is `high`; use `--fail-on none` to report without failing.

## Checks included

| Area | Examples |
| --- | --- |
| GitHub Actions | Privileged `pull_request_target` workflows checking out pull request code, broad `write-all` permissions, refs not pinned to commit SHAs, and direct interpolation of secrets or untrusted pull request values into shell commands |
| Dockerfiles | Untagged or `latest` base images, missing non-root `USER` instructions in the final build stage, and credential-like `ARG`/`ENV` values |
| Kubernetes YAML and Helm templates | Privileged containers, host path mounts, root execution, privilege escalation, shared host namespaces, writable root filesystems, and unpinned container images |
| Environment/config files | Common credential assignments, AWS access keys, GitHub token patterns, and private-key markers |

These are heuristic checks, not a substitute for a full security review. Confirm findings in context before changing configurations.

## Development

```powershell
python -m pytest
```

## License

MIT
