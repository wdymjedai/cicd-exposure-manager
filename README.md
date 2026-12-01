# CI/CD Exposure Manager

A local-first, dependency-free scanner for common CI/CD and deployment configuration exposures. It checks GitHub Actions workflows, Dockerfiles, Docker Compose, Kubernetes manifests, Terraform, and environment/config files, then writes a self-contained HTML or JSON report.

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

The default report is `exposure-report.html`. Use `--format json` for the native JSON report or `--format sarif` for SARIF 2.1.0 output:

```powershell
exposure-manager . --format json --output exposure-report.json --fail-on high
exposure-manager . --format sarif --output exposure-report.sarif --fail-on high
```

The command exits with status `1` when findings at or above `--fail-on` are present. The default threshold is `high`; use `--fail-on none` to report without failing.
SARIF output includes rule metadata, severity, relative file paths, and line numbers so it can be consumed by GitHub code-scanning workflows. Credential values are not included.

## Use in GitHub Actions

The repository includes a composite action. Configure Python 3.10 or newer before running it:

```yaml
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
    with:
      python-version: "3.12"
  - id: exposure-scan
    uses: ./
    with:
      target: .
      fail-on: high
      format: html
  - if: always()
    uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
    with:
      name: exposure-report
      path: ${{ steps.exposure-scan.outputs.report-path }}
```

For workflows in another repository, reference this action by a reviewed release tag or full commit SHA rather than a moving branch. Choose `format: sarif` to generate SARIF for a code-scanning upload step. Upload reports with an artifact step using `if: always()` so they remain available when the scan fails the job.

## Checks included

| Area | Examples |
| --- | --- |
| GitHub Actions | Privileged `pull_request_target` workflows checking out pull request code, broad `write-all` permissions, refs not pinned to commit SHAs, and direct interpolation of secrets or untrusted pull request values into shell commands |
| Dockerfiles | Untagged or `latest` base images, missing non-root `USER` instructions in the final build stage, and credential-like `ARG`/`ENV` values |
| Docker Compose | Privileged services, host network sharing, and Docker socket mounts |
| Kubernetes YAML and Helm templates | Privileged containers, host path mounts, root execution, privilege escalation, shared host namespaces, writable root filesystems, and unpinned container images |
| Terraform | Open ingress CIDRs, public S3 ACLs, and publicly accessible databases |
| Environment/config files | Common credential assignments, AWS access keys, GitHub token patterns, and private-key markers |

These are heuristic checks, not a substitute for a full security review. Confirm findings in context before changing configurations.

## Development

```powershell
python -m pytest
```

## License

MIT
