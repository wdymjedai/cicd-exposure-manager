"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .report import render_html, render_json, render_sarif
from .scanner import SEVERITIES, scan_directory


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="exposure-manager",
        description="Scan a local repository for common CI/CD configuration exposures.",
    )
    parser.add_argument("target", nargs="?", type=Path, default=Path.cwd(), help="repository directory (default: current directory)")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="report path (default: exposure-report.<format>)",
    )
    parser.add_argument(
        "--format",
        choices=("html", "json", "sarif"),
        default="html",
        help="report format",
    )
    parser.add_argument(
        "--fail-on",
        choices=("none",) + SEVERITIES,
        default="high",
        help="exit with status 1 when findings at or above this severity exist (default: high)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        findings = scan_directory(args.target)
    except (NotADirectoryError, PermissionError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    output = args.output or Path(f"exposure-report.{args.format}")
    renderers = {
        "html": lambda: render_html(findings, str(args.target.resolve())),
        "json": lambda: render_json(findings),
        "sarif": lambda: render_sarif(findings),
    }
    report = renderers[args.format]()
    try:
        output.write_text(report + "\n", encoding="utf-8")
    except OSError as error:
        print(f"Error writing report to {output}: {error}", file=sys.stderr)
        return 2

    counts = {severity: sum(item.severity == severity for item in findings) for severity in SEVERITIES}
    print(f"Scanned {args.target.resolve()}")
    print(f"Findings: {len(findings)} (critical {counts['critical']}, high {counts['high']}, medium {counts['medium']}, low {counts['low']}, info {counts['info']})")
    print(f"Report: {output.resolve()}")

    if args.fail_on != "none":
        threshold = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(item.severity) <= threshold for item in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
