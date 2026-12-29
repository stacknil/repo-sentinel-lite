from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from itertools import combinations
from pathlib import Path

from . import __version__
from .scanner import (
    CONFIG_FILENAME,
    DEFAULT_BASELINE_FILENAME,
    apply_baseline,
    audit_baseline,
    format_baseline,
    format_baseline_audit,
    format_report,
    format_sarif_report,
    format_text_report,
    has_findings,
    has_findings_at_or_above_severity,
    load_baseline,
    prune_baseline,
    scan_repository,
    update_baseline,
    write_baseline,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="repo-sentinel",
        description=(
            "Scan repositories for common suspicious files and "
            "secrets-like strings."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a repository and emit a deterministic report.",
    )
    scan_parser.add_argument(
        "--format",
        choices=("json", "sarif", "text"),
        default="json",
        help="Output format. Defaults to json.",
    )
    scan_parser.add_argument(
        "--baseline",
        type=Path,
        help=(
            "Path to a baseline JSON file whose known findings should be "
            "suppressed. Defaults to .reposentinel-baseline.json in the "
            "scanned repository when present."
        ),
    )
    scan_parser.add_argument(
        "--no-default-baseline",
        action="store_true",
        help=(
            "Do not auto-apply .reposentinel-baseline.json from the scanned "
            "repository. Explicit --baseline still applies."
        ),
    )
    scan_parser.add_argument(
        "--write-baseline",
        type=Path,
        help="Path to write the current findings as a baseline JSON file.",
    )
    scan_parser.add_argument(
        "--prune-baseline",
        type=Path,
        help=(
            "Write a pruned copy of --baseline containing only entries that "
            "still match current findings."
        ),
    )
    scan_parser.add_argument(
        "--update-baseline",
        type=Path,
        help=(
            "Write a refreshed canonical baseline for the current findings "
            "state."
        ),
    )
    scan_parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Return exit code 1 when unsuppressed findings remain.",
    )
    scan_parser.add_argument(
        "--fail-on-severity",
        choices=("error", "warning"),
        help=(
            "Return exit code 1 when unsuppressed findings remain at or above "
            "the given severity."
        ),
    )
    scan_parser.add_argument(
        "--output",
        type=Path,
        help="Write the selected output format to a file instead of stdout.",
    )
    scan_parser.add_argument(
        "--reveal-secrets",
        action="store_true",
        help="Show full high-entropy tokens in output. Defaults to redacted.",
    )
    scan_parser.add_argument(
        "--changed-files",
        action="store_true",
        help=(
            "Scan only the changed file paths listed after the repository path. "
            "Repository-level required-file checks still run."
        ),
    )
    scan_parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Repository path to scan. Defaults to the current directory.",
    )
    scan_parser.add_argument(
        "changed_paths",
        nargs="*",
        help="Changed file paths relative to path. Used only with --changed-files.",
    )
    scan_parser.set_defaults(handler=_run_scan)

    baseline_parser = subparsers.add_parser(
        "baseline",
        help="Inspect and maintain repo-sentinel baseline files.",
    )
    baseline_subparsers = baseline_parser.add_subparsers(
        dest="baseline_command", required=True
    )
    audit_parser = baseline_subparsers.add_parser(
        "audit",
        help=(
            "Classify baseline entries as active, rule_changed, relocated, "
            "changed, stale, ambiguous, or unmatched."
        ),
    )
    audit_parser.add_argument(
        "--format",
        choices=("json", "text"),
        default="text",
        help="Output format. Defaults to text.",
    )
    audit_parser.add_argument(
        "--baseline",
        type=Path,
        help=(
            "Path to the baseline JSON file. Defaults to "
            ".reposentinel-baseline.json in the scanned repository."
        ),
    )
    audit_parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Repository path to audit. Defaults to the current directory.",
    )
    audit_parser.set_defaults(handler=_run_baseline_audit)

    return parser


def _resolve_default_baseline_path(target: Path) -> Path | None:
    baseline_path = target / DEFAULT_BASELINE_FILENAME
    if baseline_path.is_file():
        return baseline_path
    return None


def _reserved_windows_destination(path: Path) -> bool:
    if os.name != "nt":
        return False
    if hasattr(os.path, "isreserved"):
        return os.path.isreserved(path)
    # On Python 3.11 and 3.12, is_reserved() only checks the final device name.
    for part in path.parts:
        if part in (path.anchor, ".."):
            continue
        if part.endswith((" ", ".")) or Path(part).is_reserved():
            return True
        if any(char in '<>:"|?*' or ord(char) < 32 for char in part):
            return True
    return False


def _validate_destinations(args: argparse.Namespace) -> None:
    outputs = {
        "--output": args.output,
        "--write-baseline": args.write_baseline,
        "--prune-baseline": args.prune_baseline,
        "--update-baseline": args.update_baseline,
    }
    pairs = list(combinations(outputs.items(), 2))
    config = Path(args.path) / CONFIG_FILENAME
    for flag, path in outputs.items():
        if path is None:
            continue
        if _reserved_windows_destination(path):
            raise ValueError(f"{flag} uses a reserved Windows path")
        pairs.append(((flag, path), (CONFIG_FILENAME, config)))
    # Baseline maintenance can be in-place, but a report is not a baseline.
    default = Path(args.path) / DEFAULT_BASELINE_FILENAME
    pairs.append((("--output", args.output), ("default baseline", default)))
    pairs.append((("--output", args.output), ("input baseline", args.baseline)))
    for (left, a), (right, b) in pairs:
        if a is None or b is None:
            continue
        try:
            same = a.samefile(b)
        except FileNotFoundError:
            same = a.resolve() == b.resolve()
        if same:
            raise FileExistsError(f"{left} and {right} must use different files")


def _run_scan(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        print(f"Path not found: {target}", file=sys.stderr)
        return 2
    if not target.is_dir():
        print(f"Path is not a directory: {target}", file=sys.stderr)
        return 2

    baseline_report: dict[str, object] | None = None
    baseline_path = args.baseline
    if baseline_path is None and not args.no_default_baseline:
        baseline_path = _resolve_default_baseline_path(target)
    if args.prune_baseline is not None and args.baseline is None:
        print("--prune-baseline requires --baseline", file=sys.stderr)
        return 2
    if args.changed_paths and not args.changed_files:
        print("changed file paths require --changed-files", file=sys.stderr)
        return 2

    try:
        _validate_destinations(args)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Invalid scan destinations: {exc}", file=sys.stderr)
        return 2

    if baseline_path is not None:
        try:
            baseline_report = load_baseline(baseline_path)
        except FileNotFoundError:
            print(f"Baseline not found: {baseline_path}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"Failed to read baseline {baseline_path}: {exc}", file=sys.stderr)
            return 2
        except ValueError as exc:
            print(f"Invalid baseline {baseline_path}: {exc}", file=sys.stderr)
            return 2

    try:
        report = scan_repository(
            target,
            changed_paths=args.changed_paths if args.changed_files else None,
        )
    except ValueError as exc:
        print(f"Invalid config: {exc}", file=sys.stderr)
        return 2

    if args.write_baseline is not None:
        try:
            write_baseline(args.write_baseline, report)
            # Case aliases on some volumes become visible only after creation.
            _validate_destinations(args)
        except (OSError, RuntimeError) as exc:
            print(
                f"Failed to write baseline {args.write_baseline}: {exc}",
                file=sys.stderr,
            )
            return 2

    if args.prune_baseline is not None and baseline_report is not None:
        try:
            pruned_baseline = prune_baseline(report, baseline_report)
            args.prune_baseline.write_text(
                format_baseline(pruned_baseline), encoding="utf-8"
            )
            _validate_destinations(args)
        except (OSError, RuntimeError) as exc:
            print(
                f"Failed to write pruned baseline {args.prune_baseline}: {exc}",
                file=sys.stderr,
            )
            return 2

    if args.update_baseline is not None:
        try:
            refreshed_baseline = update_baseline(report, baseline_report)
            args.update_baseline.write_text(
                format_baseline(refreshed_baseline), encoding="utf-8"
            )
            _validate_destinations(args)
        except (OSError, RuntimeError) as exc:
            print(
                f"Failed to write updated baseline {args.update_baseline}: {exc}",
                file=sys.stderr,
            )
            return 2

    if baseline_report is not None:
        report = apply_baseline(report, baseline_report)

    formatter = {
        "json": format_report,
        "sarif": format_sarif_report,
        "text": format_text_report,
    }[args.format]
    rendered = formatter(report, reveal_secrets=args.reveal_secrets)
    if args.output is None:
        print(rendered, end="")
    else:
        try:
            args.output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"Failed to write output {args.output}: {exc}", file=sys.stderr)
            return 2
    if args.fail_on_findings and has_findings(report):
        return 1
    if (
        args.fail_on_severity is not None
        and has_findings_at_or_above_severity(report, args.fail_on_severity)
    ):
        return 1
    return 0


def _run_baseline_audit(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        print(f"Path not found: {target}", file=sys.stderr)
        return 2
    if not target.is_dir():
        print(f"Path is not a directory: {target}", file=sys.stderr)
        return 2

    baseline_path = args.baseline or _resolve_default_baseline_path(target)
    if baseline_path is None:
        print(
            f"Baseline not found: {target / DEFAULT_BASELINE_FILENAME}",
            file=sys.stderr,
        )
        return 2

    try:
        baseline_report = load_baseline(baseline_path)
    except FileNotFoundError:
        print(f"Baseline not found: {baseline_path}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Failed to read baseline {baseline_path}: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Invalid baseline {baseline_path}: {exc}", file=sys.stderr)
        return 2

    try:
        report = scan_repository(target)
    except ValueError as exc:
        print(f"Invalid config: {exc}", file=sys.stderr)
        return 2

    rendered = format_baseline_audit(
        audit_baseline(report, baseline_report),
        output_format=args.format,
    )
    print(rendered, end="")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
