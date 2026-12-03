"""Command line: `pqc-inventory scan` and `pqc-inventory baseline`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .formats import to_cbom, to_json, to_markdown, to_sarif, to_text
from .scanner import DEFAULT_EXCLUDES, Finding, ScanResult, scan

DEFAULT_BASELINE = ".pqc-baseline.json"
FORMATS = ("text", "json", "cbom", "sarif", "md")


def load_baseline(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return set(json.loads(path.read_text()).get("fingerprints", []))


def new_findings(result: ScanResult, baseline: set[str]) -> list[Finding]:
    return [f for f in result.by_category("quantum-vulnerable") if f.fingerprint not in baseline]


def render(result: ScanResult, fmt: str, new: list[Finding] | None) -> str:
    if fmt == "json":
        return to_json(result)
    if fmt == "cbom":
        return json.dumps(to_cbom(result), indent=2)
    if fmt == "sarif":
        return json.dumps(to_sarif(result), indent=2)
    if fmt == "md":
        return to_markdown(result, new)
    return to_text(result)


def cmd_scan(args) -> int:
    root = Path(args.path)
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2
    excludes = DEFAULT_EXCLUDES - set(args.include_dir or []) | set(args.exclude_dir or [])
    result = scan(root, excludes, skip_tests=args.skip_tests)

    baseline_path = Path(args.baseline) if args.baseline else root / DEFAULT_BASELINE
    new = new_findings(result, load_baseline(baseline_path)) if args.fail_on == "new" else None

    if args.output_dir:
        out = Path(args.output_dir)
        out.mkdir(parents=True, exist_ok=True)
        names = {
            "json": "pqc-inventory.json",
            "cbom": "cbom.cdx.json",
            "sarif": "pqc-inventory.sarif",
            "md": "pqc-inventory.md",
        }
        for fmt, name in names.items():
            (out / name).write_text(render(result, fmt, new))
        print(to_text(result))
        print(f"Reports written to {out}/")
    else:
        text = render(result, args.format, new)
        if args.out:
            Path(args.out).write_text(text)
        else:
            print(text)

    if args.fail_on == "any" and result.by_category("quantum-vulnerable"):
        print("pqc-inventory: quantum-vulnerable cryptography found", file=sys.stderr)
        return 1
    if args.fail_on == "new" and new:
        print(
            f"pqc-inventory: {len(new)} new quantum-vulnerable finding(s) not in {baseline_path.name}:",
            file=sys.stderr,
        )
        for f in new[:20]:
            print(f"  {f.path}:{f.line}  {f.algorithm}  {f.snippet[:80]}", file=sys.stderr)
        return 1
    return 0


def cmd_baseline(args) -> int:
    root = Path(args.path)
    result = scan(root, skip_tests=args.skip_tests)
    fps = sorted({f.fingerprint for f in result.by_category("quantum-vulnerable")})
    out = Path(args.out) if args.out else root / DEFAULT_BASELINE
    out.write_text(
        json.dumps({"tool": "pqc-inventory", "version": __version__, "fingerprints": fps}, indent=2) + "\n"
    )
    print(f"Baseline of {len(fps)} known quantum-vulnerable findings written to {out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pqc-inventory",
        description="Find quantum-vulnerable cryptography and track post-quantum readiness.",
    )
    p.add_argument("--version", action="version", version=f"pqc-inventory {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="Scan a directory")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--format", choices=FORMATS, default="text")
    s.add_argument("--out", help="Write the report to this file")
    s.add_argument("--output-dir", help="Write all formats (JSON, CBOM, SARIF, Markdown) here")
    s.add_argument(
        "--fail-on",
        choices=("none", "any", "new"),
        default="none",
        help="Exit 1 on any quantum-vulnerable finding, or only on ones not in the baseline",
    )
    s.add_argument("--baseline", help=f"Baseline file (default: <path>/{DEFAULT_BASELINE})")
    s.add_argument("--exclude-dir", action="append", help="Extra directory name to skip")
    s.add_argument("--include-dir", action="append", help="Scan a directory skipped by default (e.g. vendor)")
    s.add_argument(
        "--skip-tests",
        action="store_true",
        help="Ignore test files and fixtures (test keys are usually not production risk)",
    )
    s.set_defaults(func=cmd_scan)

    b = sub.add_parser("baseline", help="Record current findings so CI only fails on new ones")
    b.add_argument("path", nargs="?", default=".")
    b.add_argument("--out")
    b.add_argument("--skip-tests", action="store_true")
    b.set_defaults(func=cmd_baseline)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
