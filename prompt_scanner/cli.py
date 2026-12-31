"""CLI: scan files or stdin for prompt-injection patterns.

Exit codes: 0 = no findings at/above --fail-on, 1 = findings at/above
threshold, 2 = usage/IO error.
"""

from __future__ import annotations

import argparse
import json
import sys

from .sarif import to_sarif
from .scanner import scan_text

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="prompt-scan",
        description="First-pass heuristic scan for prompt-injection patterns.",
    )
    parser.add_argument("files", nargs="*", help="Files to scan ('-' or none = stdin)")
    parser.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    parser.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "never"],
        default="medium",
        help="Minimum severity that makes the exit code 1 (default: medium)",
    )
    args = parser.parse_args(argv)

    targets = args.files or ["-"]
    results: dict[str, list[dict]] = {}
    worst = 0

    for target in targets:
        try:
            if target == "-":
                text = sys.stdin.read()
                label = "<stdin>"
            else:
                with open(target, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                label = target
        except OSError as exc:
            print(f"prompt-scan: cannot read {target}: {exc}", file=sys.stderr)
            return 2

        findings = scan_text(text)
        results[label] = [f.to_dict() for f in findings]
        for f in findings:
            worst = max(worst, _SEVERITY_RANK[f.severity])

    if args.format == "json":
        print(json.dumps(results, indent=2))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(results), indent=2))
    else:
        any_findings = False
        for label, findings in results.items():
            for f in findings:
                any_findings = True
                print(f"{label}:{f['line']}: [{f['severity']}] {f['rule']} {f['message']}")
                print(f"    {f['excerpt']}")
        if not any_findings:
            print("No findings. (Heuristic scan only; this does not prove the text is safe.)")

    if args.fail_on == "never":
        return 0
    return 1 if worst >= _SEVERITY_RANK[args.fail_on] else 0


if __name__ == "__main__":
    raise SystemExit(main())
