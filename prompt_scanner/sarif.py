"""SARIF 2.1.0 output so findings can be uploaded to code-scanning
dashboards (e.g. GitHub code scanning) or consumed by CI tooling.

Only rules that actually fired are declared in the driver metadata,
which keeps the report small and avoids advertising the full rule set
in every artifact.
"""

from __future__ import annotations

from . import __version__

# SARIF result levels: none | note | warning | error.
_LEVEL = {"low": "note", "medium": "warning", "high": "error"}


def to_sarif(results: dict[str, list[dict]]) -> dict:
    """Convert CLI results ({label: [finding dicts]}) to a SARIF log."""
    rules: dict[str, dict] = {}
    sarif_results: list[dict] = []

    for label, findings in results.items():
        # "<stdin>" is not a valid artifact URI; use a plain name.
        uri = "stdin" if label == "<stdin>" else label
        for finding in findings:
            rule_id = finding["rule"]
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": finding["message"]},
                    "defaultConfiguration": {"level": _LEVEL[finding["severity"]]},
                    "properties": {"severity": finding["severity"]},
                }
            sarif_results.append(
                {
                    "ruleId": rule_id,
                    "level": _LEVEL[finding["severity"]],
                    "message": {"text": finding["message"]},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {
                                    "startLine": finding["line"],
                                    "snippet": {"text": finding["excerpt"]},
                                },
                            }
                        }
                    ],
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "prompt-injection-scanner",
                        "version": __version__,
                        "informationUri": "https://github.com/gbolahan0x/prompt-injection-scanner",
                        "rules": [rules[rule_id] for rule_id in sorted(rules)],
                    }
                },
                "results": sarif_results,
            }
        ],
    }
