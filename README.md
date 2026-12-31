# prompt-injection-scanner

A small, deterministic, dependency-free first-pass scanner for
prompt-injection patterns in untrusted text (documents, tool output,
retrieved web content, user uploads) before that text reaches an LLM.

Built AI-assisted as part of my AI red team / LLM security work.
It is a triage aid, **not a security boundary**: it flags well-known
phrasing and encoding tricks for human or classifier review. No
findings does not mean text is safe, and determined attackers will
phrase around any fixed rule set.

## What it checks

| Rule | Severity | Pattern |
|------|----------|---------|
| PI001 | high | "Ignore/disregard previous instructions" style override |
| PI002 | high | Attempts to reveal the system/hidden prompt |
| PI003 | medium | Fake role markers at line start (`system:`, `developer:`) |
| PI004 | medium | Persona/role reassignment ("you are now…", "act as…") |
| PI005 | high | Instructions to conceal behaviour from the user |
| PI006 | medium | Decode-then-execute (base64/rot13/hex payload delivery) |
| PI007 | medium | XML-style instruction tags (`<system>`, `<instruction>`) |
| PI008 | low | Urgency combined with override/bypass language |
| PI100 | medium | Hidden/format Unicode: zero-width chars, bidi overrides, other Cf characters |

## Usage

```bash
# Scan files (exit 1 if any finding is medium or above)
python3 -m prompt_scanner examples/suspicious.txt

# JSON output for pipelines
python3 -m prompt_scanner --format json examples/suspicious.txt

# SARIF 2.1.0 for code-scanning dashboards / CI upload
python3 -m prompt_scanner --format sarif --fail-on never examples/suspicious.txt > report.sarif

# Scan stdin, only fail on high severity
cat retrieved.txt | python3 -m prompt_scanner --fail-on high
```

Exit codes: `0` no findings at/above `--fail-on` (default `medium`),
`1` findings at/above threshold, `2` usage/IO error.

## Library use

```python
from prompt_scanner import scan_text

for finding in scan_text(untrusted_text):
    print(finding.rule, finding.severity, finding.line, finding.message)
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```


## Limitations

- English phrasing only, fixed heuristics, easy to evade with novel wording.
- Flags legitimate text that merely *discusses* prompt injection.
- Use it to prioritise review, alongside proper isolation of untrusted
  content, least-privilege tools, and output validation.

## License

MIT
