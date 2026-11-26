# Detection as Code with Sigma and Splunk

A small detection-engineering pipeline: detection rules are written once in [Sigma](https://sigmahq.io/), versioned in Git, tested automatically, then converted into Splunk searches. Every push runs the same quality gates in GitHub Actions.

I built it to practise what I see missing on the analyst side of a SOC: rules whose quality depends on who wrote them, and that nobody dares to change because nothing is tested.

## The pipeline

```
rules/*.yml (Sigma)
   │
   ├─ lint ............ required metadata, UUID, level, MITRE ATT&CK tag, file naming
   ├─ convert ......... pySigma + Splunk backend (Windows field mapping) → SPL
   ├─ non-regression .. generated SPL must equal the reviewed output in tests/expected/
   ├─ behaviour ....... each rule must fire on its "match" samples and stay silent on its "no_match" samples
   └─ build ........... build/splunk/*.spl (CI artifact) + docs/RULES.md (generated documentation)
```

## Rules

5 Windows `process_creation` rules, each mapped to MITRE ATT&CK. See [docs/RULES.md](docs/RULES.md), generated from the rules themselves.

## Usage

```bash
pip install -r requirements.txt
python -m dac lint      # style and metadata checks
python -m pytest -q     # 32 tests: conversion, non-regression, true/false positives
python -m dac build     # writes build/splunk/*.spl and docs/RULES.md
python -m dac golden    # accept an intended change in the SPL output, then review the git diff
```

## Adding a rule

1. Write `rules/<platform>/<category>/<name>.yml`.
2. Add `tests/samples/<name>.yml` with at least one `match` event and one `no_match` event.
3. Run `python -m dac golden` and review the generated SPL in `tests/expected/`.
4. Open a pull request: the CI must be green before merge.

## Limits

- The behaviour tests use a small local evaluator (`dac/core.py`) that supports only the Sigma subset used here (`contains`, `startswith`, `endswith`, `|all`, `and/or/not`, `1 of` / `all of`). It is not a replacement for testing against real logs in Splunk.
- Sample events are hand-written, not captured from production.
- Deployment to Splunk (saved searches through the REST API) is not implemented yet.
