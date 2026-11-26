"""Detection-as-code helpers: load, lint, convert and evaluate Sigma rules."""
from __future__ import annotations

import re
import uuid
from pathlib import Path

import yaml
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.splunk import splunk_windows_pipeline

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
EXPECTED_DIR = ROOT / "tests" / "expected"
SAMPLES_DIR = ROOT / "tests" / "samples"
BUILD_DIR = ROOT / "build" / "splunk"
DOCS_FILE = ROOT / "docs" / "RULES.md"

REQUIRED_FIELDS = ["title", "id", "status", "description", "author", "date",
                   "tags", "logsource", "detection", "falsepositives", "level"]
LEVELS = {"informational", "low", "medium", "high", "critical"}
FILENAME_RE = re.compile(r"^[a-z0-9]+(_[a-z0-9]+)+\.yml$")


def rule_files() -> list[Path]:
    return sorted(RULES_DIR.rglob("*.yml"))


def load_raw(path: Path) -> dict:
    with path.open(encoding="utf-8") as f:
        return yaml.safe_load(f)


def lint(path: Path) -> list[str]:
    """Return a list of style problems for one rule file (empty list = OK)."""
    problems = []
    raw = load_raw(path)
    if not FILENAME_RE.match(path.name):
        problems.append("file name must be lower_snake_case.yml")
    for field in REQUIRED_FIELDS:
        if field not in raw:
            problems.append(f"missing field: {field}")
    try:
        uuid.UUID(str(raw.get("id")))
    except ValueError:
        problems.append("id is not a UUID")
    if raw.get("level") not in LEVELS:
        problems.append(f"level must be one of {sorted(LEVELS)}")
    tags = raw.get("tags") or []
    if not any(re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t) for t in tags):
        problems.append("needs at least one MITRE ATT&CK technique tag (attack.tXXXX)")
    if "condition" not in (raw.get("detection") or {}):
        problems.append("detection has no condition")
    return problems


def to_splunk(path: Path) -> str:
    """Convert one Sigma rule to a Splunk SPL query (Windows field mapping)."""
    collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
    backend = SplunkBackend(processing_pipeline=splunk_windows_pipeline())
    queries = backend.convert(collection)
    return "\n".join(queries).strip() + "\n"


# ---------------------------------------------------------------------------
# Minimal evaluator for the Sigma subset used in this repository.
# It lets us unit-test rules against sample events without a SIEM.
# Supported: field|endswith / startswith / contains (+ |all), exact match,
# list values (OR), conditions with and / or / not / parentheses,
# "1 of prefix*" and "all of prefix*".
# ---------------------------------------------------------------------------

def _match_value(event_value, modifiers: list[str], expected) -> bool:
    if event_value is None:
        return False
    ev = str(event_value).lower()
    values = expected if isinstance(expected, list) else [expected]
    values = [str(v).lower() for v in values]

    def one(v: str) -> bool:
        if "contains" in modifiers:
            return v in ev
        if "endswith" in modifiers:
            return ev.endswith(v)
        if "startswith" in modifiers:
            return ev.startswith(v)
        return ev == v

    return all(map(one, values)) if "all" in modifiers else any(map(one, values))


def _match_selection(event: dict, selection) -> bool:
    if isinstance(selection, list):  # list of maps = OR
        return any(_match_selection(event, s) for s in selection)
    for key, expected in selection.items():
        field, *modifiers = key.split("|")
        if not _match_value(event.get(field), modifiers, expected):
            return False
    return True


def _condition_to_python(condition: str, names: list[str]) -> str:
    def expand(match: re.Match) -> str:
        quantifier, pattern = match.group(1), match.group(2)
        regex = re.compile("^" + re.escape(pattern).replace(r"\*", ".*") + "$")
        selected = [n for n in names if regex.match(n)]
        if not selected:
            raise ValueError(f"no selection matches {pattern!r}")
        joiner = " and " if quantifier == "all" else " or "
        return "(" + joiner.join(selected) + ")"

    expr = re.sub(r"\b(1|all) of ([A-Za-z0-9_*]+)", expand, condition)
    allowed = set(names) | {"and", "or", "not"}
    for token in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", expr):
        if token not in allowed:
            raise ValueError(f"unsupported token in condition: {token}")
    return expr


def matches(path: Path, event: dict) -> bool:
    """Return True if the event would trigger the rule."""
    detection = dict(load_raw(path)["detection"])
    condition = detection.pop("condition")
    results = {name: _match_selection(event, sel) for name, sel in detection.items()}
    expr = _condition_to_python(condition, list(results))
    return bool(eval(expr, {"__builtins__": {}}, results))  # tokens checked above


def load_samples(path: Path) -> dict:
    sample_file = SAMPLES_DIR / path.name
    if not sample_file.exists():
        return {}
    return load_raw(sample_file)
