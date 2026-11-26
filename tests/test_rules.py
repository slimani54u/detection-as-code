"""Quality gates run on every push: lint, conversion, non-regression, behaviour."""
import pytest

from dac.core import (EXPECTED_DIR, load_raw, load_samples, lint, matches,
                      rule_files, to_splunk)

RULES = rule_files()
IDS = [p.stem for p in RULES]


def test_rules_exist():
    assert RULES, "no rule found under rules/"


def test_ids_are_unique():
    ids = [load_raw(p)["id"] for p in RULES]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("path", RULES, ids=IDS)
def test_lint(path):
    assert lint(path) == []


@pytest.mark.parametrize("path", RULES, ids=IDS)
def test_converts_to_splunk(path):
    assert to_splunk(path).strip()


@pytest.mark.parametrize("path", RULES, ids=IDS)
def test_splunk_output_did_not_change(path):
    """Non-regression: the generated SPL must match the reviewed expected output.
    If a change is intended, run `python -m dac golden` and review the diff."""
    expected = EXPECTED_DIR / f"{path.stem}.spl"
    assert expected.exists(), f"missing {expected.name}: run python -m dac golden"
    assert to_splunk(path) == expected.read_text(encoding="utf-8")


@pytest.mark.parametrize("path", RULES, ids=IDS)
def test_has_samples(path):
    samples = load_samples(path)
    assert samples.get("match"), "add at least one event that must trigger the rule"
    assert samples.get("no_match"), "add at least one event that must not trigger the rule"


@pytest.mark.parametrize("path", RULES, ids=IDS)
def test_true_positives(path):
    for event in load_samples(path).get("match", []):
        assert matches(path, event), f"should trigger on {event}"


@pytest.mark.parametrize("path", RULES, ids=IDS)
def test_no_false_positives_on_benign_samples(path):
    for event in load_samples(path).get("no_match", []):
        assert not matches(path, event), f"should not trigger on {event}"
