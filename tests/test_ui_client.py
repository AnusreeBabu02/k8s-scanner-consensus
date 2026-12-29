"""Run from the project root: PYTHONPATH=.;ui python3 tests/test_ui_client.py"""
from client import (
    STATUS_LABELS,
    BackendError,
    breakage_rows,
    concept_rows,
    findings_rows,
    label_colors,
    post_manifest,
)


def sample_resource():
    return {
        "consensus_score": 0.5,
        "pass_rate": 0.5,
        "counts": {"pass": 1, "fail": 1, "disagree": 0, "total": 2},
        "concepts": {
            "no-privileged": {"status": "agree-fail", "flagged_by": ["checkov", "kubelinter"], "covered_by": ["checkov", "kubelinter"]},
            "seccomp-profile": {"status": "single-tool-pass", "flagged_by": [], "covered_by": ["checkov"]},
        },
    }


def test_concept_rows_are_sorted_and_labelled():
    rows = concept_rows(sample_resource())
    assert [r["concept"] for r in rows] == ["no-privileged", "seccomp-profile"]
    assert rows[0]["status"] == STATUS_LABELS["agree-fail"]
    assert rows[0]["flagged_by"] == "checkov, kubelinter"
    assert rows[1]["flagged_by"] == "-"


def test_every_status_has_a_color():
    colors = label_colors()
    assert set(colors.values()) and all(c.startswith("#") for c in colors.values())


def test_findings_rows_default_concept():
    rows = findings_rows([{"tool": "checkov", "rule_id": "X", "resource": "r", "message": "m", "concept": None}])
    assert rows[0]["concept"] == "-"


def test_breakage_rows_keep_level():
    rows = breakage_rows([{"container": "web", "level": "warn", "concept": "c", "heuristic": "h", "reason": "r"}])
    assert rows[0]["level"] == "warn"


def test_unreachable_backend_raises_backend_error():
    try:
        post_manifest("http://127.0.0.1:9", "/scan", "m.yaml", b"kind: Service\n")
    except BackendError as exc:
        assert "Could not reach" in str(exc)
    else:
        raise AssertionError("expected BackendError")


if __name__ == "__main__":
    test_concept_rows_are_sorted_and_labelled()
    test_every_status_has_a_color()
    test_findings_rows_default_concept()
    test_breakage_rows_keep_level()
    test_unreachable_backend_raises_backend_error()
    print("all UI client tests passed")
