"""Run from the project root: PYTHONPATH=. python3 tests/test_consensus.py"""
from pathlib import Path

from app.concepts import load_concepts
from app.consensus import assess
from app.manifest import workload_resources
from app.models import Finding

TOOLS = {"checkov", "kubelinter"}
RES = "Deployment/default/web"
EVALUATED = {RES}
SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "vulnerable.yaml"


def finding(tool, rule_id, resource=RES):
    return Finding(tool=tool, rule_id=rule_id, resource=resource, severity="X", message="")


def sample_findings():
    return [
        finding("checkov", "CKV_K8S_16"),                    # privileged
        finding("kubelinter", "privileged-container"),       # privileged
        finding("checkov", "CKV_K8S_28"),                    # NET_RAW, checkov only
        finding("checkov", "CKV_K8S_31"),                    # seccomp, checkov only
        finding("checkov", "CKV_K8S_10"),                    # cpu request
        finding("kubelinter", "unset-cpu-requirements"),     # cpu request
        finding("checkov", "CKV2_K8S_6"),                    # unmapped
    ]


def test_statuses_and_score():
    findings = sample_findings()
    res = assess(findings, load_concepts(), TOOLS, EVALUATED)[RES]
    c = res["concepts"]
    assert c["no-privileged"]["status"] == "agree-fail"
    assert c["resource-limits"]["status"] == "agree-fail"
    assert c["drop-capabilities"]["status"] == "disagree"
    assert c["seccomp-profile"]["status"] == "single-tool-fail"
    assert c["no-host-network"]["status"] == "agree-pass"
    assert res["consensus_score"] is not None
    assert findings[0].concept == "no-privileged"
    assert findings[6].concept is None


def test_errored_tool_cannot_vote():
    res = assess(sample_findings(), load_concepts(), {"checkov"}, EVALUATED)[RES]
    assert res["consensus_score"] is None
    assert res["concepts"]["no-privileged"]["status"] == "single-tool-fail"


def test_unevaluated_resource_is_not_scored():
    # Checkov's derived Pod should not get "pass" credit from KubeLinter,
    # which never evaluated it.
    findings = sample_findings() + [finding("checkov", "CKV_K8S_16", resource="Pod/default/web.app-web")]
    result = assess(findings, load_concepts(), TOOLS, EVALUATED)
    assert "Pod/default/web.app-web" not in result
    assert RES in result


def test_workload_keys_from_sample():
    assert workload_resources(SAMPLE.read_bytes()) == {"Deployment/default/web"}


def test_non_workload_ignored():
    assert workload_resources(b"apiVersion: v1\nkind: Service\nmetadata:\n  name: s\n") == set()


def test_bad_yaml_returns_empty():
    assert workload_resources(b"kind: [unclosed") == set()

def test_pass_rate_and_counts():
    res = assess(sample_findings(), load_concepts(), TOOLS, EVALUATED)[RES]
    counts = res["counts"]
    assert counts["pass"] + counts["fail"] + counts["disagree"] == counts["total"]
    assert res["pass_rate"] == round(counts["pass"] / counts["total"], 2)
    assert counts["fail"] > 0

if __name__ == "__main__":
    test_statuses_and_score()
    test_pass_rate_and_counts()
    test_errored_tool_cannot_vote()
    test_unevaluated_resource_is_not_scored()
    test_workload_keys_from_sample()
    test_non_workload_ignored()
    test_bad_yaml_returns_empty()
    print("all tests passed")
