"""Run from the project root: PYTHONPATH=. python3 tests/test_export.py"""
from pathlib import Path

from app.breakage import analyze
from app.export import harden

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "vulnerable.yaml"


def workload(container_sc="", pod_sc="", extra=""):
    return f"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: w
spec:
  selector:
    matchLabels: {{app: w}}
  template:
    metadata:
      labels: {{app: w}}
    spec:
{pod_sc}      containers:
        - name: w
          image: nginx:1.25
{container_sc}{extra}""".encode()


def test_sample_gets_all_fixes():
    result = harden(SAMPLE.read_bytes())
    text = result["yaml"]
    for expected in [
        "runAsNonRoot: true", "runAsUser: 10001", "allowPrivilegeEscalation: false",
        "privileged: false", "readOnlyRootFilesystem: true", "- ALL",
        "emptyDir: {}", "mountPath: /tmp",
    ]:
        assert expected in text, expected
    assert result["changes"]


def test_output_clears_breakage_warnings():
    warnings = analyze(harden(SAMPLE.read_bytes())["yaml"].encode())["Deployment/default/web"]
    assert not [w for w in warnings if w["level"] == "warn"]


def test_idempotent():
    once = harden(SAMPLE.read_bytes())["yaml"].encode()
    assert harden(once)["changes"] == []


def test_comments_preserved():
    content = workload(extra="").replace(b"name: w\n", b"name: w  # keep this comment\n", 1)
    assert "# keep this comment" in harden(content)["yaml"]


def test_non_workload_untouched():
    content = b"apiVersion: v1\nkind: Service\nmetadata:\n  name: s\nspec:\n  ports:\n    - port: 80\n"
    result = harden(content)
    assert result["changes"] == []
    assert "kind: Service" in result["yaml"]


def test_root_uid_replaced():
    content = workload(container_sc="          securityContext:\n            runAsUser: 0\n")
    assert "runAsUser: 10001" in harden(content)["yaml"]


def test_pod_level_nonroot_respected():
    content = workload(pod_sc="      securityContext:\n        runAsNonRoot: true\n        runAsUser: 1000\n")
    changes = harden(content)["changes"]
    assert not any("runAsNonRoot" in c or "runAsUser" in c for c in changes)


if __name__ == "__main__":
    test_sample_gets_all_fixes()
    test_output_clears_breakage_warnings()
    test_idempotent()
    test_comments_preserved()
    test_non_workload_untouched()
    test_root_uid_replaced()
    test_pod_level_nonroot_respected()
    print("all export tests passed")
