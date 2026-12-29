"""Run from the project root: PYTHONPATH=. python3 tests/test_breakage.py"""
from pathlib import Path

from app.breakage import analyze

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "vulnerable.yaml"


def heuristics(result, key="Deployment/default/web"):
    return {w["heuristic"] for w in result[key]}


def deployment(container_extra="", pod_sc=""):
    return f"""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  selector:
    matchLabels: {{app: web}}
  template:
    metadata:
      labels: {{app: web}}
    spec:
{pod_sc}
      containers:
        - name: web
          image: nginx:1.25
{container_extra}
""".encode()


def test_sample_warns_on_both_fixes():
    h = heuristics(analyze(SAMPLE.read_bytes()))
    assert "rofs-no-scratch-mount" in h
    assert "nonroot-no-runasuser" in h


def test_hardened_manifest_has_no_warnings():
    content = deployment(
        container_extra="""          securityContext:
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            runAsUser: 10001""",
    )
    assert analyze(content)["Deployment/default/web"] == []


def test_scratch_emptydir_gives_info_not_warning():
    content = deployment(
        container_extra="""          volumeMounts:
            - name: tmp
              mountPath: /tmp
      volumes:
        - name: tmp
          emptyDir: {}""",
    )
    h = {w["heuristic"]: w["level"] for w in analyze(content)["Deployment/default/web"]}
    assert h.get("rofs-has-scratch") == "info"
    assert "rofs-no-scratch-mount" not in h


def test_readonly_mount_is_not_scratch():
    content = deployment(
        container_extra="""          volumeMounts:
            - name: tmp
              mountPath: /tmp
              readOnly: true""",
    )
    assert "rofs-no-scratch-mount" in heuristics(analyze(content))


def test_pod_level_nonroot_is_inherited():
    content = deployment(pod_sc="""      securityContext:
        runAsNonRoot: true
        runAsUser: 1000""")
    h = heuristics(analyze(content))
    assert not {x for x in h if x.startswith("nonroot")}


def test_runasuser_zero_warns():
    content = deployment(container_extra="""          securityContext:
            runAsUser: 0""")
    assert "nonroot-uid-zero" in heuristics(analyze(content))


def test_bad_yaml_returns_empty():
    assert analyze(b"kind: [unclosed") == {}


if __name__ == "__main__":
    test_sample_warns_on_both_fixes()
    test_hardened_manifest_has_no_warnings()
    test_scratch_emptydir_gives_info_not_warning()
    test_readonly_mount_is_not_scratch()
    test_pod_level_nonroot_is_inherited()
    test_runasuser_zero_warns()
    test_bad_yaml_returns_empty()
    print("all breakage tests passed")
