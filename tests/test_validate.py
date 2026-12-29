"""Run from the project root: PYTHONPATH=. python3 tests/test_validate.py
Needs kubeconform on PATH. Skips itself if it is missing."""
import shutil
import tempfile
from pathlib import Path

from app.validate import validate

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "samples" / "vulnerable.yaml"

BAD = b"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: bad
spec:
  replicas: "one"
  selector:
    matchLabels: {app: bad}
  template:
    metadata:
      labels: {app: bad}
    spec:
      containers:
        - name: bad
          image: nginx:1.25
          securityContext:
            runAsNonRooot: true
"""


def _write(content: bytes) -> Path:
    d = Path(tempfile.mkdtemp())
    p = d / "m.yaml"
    p.write_bytes(content)
    return p


def test_sample_is_valid():
    result = validate(SAMPLE)
    assert result["ok"] is True
    assert result["valid"] is True


def test_bad_manifest_is_reported():
    result = validate(_write(BAD))
    assert result["ok"] is True
    assert result["valid"] is False
    paths = {e["path"] for p in result["problems"] for e in p["errors"]}
    assert any("replicas" in p for p in paths)


if __name__ == "__main__":
    if shutil.which("kubeconform") is None:
        print("skipped: kubeconform not on PATH")
    else:
        test_sample_is_valid()
        test_bad_manifest_is_reported()
        print("all validation tests passed")
