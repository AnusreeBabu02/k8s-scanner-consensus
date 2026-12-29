import json
import subprocess
from pathlib import Path

KUBECONFORM = "kubeconform"
# Pinned so results don't change when the default schema version moves.
K8S_VERSION = "1.30.0"
TIMEOUT = 60
PROBLEM_STATUSES = {"statusInvalid", "statusError"}


def validate(target: Path) -> dict:
    """Check the manifest against Kubernetes schemas with kubeconform.

    Strict mode rejects unknown fields, so a misspelled key such as
    'runAsNonRooot' is reported instead of silently ignored. Schemas are
    fetched over the network, so this needs internet access the first time.
    """
    cmd = [
        KUBECONFORM, "-strict", "-summary", "-output", "json",
        "-kubernetes-version", K8S_VERSION, str(target),
    ]
    try:
        # kubeconform exits 1 when resources are invalid, so judge by parsing.
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT)
    except FileNotFoundError:
        return {"tool": "kubeconform", "ok": False, "error": "kubeconform not installed"}
    except subprocess.TimeoutExpired:
        return {"tool": "kubeconform", "ok": False, "error": "validation timed out"}

    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return {
            "tool": "kubeconform", "ok": False,
            "error": f"could not parse output; stderr: {proc.stderr[:300]}",
        }

    problems = []
    for r in data.get("resources") or []:
        if r.get("status") not in PROBLEM_STATUSES:
            continue
        errors = [
            {"path": e.get("path", ""), "msg": e.get("msg", "")}
            for e in r.get("validationErrors") or []
        ] or [{"path": "", "msg": r.get("msg", "")}]
        problems.append({
            "kind": r.get("kind"),
            "name": r.get("name"),
            "status": r.get("status"),
            "errors": errors,
        })

    summary = data.get("summary") or {}
    return {
        "tool": "kubeconform",
        "ok": True,
        "valid": not problems,
        "summary": summary,
        "problems": problems,
    }
