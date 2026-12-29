"""HTTP client and table helpers for the Streamlit UI.

Kept free of Streamlit imports so it can be tested on its own.
"""
import os

import requests

DEFAULT_BACKEND = os.environ.get("BACKEND_URL", "http://localhost:8000")
TIMEOUT = 120

STATUS_LABELS = {
    "agree-pass": "Both pass",
    "agree-fail": "Both fail",
    "disagree": "Tools disagree",
    "single-tool-pass": "Pass (one tool)",
    "single-tool-fail": "Fail (one tool)",
}
STATUS_COLORS = {
    "agree-pass": "#d4edda",
    "agree-fail": "#f8d7da",
    "disagree": "#fff3cd",
    "single-tool-pass": "#e2f0e6",
    "single-tool-fail": "#f5e1e3",
}


class BackendError(Exception):
    """The backend could not be reached, or it returned an error."""


def post_manifest(base_url: str, path: str, filename: str, content: bytes) -> dict:
    url = f"{base_url.rstrip('/')}{path}"
    try:
        resp = requests.post(
            url,
            files={"manifest": (filename, content, "application/x-yaml")},
            timeout=TIMEOUT,
        )
    except requests.RequestException as exc:
        raise BackendError(f"Could not reach the backend at {base_url}: {exc}") from exc

    if resp.status_code >= 400:
        try:
            detail = resp.json().get("detail", resp.text)
        except ValueError:
            detail = resp.text
        raise BackendError(f"Backend returned {resp.status_code}: {detail}")
    return resp.json()


def concept_rows(resource_result: dict) -> list[dict]:
    rows = []
    for concept, entry in sorted(resource_result.get("concepts", {}).items()):
        rows.append({
            "concept": concept,
            "status": STATUS_LABELS.get(entry["status"], entry["status"]),
            "flagged_by": ", ".join(entry["flagged_by"]) or "-",
            "covered_by": ", ".join(entry["covered_by"]),
        })
    return rows


def label_colors() -> dict[str, str]:
    """Background color for each status label, used to shade the table."""
    return {STATUS_LABELS[k]: STATUS_COLORS[k] for k in STATUS_COLORS}


def findings_rows(findings: list[dict]) -> list[dict]:
    return [
        {
            "tool": f["tool"],
            "rule_id": f["rule_id"],
            "resource": f["resource"],
            "concept": f.get("concept") or "-",
            "message": f["message"],
        }
        for f in findings
    ]


def breakage_rows(warnings: list[dict]) -> list[dict]:
    return [
        {
            "container": w.get("container", "?"),
            "level": w["level"],
            "concept": w["concept"],
            "heuristic": w["heuristic"],
            "reason": w["reason"],
        }
        for w in warnings
    ]
