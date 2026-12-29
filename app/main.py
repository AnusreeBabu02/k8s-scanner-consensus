import tempfile
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile

from ruamel.yaml import YAMLError
from app.export import harden

from app.breakage import DISCLAIMER, analyze as analyze_breakage
from app.concepts import load_concepts
from app.consensus import assess
from app.manifest import workload_resources
from app.models import ScanResult
from app.normalize import group_by_resource
from app.validate import validate
from app.scanners.checkov import CheckovScanner
from app.scanners.kubelinter import KubeLinterScanner

app = FastAPI(title="K8s Scanner Consensus")

SCANNERS = [CheckovScanner(), KubeLinterScanner()]
CONCEPTS = load_concepts()
MAX_UPLOAD_BYTES = 1_000_000


@app.post("/scan")
async def scan(manifest: UploadFile = File(...)):
    if not manifest.filename or not manifest.filename.endswith((".yaml", ".yml")):
        raise HTTPException(status_code=400, detail="Upload a .yaml or .yml file")

    content = await manifest.read(MAX_UPLOAD_BYTES + 1)
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File too large")

    # Each request gets its own temp directory, cleaned up afterward.
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "manifest.yaml"
        target.write_bytes(content)
        results: list[ScanResult] = [scanner.run(target) for scanner in SCANNERS]
        validation = validate(target)

    all_findings = [f for r in results for f in r.findings]
    ok_tools = {r.tool for r in results if r.ok}
    # Runs before the response is built so each finding carries its concept.
    evaluated = workload_resources(content)
    consensus = assess(all_findings, CONCEPTS, ok_tools, evaluated)

    return {
        "scanners": [r.model_dump() for r in results],
        "findings": [f.model_dump() for f in all_findings],
        "by_resource": {
            resource: [f.model_dump() for f in items]
            for resource, items in group_by_resource(all_findings).items()
        },
        "consensus": consensus,
        "breakage": analyze_breakage(content),
        "breakage_disclaimer": DISCLAIMER,
        "validation": validation,
    }

async def _read_manifest(upload: UploadFile) -> bytes:
    if not upload.filename or not upload.filename.endswith((".yaml", ".yml")):
        raise HTTPException(status_code=400, detail="Upload a .yaml or .yml file")
    content = await upload.read(MAX_UPLOAD_BYTES + 1)
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File too large")
    return content


@app.post("/export")
async def export(manifest: UploadFile = File(...)):
    content = await _read_manifest(manifest)
    try:
        return harden(content)
    except YAMLError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid YAML: {exc}")

@app.get("/health")
def health():
    return {"status": "ok"}
