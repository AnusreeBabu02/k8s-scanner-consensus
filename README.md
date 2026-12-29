# K8s Scanner Consensus

Runs several Kubernetes security scanners on one manifest, maps their rules to shared hardening concepts, and reports where the tools agree and disagree. It also flags hardening fixes that may break the app, validates the schema, and exports a hardened copy of the manifest. A web UI shows the results.

## Quick start

Requires Docker Desktop.

    docker compose up --build

Then open http://localhost:8501, upload `samples/vulnerable.yaml`, and click **Scan**. Click **Export hardened copy** to get a hardened version of the same file.

The first build takes a few minutes. The container downloads Kubernetes schemas from GitHub when validating, so it needs internet access.

## Components

| Service | Port | What it does |
|---|---|---|
| `backend` | 8000 | FastAPI app that runs the scanners and the analysis |
| `ui` | 8501 | Streamlit front end. It calls the backend over the Compose network, so the browser only talks to the UI |

To run the backend alone:

    docker build -t k8s-consensus .
    docker run --rm -p 8000:8000 k8s-consensus

## Endpoints

| Method | Path | What it does |
|---|---|---|
| POST | `/scan` | Runs Checkov and KubeLinter, the consensus step, breakage heuristics, and schema validation |
| POST | `/export` | Returns a hardened copy of the manifest and the list of changes made |
| GET | `/health` | Returns `{"status": "ok"}` |

Upload a `.yaml` or `.yml` file as the `manifest` field. On Windows PowerShell, use `curl.exe`:

    curl.exe -F "manifest=@samples/vulnerable.yaml" http://localhost:8000/scan
    curl.exe -F "manifest=@samples/vulnerable.yaml" http://localhost:8000/export

## Output

`/scan` returns:

- **`scanners`**: each tool's status and raw findings.
- **`findings`**: all findings, each tagged with its hardening concept when one is mapped.
- **`by_resource`**: findings grouped by resource key (`Kind/namespace/name`).
- **`consensus`**: per-resource results, described below.
- **`breakage`**: heuristic warnings about fixes that may break the app.
- **`validation`**: the schema check from kubeconform.

The UI shows the same information as tables and colored status labels.

## Consensus and pass rate

Each resource gets two numbers. They measure different things.

- **`consensus_score`** measures agreement. It's the share of concepts that two tools both check where the tools reach the same verdict, whether that verdict is pass or fail. A file where both tools agree it's insecure can still score 1.0.
- **`pass_rate`** measures hardening. It's the share of all checked concepts that pass. Use this one to judge how hardened a file is.

Each concept gets one status:

- `agree-pass` / `agree-fail`: both tools reached the same verdict.
- `disagree`: one tool flagged the resource and the other didn't. This often reflects a real difference between the tools. See the note in `rules/concepts.yaml` for `drop-capabilities`.
- `single-tool-pass` / `single-tool-fail`: only one tool checks this concept. These count toward `pass_rate` but not `consensus_score`.

A tool only votes on a concept if it has at least one rule mapped to it and ran successfully. A resource is only scored if it appears in the manifest as a workload (Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, CronJob, or Pod).

## Concept mapping

`rules/concepts.yaml` maps each scanner's rule IDs to shared concepts. To add a check, add the rule ID under the right concept, or add a new concept. Rule IDs were checked against Checkov 3.2 and KubeLinter 0.7.0 output.

Some KubeLinter checks are off by default. `app/scanners/kubelinter.py` enables them with `--include`, so they can vote. Add a check there too if you map it.

## Breakage heuristics

`app/breakage.py` flags two things that often break an app when a fix is applied:

- **No writable scratch path** when `readOnlyRootFilesystem` is set. The app may fail when it writes to `/tmp`, a cache, or a log directory.
- **`runAsNonRoot` without `runAsUser`.** The kubelet refuses to start a container whose image runs as root.

These are guesses from the manifest alone. They can't see what the image writes or which user it runs as. Treat them as prompts to check, not predictions.

## Hardened export

`/export` applies these fixes to every container in a workload:

- `runAsNonRoot: true`, with `runAsUser` set to 10001 when it's missing or 0
- `allowPrivilegeEscalation: false`
- `privileged: false`
- `readOnlyRootFilesystem: true`, with an emptyDir mounted at `/tmp` when no writable scratch path exists
- `capabilities.drop` includes `ALL`

The export keeps comments and formatting, and running it on its own output makes no further changes. Review the output before deploying. The UID and the `/tmp` mount are guesses, and the image may need something different. The export doesn't change image tags or digests.

## Schema validation

`app/validate.py` runs kubeconform in strict mode against Kubernetes 1.30.0. Strict mode rejects unknown fields, so a misspelled key such as `runAsNonRooot` is reported. It doesn't check against a live cluster.

## Sample manifests

- `samples/vulnerable.yaml`: a Deployment with privileged mode, the `latest` tag, and no probes or resource limits.
- `samples/hardened.yaml`: the same workload with the fixes applied. It uses the unprivileged nginx image on port 8080 and is pinned by digest. Two checks still fail on purpose: `high-uid`, because the image expects UID 101, and the digest is pinned only for the image you pulled.

To check that the hardened sample runs, start it with the same restrictions and open it in a browser:

    docker run --rm -p 8080:8080 --read-only --tmpfs /tmp --tmpfs /var/cache/nginx --tmpfs /var/run --cap-drop ALL --security-opt no-new-privileges nginxinc/nginx-unprivileged@sha256:<your digest>

## Tests

Run these from the project root, after `pip install -r requirements.txt`. The commands use PowerShell syntax:

    $env:PYTHONPATH = "."
    python tests/test_consensus.py
    python tests/test_breakage.py
    python tests/test_export.py
    python tests/test_validate.py

    $env:PYTHONPATH = ".;ui"
    python tests/test_ui_client.py

`test_validate.py` skips itself if kubeconform isn't on your PATH. The UI tests cover the HTTP client and table helpers. They don't render the Streamlit page.

## Known limitations

- Only manifests are supported. Helm charts and GitHub URLs aren't implemented.
- Only Deployments and other workload kinds are scored. Standalone Services, ConfigMaps, and similar objects aren't.
- Consensus only covers resources that appear in the manifest. Pods created by a Deployment aren't scored separately.
- Breakage heuristics are based on the manifest alone.
- Schema validation needs internet access the first time it runs.
- Server-side dry-run against a live cluster isn't implemented.
- The UI isn't covered by rendering tests.

## Roadmap

- Server-side dry-run validation with `kubectl apply --dry-run=server`.
- Helm chart support, using `helm template`.
- GitHub URL input, run in an isolated container.
- Bundled schemas, so validation works offline.
- Rendering tests for the Streamlit UI.