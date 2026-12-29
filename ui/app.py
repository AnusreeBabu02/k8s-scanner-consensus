import pandas as pd
import streamlit as st

from client import (
    DEFAULT_BACKEND,
    BackendError,
    breakage_rows,
    concept_rows,
    findings_rows,
    label_colors,
    post_manifest,
)

st.set_page_config(page_title="K8s Scanner Consensus", layout="wide")
st.title("K8s Scanner Consensus")
st.caption(
    "Upload a Kubernetes manifest to compare scanners, check hardening, "
    "and export a hardened copy."
)

with st.sidebar:
    backend = st.text_input("Backend URL", value=DEFAULT_BACKEND)

uploaded = st.file_uploader("Manifest (.yaml or .yml)", type=["yaml", "yml"])
if uploaded is None:
    st.info("Upload a manifest to start.")
    st.stop()

name = uploaded.name
content = uploaded.getvalue()

col_scan, col_export = st.columns(2)
scan_clicked = col_scan.button("Scan", type="primary")
export_clicked = col_export.button("Export hardened copy")

if scan_clicked:
    try:
        st.session_state["scan"] = {"file": name, "data": post_manifest(backend, "/scan", name, content)}
    except BackendError as exc:
        st.session_state.pop("scan", None)
        st.error(str(exc))

if export_clicked:
    try:
        with st.spinner("Building hardened copy..."):
            st.session_state["export"] = {"file": name, "data": post_manifest(backend, "/export", name, content)}
        st.toast("Hardened copy ready")
    except BackendError as exc:
        st.session_state.pop("export", None)
        st.error(str(exc))


def _style(df: pd.DataFrame):
    colors = label_colors()
    return df.style.map(lambda v: f"background-color: {colors.get(v, '')}", subset=["status"])


def render_scan(data: dict) -> None:
    st.header("Scanners")
    for s in data["scanners"]:
        if s["ok"]:
            st.success(f"{s['tool']}: {len(s['findings'])} findings")
        else:
            st.error(f"{s['tool']}: {s['error']}")

    st.header("Schema validation")
    v = data["validation"]
    if not v["ok"]:
        st.warning(f"Validation could not run: {v['error']}")
    elif v["valid"]:
        st.success("Manifest matches the Kubernetes schema.")
    else:
        for p in v["problems"]:
            for e in p["errors"]:
                st.error(f"{p.get('kind') or 'Resource'} {p.get('name') or ''}: {e['path']} {e['msg']}")

    st.header("Consensus")
    if not data["consensus"]:
        st.warning("No workloads were scored. The manifest needs a Deployment or another workload kind.")
    for key, res in data["consensus"].items():
        st.subheader(key)
        c1, c2, c3 = st.columns(3)
        pass_rate = res["pass_rate"]
        agreement = res["consensus_score"]
        counts = res["counts"]
        c1.metric("Pass rate", f"{pass_rate:.0%}" if pass_rate is not None else "n/a")
        c2.metric("Agreement", f"{agreement:.0%}" if agreement is not None else "n/a")
        c3.metric("Pass / fail / disagree", f"{counts['pass']} / {counts['fail']} / {counts['disagree']}")
        st.dataframe(_style(pd.DataFrame(concept_rows(res))), hide_index=True, use_container_width=True)
        st.caption("Pass rate measures hardening. Agreement measures how often the tools reach the same verdict, pass or fail.")

    st.header("Breakage warnings")
    st.caption(data["breakage_disclaimer"])
    any_warnings = False
    for key, warnings in data["breakage"].items():
        for w in breakage_rows(warnings):
            any_warnings = True
            text = f"**{key} / {w['container']}**: {w['reason']}"
            if w["level"] == "warn":
                st.warning(text)
            else:
                st.info(text)
    if not any_warnings:
        st.success("No breakage warnings.")

    with st.expander("All findings"):
        st.dataframe(pd.DataFrame(findings_rows(data["findings"])), hide_index=True, use_container_width=True)


def render_export(data: dict, filename: str) -> None:
    st.header("Hardened manifest")
    if data["changes"]:
        for change in data["changes"]:
            st.write(f"- {change}")
    else:
        st.success("No changes needed. The manifest already has the fixes.")
    st.code(data["yaml"], language="yaml")
    st.download_button(
        "Download YAML",
        data=data["yaml"],
        file_name=f"hardened-{filename}",
        mime="application/x-yaml",
    )


exp = st.session_state.get("export")
if exp and exp["file"] == name:
    render_export(exp["data"], name)

scan = st.session_state.get("scan")
if scan and scan["file"] == name:
    render_scan(scan["data"])
