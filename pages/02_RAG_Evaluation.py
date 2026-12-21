"""Inspect saved evaluation runs without calling a model or vector database."""

import hashlib
from statistics import mean

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from vulnsight.evaluation_report import local_reports, metrics, outcome, parse_report
from vulnsight.exports import safe_csv, spreadsheet_safe

st.set_page_config(page_title="RAG Evaluation | VulnSight AI", layout="wide")
st.title("RAG Evaluation")
st.caption("Inspect saved runs and review citation evidence. No Pinecone or Bob calls.")
st.button("Refresh local reports", help="Read the latest saved JSON files from the project folder.")
reports, warnings = local_reports()
for warning in warnings:
    st.warning(warning)
with st.expander("Upload other reports", expanded=not reports):
    uploads = st.file_uploader(
        "Choose public evaluation reports",
        type=["json"],
        accept_multiple_files=True,
        help="Use retrieval-eval.json, quick-rag-eval.json or rag-eval-progress.json. Files are processed by this Streamlit server.",
    )
for i, upload in enumerate(uploads, 1):
    try:
        raw = upload.getvalue()
        reports[f"{i}. {upload.name}"] = (parse_report(raw), hashlib.sha256(raw).hexdigest())
    except ValueError as exc:
        st.error(f"File {i} — {exc}")
if not reports:
    if not uploads:
        st.info(
            "No saved reports loaded. Upload a report or save rag-eval-progress.json in the project folder and refresh."
        )
    st.stop()
choice = st.selectbox("Run", list(reports))
report, digest = reports[choice]
rag = report["mode"] == "rag"
rows = report["results"]
requested = report.get("cases_requested", len(rows))
st.text(
    f"{report['mode'].upper()}   ·   {report.get('namespace', '—')}   ·   Top {report['top_k']}   ·   {len(rows)}/{requested} cases recorded"
)
if len(rows) < requested:
    st.warning(
        "Partial checkpoint. Metrics cover recorded cases only. Refresh local reports or replace the upload after resuming."
    )
if not rows:
    st.info("No completed cases yet.")
    st.stop()

reviews = st.session_state.setdefault("evaluation_reviews", {}).setdefault(digest, {})
left, right = st.columns(2)
group = left.segmented_control("Case type", ["All", "Positive", "Negative"], default="All") or "All"
options = sorted({outcome(r, rag) for r in rows})
selected = right.multiselect(
    "Automated outcome", options, placeholder="All outcomes", key=f"filter-{digest}"
)
visible = [
    r
    for r in rows
    if (group == "All" or (group == "Negative") == r["expected_abstain"])
    and (not selected or outcome(r, rag) in selected)
]
if not visible:
    st.info("No cases match both filters.")
    st.stop()

a, b, c, d = st.columns(4)
a.metric("Selected cases", len(visible))
b.metric("Provider errors", sum(bool(r.get("error")) for r in visible))
c.metric("Mean total time", f"{mean(r['total_seconds'] for r in visible):.2f} s")
d.metric("Bob calls", sum(r["generation_calls"] for r in visible))
overview, review = st.tabs(["Performance", "Case review"])
with overview:
    st.subheader("Retrieval and response quality" if rag else "Retrieval quality")
    measures = metrics(visible, rag)
    for i, (label, value) in enumerate(measures.items()):
        if i % 4 == 0:
            columns = st.columns(4)
        columns[i % 4].metric(label, value, border=True)
    st.caption(
        "Retrieval and citation metrics use positive cases. Strict abstention counts negative cases without a validated answer. A cited refusal requires review. A dash means no eligible cases."
        if rag
        else "Retrieval metrics use positive cases. Generation and citation checks were skipped."
    )
    st.subheader("Time per case")
    chart = go.Figure()
    for field, label, color in [
        ("retrieval_seconds", "Retrieval", "#2DD4BF"),
        ("generation_seconds", "Generation", "#849CFB"),
    ]:
        if not rag and field == "generation_seconds":
            continue
        chart.add_bar(
            y=[r["id"] for r in visible],
            x=[r[field] for r in visible],
            name=label,
            orientation="h",
            marker_color=color,
            hovertemplate="%{y} · %{x:.2f} s<extra>" + label + "</extra>",
        )
    chart.update_layout(
        barmode="stack",
        height=max(260, min(800, 42 * len(visible) + 100)),
        margin={"t": 12, "b": 10, "l": 10, "r": 10},
        legend={"orientation": "h", "y": 1.12},
        xaxis_title="Seconds",
        yaxis={"autorange": "reversed", "type": "category"},
    )
    st.plotly_chart(chart, width="stretch")
with review:
    st.subheader("Inspect a case")
    case_id = st.selectbox("Case", [r["id"] for r in visible], key=f"case-{digest}")
    row = next(r for r in visible if r["id"] == case_id)
    st.text(row.get("question", ""))
    st.caption(f"Automated outcome · {outcome(row, rag)}")
    if row.get("error") or row.get("failure_reason"):
        st.text(row.get("error") or row.get("failure_reason"))
    response, sources = st.columns(2)
    with response:
        if rag:
            st.markdown("**Bob response or pipeline fallback**")
            st.text(row.get("answer", "No answer recorded."))
        st.markdown("**Review criteria**")
        st.text(row.get("human_review", ""))
        st.text("Expected sources\n" + "\n".join(map(str, row.get("expected_urls") or [])))
    with sources:
        st.markdown("**Cited evidence**" if rag else "**Retrieved evidence**")
        for source in row.get("cited_evidence", []):
            st.text(
                f"SOURCE-{source.get('id', '?')} · {source.get('url', '')}\n{source.get('text', '')}"
            )
        if rag and not row.get("cited_evidence"):
            st.caption("No cited excerpts in this case.")
        with st.expander("Ranked retrieval results", expanded=not rag):
            for rank, hit in enumerate(row.get("retrieved", []), 1):
                st.text(
                    f"{rank}. {hit.get('cve', '')} · score {hit.get('score', '—')}\n{hit.get('url', '')}"
                )
    decisions = ["Unreviewed", "Pass", "Needs follow-up", "Fail"]
    reviews[case_id] = st.radio(
        "Reviewer decision",
        decisions,
        index=decisions.index(reviews.get(case_id, "Unreviewed")),
        horizontal=True,
        key=f"review-{digest}-{case_id}",
    )
    st.caption(
        "Decisions stay in this session. Download the table to keep them. Automated metrics remain unchanged."
    )

st.subheader("Case results")
frame = pd.DataFrame(
    [
        {
            "Case": r["id"],
            "Type": "Negative" if r["expected_abstain"] else "Positive",
            "Outcome": outcome(r, rag),
            "Review": reviews.get(r["id"], "Unreviewed"),
            "Retrieval (s)": r["retrieval_seconds"],
            "Generation (s)": r.get("generation_seconds"),
            "Total (s)": r["total_seconds"],
            "Bob calls": r["generation_calls"],
        }
        for r in visible
    ]
)
if not rag:
    frame = frame.drop(columns=["Generation (s)"])
st.dataframe(spreadsheet_safe(frame), hide_index=True, width="stretch")
st.download_button(
    "Download filtered results",
    safe_csv(frame),
    file_name=f"{report['mode']}-cases-{digest[:8]}.csv",
    mime="text/csv",
)
