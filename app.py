"""VulnSight v0.1 snapshot dashboard."""

import pandas as pd
import plotly.express as px
import streamlit as st

from vulnsight.analytics import daily_counts, risk_queue, search, summarize, within_sla
from vulnsight.charts import asset_chart, severity_chart
from vulnsight.data import load_csv, sample_data
from vulnsight.exports import safe_csv, spreadsheet_safe
from vulnsight.risk import SEVERITIES, SLA, enrich

FILTERS = ["environment", "architecture", "severity", "status", "image"]
HELP = [
    "Distinct finding IDs across all selected statuses.",
    "Distinct vulnerability IDs across all selected statuses, including demo IDs.",
    "Open findings with CVSS of 9.0 or higher.",
    "Open findings flagged as known exploited in the snapshot.",
    "Open findings with a fix available.",
    "Open findings older than their priority's SLA.",
]
QUEUE = [
    "priority",
    "finding_id",
    "cve_id",
    "environment",
    "image",
    "package",
    "reason",
    "cvss",
    "epss",
    "kev",
    "exposed",
    "fix_available",
    "age_days",
    "sla_days",
    "overdue",
]
LABELS = {
    "finding_id": "Finding ID",
    "cve_id": "CVE",
    "epss": "EPSS",
    "kev": "KEV",
    "cvss": "CVSS",
    "sla_days": "SLA (days)",
    "age_days": "Age (days)",
    "reason": "Priority rule",
}


def reset_filters() -> None:
    for key in [*FILTERS, "dates", "query"]:
        st.session_state.pop(key, None)


def reset_query() -> None:
    st.session_state["query"] = ""


def table(frame: pd.DataFrame, key: str) -> None:
    display = spreadsheet_safe(frame)
    config = {col: LABELS.get(col, col.replace("_", " ").capitalize()) for col in display}
    config["epss"] = st.column_config.NumberColumn("EPSS", format="percent")
    for col in ("first_detected", "resolved_date"):
        if col in display:
            config[col] = st.column_config.DateColumn(config[col], format="YYYY-MM-DD")
    st.dataframe(display, column_config=config, hide_index=True, key=key)


def filter_snapshot(frame: pd.DataFrame) -> pd.DataFrame:
    st.sidebar.subheader("Filters")
    st.sidebar.button("Reset all filters", on_click=reset_filters, width="stretch")
    filtered = frame
    for col in FILTERS:
        options = sorted(frame[col].unique())
        if col == "severity":
            options = [s for s in SEVERITIES if s in options]
        chosen = st.sidebar.multiselect(col.title(), options, key=col, placeholder="All")
        if chosen:
            filtered = filtered[filtered[col].isin(chosen)]
    start, end = frame["first_detected"].min().date(), frame["first_detected"].max().date()
    dates = st.sidebar.date_input(
        "First detected range", value=(start, end), min_value=start, max_value=end, key="dates"
    )
    if len(dates) != 2:
        st.info("Select both dates to apply the range, or reset all filters.")
        st.stop()
    return filtered[
        filtered["first_detected"].between(pd.Timestamp(dates[0]), pd.Timestamp(dates[1]))
    ]


st.set_page_config(page_title="VulnSight AI", page_icon="🛡️", layout="wide")
st.title("VulnSight AI")
st.sidebar.header("Snapshot")
demo = sample_data()
upload = st.sidebar.file_uploader(
    "Upload finding snapshot CSV",
    type=["csv"],
    on_change=reset_filters,
    help="UTF-8 · 100,000 rows maximum · 256 characters per field",
)
st.sidebar.download_button(
    "Download sample CSV", safe_csv(demo), "sample.csv", "text/csv", width="stretch"
)
try:
    if upload is not None:
        upload.seek(0)
        source = load_csv(upload)
    else:
        source = demo
except ValueError as exc:
    st.error(f"Invalid CSV — {exc}")
    st.stop()

removed = source.attrs["duplicates_removed"]
st.sidebar.caption(f"{len(source) + removed:,} rows read · {removed:,} duplicates removed")
df = filter_snapshot(enrich(source))
label = "Uploaded snapshot" if upload is not None else "Synthetic demo · fictional CVEs"
st.caption(
    f"Vulnerability analytics  /  v0.1  ·  {label}  ·  {len(df):,} of {len(source):,} findings"
)
if df.empty:
    st.warning("No findings match. Reset all filters in the sidebar to see the full snapshot.")
    st.stop()

queue = risk_queue(df)
metrics = summarize(df)
with st.container(horizontal=True, horizontal_alignment="distribute"):
    for (name, value), tip in zip(metrics.items(), HELP, strict=True):
        st.metric(name, f"{value:,}", help=tip, width=146)

overview, explorer, assets, risk, remediation = st.tabs(
    ["Overview", "Explorer", "Assets & packages", "Risk queue", "Remediation"]
)
with overview:
    left, right = st.columns(2)
    left.plotly_chart(severity_chart(df))
    states = df.groupby("status").size().reset_index(name="findings")
    right.plotly_chart(
        px.bar(
            states,
            x="status",
            y="findings",
            color="status",
            text_auto=True,
            color_discrete_map={"Open": "#60A5FA", "Resolved": "#2DD4BF"},
            title="Finding status",
            labels={"status": "", "findings": "Findings"},
            height=330,
        ).update_layout(showlegend=False)
    )
    priorities = queue["priority"].value_counts()
    st.markdown(
        "**Open by priority**　" + "　·　".join(f"{p}　{priorities.get(p, 0):,}" for p in SLA)
    )
    daily = daily_counts(df, "first_detected")
    st.plotly_chart(
        px.line(
            daily,
            x="first_detected",
            y="findings",
            markers=len(daily) <= 31,
            title="Findings first detected per day",
            labels={"first_detected": "", "findings": "Findings"},
            color_discrete_sequence=["#2DD4BF"],
            height=315,
        )
    )
with explorer:
    field, clear = st.columns([5, 1], vertical_alignment="bottom")
    query = field.text_input("Search CVE, package, image or finding ID", key="query")
    clear.button("Clear search", on_click=reset_query, width="stretch")
    result = search(df, query)
    st.caption(f"Matches · {len(result):,} · Search applies only to Explorer and its export.")
    if result.empty:
        st.info("No matches. Clear search or adjust the sidebar filters.")
    else:
        table(result, "explorer")
        st.download_button("Export matching findings", safe_csv(result), "findings.csv", "text/csv")
with assets:
    limit = st.radio("Show top entries per chart", [10, 20], horizontal=True)
    for col in ["architecture", "image", "package"]:
        st.plotly_chart(asset_chart(df, col, limit))
    st.caption("Explorer includes all matching assets and packages.")
with risk:
    st.caption(
        "Open findings ranked by priority, then EPSS and CVSS. The highest matching rule wins."
    )
    with st.expander("How priority works"):
        st.write(
            "P1 includes KEV, or exposed production with CVSS ≥ 9 or EPSS ≥ 50%. "
            "P2 requires CVSS ≥ 7 or EPSS ≥ 20%. P3 requires CVSS ≥ 4. All others are P4."
        )
    if queue.empty:
        st.info("No open findings in this selection.")
    else:
        table(queue[QUEUE], "queue")
        st.download_button("Export risk queue", safe_csv(queue), "risk.csv", "text/csv")
with remediation:
    resolved = df[df["status"].eq("Resolved")]
    overdue = queue[queue["overdue"]]
    compliance = within_sla(queue)
    a, b, c = st.columns(3)
    a.metric("Resolved", f"{len(resolved):,}")
    b.metric(
        "Open within SLA",
        f"{compliance:.1f}%" if compliance is not None else "N/A",
        help="Open findings within their SLA divided by all filtered open findings.",
    )
    c.metric(
        "Median days to resolve", f"{resolved['age_days'].median():.1f}" if len(resolved) else "N/A"
    )
    st.caption(
        "Illustrative SLA in days · "
        + " · ".join(f"{p} {days}" for p, days in SLA.items())
        + ". Current priority applies retrospectively. Missing findings do not imply resolution."
    )
    if overdue.empty:
        st.info("No overdue open findings in this selection.")
    else:
        st.subheader("Overdue by priority")
        st.bar_chart(overdue.groupby("priority").size().rename("Findings"), height=220)
        table(overdue[QUEUE], "overdue")
    if not resolved.empty:
        st.plotly_chart(
            px.bar(
                daily_counts(resolved, "resolved_date"),
                x="resolved_date",
                y="findings",
                title="Reported resolutions per day",
                labels={"resolved_date": "", "findings": "Resolved"},
            )
        )
