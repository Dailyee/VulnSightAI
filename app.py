"""VulnSight v0.1 snapshot dashboard."""

from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from vulnsight.analytics import (
    asset_count,
    daily_counts,
    executive_summary,
    inspect_vulnerability,
    risk_queue,
    search,
    summarize,
    within_sla,
)
from vulnsight.charts import aging_chart, asset_chart, risk_scatter, severity_chart
from vulnsight.data import COLUMNS, load_csv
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


def view_key(name: str) -> str:
    """Remount charts and tables on reset to clear browser-only selections."""
    return f"{name}_{st.session_state.get('view_revision', 0)}"


def reset_filters() -> None:
    st.session_state["view_revision"] = st.session_state.get("view_revision", 0) + 1
    # Explicit assignments tell Streamlit to clear the mounted browser controls.
    for key in FILTERS:
        st.session_state[key] = []
    st.session_state["query"] = ""
    st.session_state["asset_limit"] = 10
    # Recompute these defaults from the current upload before rendering each widget.
    for key in ["dates", "inspect_id", "inspect_finding"]:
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
    st.dataframe(display, column_config=config, hide_index=True, key=view_key(key))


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
    if "dates" not in st.session_state:
        st.session_state["dates"] = (start, end)
    dates = st.sidebar.date_input(
        "First detected range", min_value=start, max_value=end, key="dates"
    )
    if len(dates) != 2:
        st.info("Select both dates to apply the range, or reset all filters.")
        st.stop()
    return filtered[
        filtered["first_detected"].between(pd.Timestamp(dates[0]), pd.Timestamp(dates[1]))
    ]


st.set_page_config(page_title="VulnSight AI", page_icon="🛡️", layout="wide")
st.html(Path(__file__).parent / "vulnsight" / "dashboard.css")
st.title("VulnSight AI")
st.sidebar.header("Snapshot")
upload = st.sidebar.file_uploader(
    "Upload finding snapshot CSV",
    type=["csv"],
    on_change=reset_filters,
    help="UTF-8 · 100,000 rows maximum · 256 characters per field",
)
st.sidebar.download_button(
    "Download CSV template", ",".join(COLUMNS) + "\n", "template.csv", "text/csv", width="stretch"
)
if upload is None:
    st.caption("Upload a CSV in the sidebar to view vulnerability analytics.")
    st.stop()

try:
    upload.seek(0)
    source = load_csv(upload)
except ValueError as exc:
    st.error(f"Invalid CSV — {exc}")
    st.info("Check the CSV template in the sidebar, correct the file and upload it again.")
    st.stop()

removed = source.attrs["duplicates_removed"]
st.sidebar.caption(f"{len(source) + removed:,} rows read · {removed:,} duplicates removed")
df = filter_snapshot(enrich(source))
label = "Uploaded snapshot"
if source["cve_id"].str.startswith("DEMO-").any():
    label += " · includes synthetic IDs"
with st.container(horizontal=True, vertical_alignment="center"):
    st.badge(label, color="orange" if "synthetic" in label.lower() else "blue")
    st.caption(f"Vulnerability analytics  /  v0.1   ·   {len(df):,} of {len(source):,} findings")
if df.empty:
    st.warning("No findings match. Reset all filters in the sidebar to see the full snapshot.")
    st.stop()

queue = risk_queue(df)
metrics = summarize(df)
with st.container(key="kpis"):
    for (name, value), tip in zip(metrics.items(), HELP, strict=True):
        st.metric(name, f"{value:,}", help=tip)

overview, explorer, assets, risk, remediation, inspection = st.tabs(
    ["Overview", "Explorer", "Assets & packages", "Risk queue", "Remediation", "Inspect"]
)
with overview:
    with st.container(key="brief", gap="xxsmall"):
        st.markdown("**Executive summary**")
        st.write(executive_summary(df))
    left, right = st.columns(2)
    left.plotly_chart(risk_scatter(df), key=view_key("risk_scatter"))
    if queue.empty:
        right.info("No open findings to age. Include Open in the status filter to see aging.")
    else:
        right.plotly_chart(aging_chart(df), key=view_key("aging_chart"))
    st.caption(
        "Hover over a point for vulnerability details. Each point groups one ID and score pair. "
        "Aging covers open findings only."
    )
    left, right = st.columns(2)
    left.plotly_chart(severity_chart(df), key=view_key("severity_chart"))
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
        ).update_layout(showlegend=False),
        key=view_key("finding_status"),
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
        ),
        key=view_key("detections"),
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
    limit = st.radio("Show top entries per chart", [10, 20], horizontal=True, key="asset_limit")
    for col in ["architecture", "image", "package"]:
        st.plotly_chart(asset_chart(df, col, limit), key=view_key(f"assets_{col}"))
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
            ),
            key=view_key("resolutions"),
        )

    if resolved.empty:
        st.caption("No resolved findings in this selection. Time to resolution is unavailable.")

with inspection:
    st.subheader("Vulnerability inspection")
    identifiers = sorted(df["cve_id"].unique())
    if st.session_state.get("inspect_id") not in identifiers:
        st.session_state["inspect_id"] = identifiers[0]
    selected = st.selectbox(
        "Vulnerability ID",
        identifiers,
        key="inspect_id",
        help="Search the IDs within the current sidebar filters.",
    )
    details = inspect_vulnerability(df, selected)
    active = risk_queue(details)
    with st.container(horizontal=True):
        for severity in SEVERITIES:
            if details["severity"].eq(severity).any():
                st.badge(
                    severity,
                    color={
                        "Critical": "red",
                        "High": "orange",
                        "Medium": "yellow",
                        "Low": "blue",
                        "None": "gray",
                    }[severity],
                )
        if active.empty:
            st.badge("All selected findings resolved", color="green")
        else:
            st.badge(f"Highest open priority · {active.iloc[0]['priority']}", color="blue")
    st.write(
        f"**Affected assets · {asset_count(details):,}** · {len(active):,} open · "
        f"{len(details) - len(active):,} resolved · {int(active['fix_available'].sum()):,} open with a fix"
    )
    st.caption(
        "An asset is an image, architecture and environment combination. "
        "Only instances matching the global filters are included."
    )
    if len(details[["cvss", "epss", "kev"]].drop_duplicates()) > 1:
        st.warning(
            "Intelligence differs across the selected instances. Verify the snapshot scores and KEV flags."
        )
    table(
        details[
            [
                "finding_id",
                "image",
                "architecture",
                "environment",
                "package",
                "severity",
                "priority",
                "fix_available",
                "status",
                "overdue",
                "cvss",
                "epss",
                "kev",
                "exposed",
                "first_detected",
                "resolved_date",
                "age_days",
                "sla_days",
                "reason",
            ]
        ],
        "instances",
    )
    if st.session_state.get("inspect_finding") not in set(details["finding_id"]):
        st.session_state["inspect_finding"] = details["finding_id"].iloc[0]
    finding = st.selectbox("Finding ID", details["finding_id"].tolist(), key="inspect_finding")
    row = details.loc[details["finding_id"].eq(finding)].iloc[0]
    with st.container(border=True):
        st.markdown(f"**{row['priority']} · {row['severity']}**  /  {row['reason']}")
        st.write(
            f"CVSS {row['cvss']:.1f} · EPSS {row['epss']:.2%} · "
            f"KEV {'Yes' if row['kev'] else 'No'} · Fix available {'Yes' if row['fix_available'] else 'No'}"
        )
        st.text(f"{row['image']} / {row['architecture']} / {row['environment']} / {row['package']}")
        if row["status"] == "Resolved":
            st.write(f"Resolved on {row['resolved_date']:%Y-%m-%d} after {row['age_days']} days.")
        else:
            st.write(
                f"Open for {row['age_days']} days · {row['sla_days']}-day SLA · "
                f"{'Overdue' if row['overdue'] else 'Within SLA'}"
            )
