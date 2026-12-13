"""Interactive vulnerability analytics dashboard."""
import pandas as pd
import plotly.express as px
import streamlit as st

from vulnsight.data import load_csv, sample_data
from vulnsight.risk import enrich, safe_csv

st.set_page_config(page_title="VulnSight AI", page_icon="🛡️", layout="wide")
st.title("VulnSight AI")
st.caption("Security intelligence and vulnerability analytics")
st.sidebar.header("Data and filters")
upload = st.sidebar.file_uploader("Upload finding snapshot CSV", type=["csv"])
try:
    source = load_csv(upload) if upload is not None else sample_data()
except (ValueError, TypeError, UnicodeError) as exc:
    st.error(f"Invalid CSV: {exc}")
    st.stop()
st.caption("Uploaded snapshot" if upload is not None else "Synthetic demo data — fictional CVEs")
st.sidebar.download_button("Sample CSV", safe_csv(sample_data()), "sample.csv", "text/csv")
df = enrich(source)
for col in ["environment", "architecture", "severity", "status", "image"]:
    options = sorted(df[col].unique())
    selected = st.sidebar.multiselect(col.title(), options)
    if selected:
        df = df[df[col].isin(selected)]
if not df.empty:
    bounds = (df["first_detected"].min().date(), df["first_detected"].max().date())
    dates = st.sidebar.date_input("First detected range", value=bounds)
    if isinstance(dates, (tuple, list)) and len(dates) == 2:
        df = df[df["first_detected"].between(pd.Timestamp(dates[0]), pd.Timestamp(dates[1]))]
if df.empty:
    st.warning("No findings match the selected filters.")
    st.stop()
opened = df[df["status"].eq("Open")]
metrics = [
    ("Findings", len(df)), ("Unique CVEs", df["cve_id"].nunique()),
    ("Open critical", int(opened["severity"].eq("Critical").sum())),
    ("Open KEV", int(opened["kev"].sum())), ("Open with fix", int(opened["fix_available"].sum())),
]
for col, (label, value) in zip(st.columns(len(metrics)), metrics):
    col.metric(label, value)
overview, explorer, assets, risk, remediation = st.tabs(
    ["Overview", "Explorer", "Assets & packages", "Risk queue", "Remediation"]
)
with overview:
    left, right = st.columns(2)
    counts = df.groupby("severity").size().reset_index(name="findings")
    left.plotly_chart(px.pie(counts, names="severity", values="findings",
                            title="Severity distribution", hole=0.45), use_container_width=True)
    states = df.groupby("status").size().reset_index(name="findings")
    right.plotly_chart(px.bar(states, x="status", y="findings", title="Finding status"),
                       use_container_width=True)
    daily = df.groupby("first_detected").size().reset_index(name="findings")
    st.plotly_chart(px.line(daily, x="first_detected", y="findings",
                           title="Findings first detected per day"), use_container_width=True)
with explorer:
    query = st.text_input("Search CVE, package, image or finding ID")
    mask = pd.Series(False, index=df.index)
    for col in ["cve_id", "package", "image", "finding_id"]:
        mask |= df[col].str.contains(query, case=False, regex=False, na=False)
    result = df[mask]
    st.dataframe(result, hide_index=True)
    st.download_button("Export matching findings", safe_csv(result), "findings.csv", "text/csv")
with assets:
    for col in ["architecture", "image", "package"]:
        counts = df.groupby([col, "severity"]).size().reset_index(name="findings")
        st.plotly_chart(px.bar(counts, x=col, y="findings", color="severity",
                              title=f"Findings by {col}"), use_container_width=True)
with risk:
    st.caption("Demo policy: KEV or elevated exposed production risk takes priority.")
    queue = opened.sort_values(["priority", "epss", "cvss"], ascending=[True, False, False])
    st.dataframe(queue[["cve_id", "image", "package", "priority", "cvss", "epss",
                        "kev", "fix_available", "reason"]], hide_index=True)
    st.download_button("Export risk queue", safe_csv(queue), "risk.csv", "text/csv")
with remediation:
    resolved = df[df["status"].eq("Resolved")]
    a, b, c = st.columns(3)
    a.metric("Resolved", len(resolved))
    b.metric("Overdue open", int(opened["overdue"].sum()))
    c.metric("Median days to resolve", f"{resolved['age_days'].median():.1f}"
             if len(resolved) else "N/A")
    st.caption("Demo SLA: P1 7, P2 30, P3 60, P4 90 days. Current priority applied retrospectively.")
    st.dataframe(opened[opened["overdue"]], hide_index=True)
    if not resolved.empty:
        daily = resolved.groupby("resolved_date").size().reset_index(name="resolved")
        st.plotly_chart(px.bar(daily, x="resolved_date", y="resolved",
                              title="Reported resolutions per day"), use_container_width=True)
    st.caption("Snapshot only; missing findings are not inferred to be resolved.")
