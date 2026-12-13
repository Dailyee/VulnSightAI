"""Aggregations over the shared filtered snapshot."""

import pandas as pd


def summarize(df: pd.DataFrame) -> dict[str, int]:
    opened = df[df["status"].eq("Open")]
    return {
        "Findings": len(df),
        "Unique CVEs": df["cve_id"].nunique(),
        "Open critical": int(opened["severity"].eq("Critical").sum()),
        "Open KEV": int(opened["kev"].sum()),
        "Open with fix": int(opened["fix_available"].sum()),
        "Overdue open": int(opened["overdue"].sum()),
    }


def search(df: pd.DataFrame, query: str) -> pd.DataFrame:
    if not query.strip():
        return df
    mask = pd.Series(False, index=df.index)
    for col in ["cve_id", "package", "image", "finding_id"]:
        mask |= df[col].str.contains(query.strip(), case=False, regex=False, na=False)
    return df[mask]


def risk_queue(df: pd.DataFrame) -> pd.DataFrame:
    return df[df["status"].eq("Open")].sort_values(
        ["priority", "epss", "cvss", "finding_id"], ascending=[True, False, False, True]
    )


def daily_counts(df: pd.DataFrame, column: str) -> pd.DataFrame:
    counts = df.groupby(column).size()
    if not counts.empty:
        counts = counts.reindex(pd.date_range(counts.index.min(), counts.index.max()), fill_value=0)
    return counts.rename_axis(column).reset_index(name="findings")


def within_sla(opened: pd.DataFrame) -> float | None:
    return 100 * (1 - opened["overdue"].mean()) if len(opened) else None
