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


AGE_BUCKETS = ["0–7", "8–30", "31–60", "61–90", "91+"]
ASSET_FIELDS = ["image", "architecture", "environment"]


def open_ages(df: pd.DataFrame) -> pd.DataFrame:
    """Count open instances by elapsed calendar days, retaining empty buckets."""
    opened = df.loc[df["status"].eq("Open")]
    buckets = pd.cut(opened["age_days"], [-1, 7, 30, 60, 90, float("inf")], labels=AGE_BUCKETS)
    return pd.crosstab(buckets, opened["severity"]).reindex(index=AGE_BUCKETS, fill_value=0)


def risk_points(df: pd.DataFrame) -> pd.DataFrame:
    """Combine repeated observations with identical vulnerability IDs and scores."""
    return (
        df.assign(is_open=df["status"].eq("Open"))
        .groupby(["cve_id", "cvss", "epss", "severity"], as_index=False)
        .agg(
            findings=("finding_id", "size"),
            open_count=("is_open", "sum"),
            images=("image", "nunique"),
            top_priority=("priority", "min"),
        )
    )


def executive_summary(df: pd.DataFrame) -> str:
    """Report the current selection only, without inferring trends or closure."""
    if df.empty:
        return "No findings match this selection."
    opened = df[df["status"].eq("Open")]
    if opened.empty:
        return f"All selected findings are resolved ({len(df):,}). No open work is visible in this selection."
    urgent = opened[opened["priority"].eq("P1")]
    due = opened[opened["overdue"]]
    scope = (
        f"Open findings account for {len(opened):,} of {len(df):,} ({len(opened) / len(df):.1%}). "
    )
    if urgent.empty:
        scope += "No open findings are P1. "
    elif len(urgent) == 1:
        fix = "a fix is available" if urgent.iloc[0]["fix_available"] else "no fix is listed"
        scope += f"For the 1 open P1 finding, {fix}. "
    else:
        scope += (
            f"Of the {len(urgent):,} open P1 findings, "
            f"{int(urgent['fix_available'].sum()):,} have a fix available. "
        )
    if not due.empty:
        return scope + (
            f"Overdue findings total {len(due):,}. "
            f"The oldest is {int(due['age_days'].max()):,} days old."
        )
    return scope + "All selected open findings are within their SLA."


def inspect_vulnerability(df: pd.DataFrame, identifier: str) -> pd.DataFrame:
    """Keep every selected instance and show open work before resolved history."""
    return df.loc[df["cve_id"].eq(identifier)].sort_values(
        ["status", "priority", "overdue", "age_days", "finding_id"],
        ascending=[True, True, False, False, True],
    )


def asset_count(df: pd.DataFrame) -> int:
    return len(df[ASSET_FIELDS].drop_duplicates())
