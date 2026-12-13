"""Illustrative snapshot policy. Inputs must be validated first."""

from datetime import date

import pandas as pd

from .exports import safe_csv

__all__ = ["SEVERITIES", "SLA", "enrich", "safe_csv"]
SEVERITIES = ["Critical", "High", "Medium", "Low", "None"]
SLA = {"P1": 7, "P2": 30, "P3": 60, "P4": 90}


def enrich(frame: pd.DataFrame, as_of: date | None = None) -> pd.DataFrame:
    """Apply the highest matching rule and measure elapsed calendar days."""
    df = frame.copy()
    cvss, epss = df["cvss"], df["epss"]
    df["severity"] = pd.cut(cvss, [-1, 0, 3.9, 6.9, 8.9, 10], labels=SEVERITIES[::-1]).astype(str)
    production = df["exposed"] & df["environment"].eq("Production")
    df["priority"] = "P4"
    df["reason"] = "CVSS < 4 and EPSS < 20%"
    # Later rules take precedence, making ties deterministic.
    for matches, priority, reason in [
        (cvss >= 4, "P3", "CVSS ≥ 4"),
        (epss >= 0.2, "P2", "EPSS ≥ 20%"),
        (cvss >= 7, "P2", "CVSS ≥ 7"),
        (production & (epss >= 0.5), "P1", "Exposed production and EPSS ≥ 50%"),
        (production & (cvss >= 9), "P1", "Exposed production and CVSS ≥ 9"),
        (df["kev"], "P1", "Listed in KEV"),
    ]:
        df.loc[matches, ["priority", "reason"]] = [priority, reason]
    end = df["resolved_date"].fillna(pd.Timestamp(as_of or date.today()))
    df["age_days"] = (end - df["first_detected"]).dt.days
    df["sla_days"] = df["priority"].map(SLA)
    df["overdue"] = df["status"].eq("Open") & (df["age_days"] > df["sla_days"])
    return df
