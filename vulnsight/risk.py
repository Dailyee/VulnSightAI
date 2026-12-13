"""Transparent demonstration policy, not an industry risk standard."""
import pandas as pd


def enrich(frame: pd.DataFrame) -> pd.DataFrame:
    df = frame.copy()
    df["severity"] = pd.cut(
        df["cvss"], [-1, 0, 3.9, 6.9, 8.9, 10],
        labels=["None", "Low", "Medium", "High", "Critical"],
    ).astype(str)
    urgent = df["kev"] | (
        df["exposed"] & df["environment"].eq("Production")
        & ((df["cvss"] >= 9) | (df["epss"] >= 0.5))
    )
    high = (df["cvss"] >= 7) | (df["epss"] >= 0.2)
    df["priority"] = "P4"
    df.loc[df["cvss"] >= 4, "priority"] = "P3"
    df.loc[high, "priority"] = "P2"
    df.loc[urgent, "priority"] = "P1"
    df["reason"] = df["priority"].map({
        "P1": "Known exploitation or elevated exposed production risk",
        "P2": "Elevated severity or exploitation probability",
        "P3": "Moderate severity", "P4": "Lower relative urgency",
    })
    end = df["resolved_date"].fillna(pd.Timestamp.today().normalize())
    df["age_days"] = (end - df["first_detected"]).dt.days
    df["sla_days"] = df["priority"].map({"P1": 7, "P2": 30, "P3": 60, "P4": 90})
    df["overdue"] = df["status"].eq("Open") & (df["age_days"] > df["sla_days"])
    return df


def safe_csv(frame: pd.DataFrame) -> bytes:
    """Neutralize spreadsheet formula prefixes in exported text."""
    df = frame.copy()
    for col in df.select_dtypes(include=["object", "string"]).columns:
        df[col] = df[col].map(
            lambda v: "'" + v if isinstance(v, str)
            and v.lstrip().startswith(("=", "+", "-", "@")) else v
        )
    return df.to_csv(index=False).encode("utf-8")
