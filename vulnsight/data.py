"""Synthetic data and validated snapshot ingestion."""
import random
from datetime import date, timedelta
from typing import BinaryIO

import pandas as pd

COLUMNS = [
    "finding_id", "cve_id", "image", "architecture", "package", "environment",
    "cvss", "epss", "kev", "fix_available", "exposed", "first_detected",
    "status", "resolved_date",
]


def sample_data(n: int = 2000, seed: int = 42) -> pd.DataFrame:
    """Generate fictional findings, not real CVE intelligence."""
    rng = random.Random(seed)
    today = date.today()
    rows = []
    for i in range(n):
        first = today - timedelta(days=rng.randrange(90))
        resolved = rng.random() < 0.3
        rows.append([
            f"F-{i:05}", f"DEMO-{i % 300:04}", f"image-{i % 50:02}",
            rng.choice(["x86_64", "ppc64le", "s390x"]),
            rng.choice(["openssl", "curl", "glibc", "zlib", "kernel", "requests"]),
            rng.choice(["Production", "Staging", "Development"]),
            round(rng.uniform(0, 10), 1), round(rng.random() ** 3, 4),
            rng.random() < 0.1, rng.random() < 0.75, rng.random() < 0.4,
            first.isoformat(), "Resolved" if resolved else "Open",
            (first + timedelta(days=rng.randrange((today-first).days+1))).isoformat()
            if resolved else "",
        ])
    return validate(pd.DataFrame(rows, columns=COLUMNS))


def validate(frame: pd.DataFrame) -> pd.DataFrame:
    """Validate a current finding snapshot; reject conflicting identifiers."""
    missing = set(COLUMNS) - set(frame.columns)
    if missing:
        raise ValueError(f"Missing columns: {', '.join(sorted(missing))}")
    df = frame[COLUMNS].copy()
    for col in ["finding_id", "cve_id", "image", "architecture", "package", "environment"]:
        df[col] = df[col].astype("string").str.strip()
        if df[col].isna().any() or df[col].eq("").any():
            raise ValueError(f"Missing value in {col}")
    for col, upper in [("cvss", 10), ("epss", 1)]:
        df[col] = pd.to_numeric(df[col], errors="coerce")
        if not df[col].between(0, upper).all():
            raise ValueError(f"{col} must be between 0 and {upper}")
    for col in ["kev", "fix_available", "exposed"]:
        df[col] = df[col].astype(str).str.lower().str.strip().map(
            {"true": True, "false": False, "1": True, "0": False}
        )
        if df[col].isna().any():
            raise ValueError(f"Invalid boolean in {col}")
    if not df["status"].isin(["Open", "Resolved"]).all():
        raise ValueError("Status must be Open or Resolved")
    raw_resolved = df["resolved_date"].fillna("").astype(str).str.strip()
    for col in ["first_detected", "resolved_date"]:
        df[col] = pd.to_datetime(df[col], errors="coerce", format="ISO8601").dt.normalize()
    today = pd.Timestamp.today().normalize()
    if df["first_detected"].isna().any() or (df["first_detected"] > today).any():
        raise ValueError("Invalid first_detected date")
    resolved = df["status"].eq("Resolved")
    if (resolved & df["resolved_date"].isna()).any():
        raise ValueError("Resolved findings require a resolution date")
    if (~resolved & raw_resolved.ne("")).any():
        raise ValueError("Open findings must not have a resolution date")
    if ((df["resolved_date"] < df["first_detected"]) | (df["resolved_date"] > today)).any():
        raise ValueError("Invalid resolution date")
    df = df.drop_duplicates()
    if df["finding_id"].duplicated().any():
        raise ValueError("Conflicting duplicate finding IDs")
    return df.reset_index(drop=True)


def load_csv(file: BinaryIO) -> pd.DataFrame:
    """Read a bounded CSV upload."""
    return validate(pd.read_csv(file, nrows=100001).pipe(_limit))


def _limit(df: pd.DataFrame) -> pd.DataFrame:
    if len(df) > 100000:
        raise ValueError("Maximum 100,000 rows")
    return df
