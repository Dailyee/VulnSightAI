"""Strict validation of a single finding snapshot."""

import csv
from datetime import date
from io import StringIO
from typing import BinaryIO

import pandas as pd

COLUMNS = [
    "finding_id",
    "cve_id",
    "image",
    "architecture",
    "package",
    "environment",
    "cvss",
    "epss",
    "kev",
    "fix_available",
    "exposed",
    "first_detected",
    "status",
    "resolved_date",
]
DERIVED = {"severity", "priority", "reason", "age_days", "sla_days", "overdue"}
MAX_ROWS = 100_000
MAX_BYTES = 20 * 1024 * 1024
MAX_FIELD = 256


def load_csv(file: BinaryIO) -> pd.DataFrame:
    """Read literal fields, rejecting ambiguous headers before type inference."""
    raw = file.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Upload a CSV of at most 20 MiB.")
    if b"\x00" in raw:
        raise ValueError("Remove null characters and save as UTF-8.")
    try:
        reader = csv.reader(StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
        header = [name.strip().lower() for name in next(reader, [])]
        if not header:
            raise ValueError(
                "The file is empty. Download the CSV template for the required columns."
            )
        if "" in header:
            raise ValueError("Empty column name. Check the header for trailing commas.")
        if len(header) != len(set(header)):
            raise ValueError("Duplicate column names. Include each column once.")
        if set(header) - set(COLUMNS) - DERIVED:
            raise ValueError("Unexpected columns. Use the CSV template.")
        rows = []
        for row in reader:
            if not row:
                continue
            if len(rows) >= MAX_ROWS:
                raise ValueError("Maximum 100,000 rows.")
            if len(row) != len(header):
                raise ValueError(f"Wrong number of fields near line {reader.line_num}.")
            if any(len(value) > MAX_FIELD for value in row):
                raise ValueError(
                    f"Line {reader.line_num} exceeds {MAX_FIELD} characters in a field."
                )
            rows.append(row)
    except UnicodeDecodeError:
        raise ValueError("Save the CSV using UTF-8 encoding.") from None
    except csv.Error:
        raise ValueError("Malformed CSV. Check quoting and field lengths.") from None
    return validate(pd.DataFrame(rows, columns=header))


def _reject(invalid: pd.Series, message: str) -> None:
    """Locate errors by 1-based data record, without echoing untrusted values."""
    failures = invalid.index[invalid]
    if len(failures):
        examples = ", ".join(str(i + 1) for i in failures[:3])
        raise ValueError(f"{message} Check data records {examples} (header excluded).")


def validate(frame: pd.DataFrame) -> pd.DataFrame:
    """Canonicalize fields and reject ambiguous or inconsistent snapshots."""
    if not frame.columns.is_unique:
        raise ValueError("Duplicate column names.")
    missing = set(COLUMNS) - set(frame.columns)
    if missing:
        raise ValueError(f"Missing columns: {', '.join(sorted(missing))}")
    if frame.empty:
        raise ValueError("No findings. Add at least one data row below the header.")
    if len(frame) > MAX_ROWS:
        raise ValueError("Maximum 100,000 rows.")
    df = frame[COLUMNS].reset_index(drop=True).copy()
    for col in COLUMNS:
        if col in ("first_detected", "resolved_date") and pd.api.types.is_datetime64_any_dtype(
            df[col]
        ):
            if (
                df[col].dt.tz is not None
                or (df[col].dropna().dt.normalize() != df[col].dropna()).any()
            ):
                raise ValueError(f"Use YYYY-MM-DD for {col}.")
            df[col] = df[col].dt.strftime("%Y-%m-%d")
        df[col] = df[col].astype("string").fillna("").str.strip()
        if col != "resolved_date":
            _reject(df[col].eq(""), f"Missing value in {col}.")
        if df[col].str.len().gt(MAX_FIELD).any() or df[col].str.contains(r"[\x00-\x1f\x7f]").any():
            raise ValueError(f"Invalid length or control character in {col}.")
    df["cve_id"] = df["cve_id"].str.upper()
    _reject(
        ~df["cve_id"].str.fullmatch(r"(?:CVE-[0-9]{4}-[0-9]{4,}|DEMO-[0-9]{4,})"),
        "Use CVE-YYYY-NNNN or DEMO-NNNN identifiers (at least four digits).",
    )
    for col, choices in {
        "environment": ["Production", "Staging", "Development"],
        "status": ["Open", "Resolved"],
    }.items():
        df[col] = df[col].str.capitalize()
        _reject(~df[col].isin(choices), f"Allowed {col} values are {', '.join(choices)}.")
    for col, upper, pattern in [
        ("cvss", 10, r"[0-9]+(?:\.[0-9])?"),
        ("epss", 1, r"(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?"),
    ]:
        message = (
            "Invalid cvss. Use a number with at most one decimal place."
            if col == "cvss"
            else "Invalid epss. Use a fraction between 0 and 1."
        )
        _reject(~df[col].str.fullmatch(pattern), message)
        df[col] = pd.to_numeric(df[col], errors="coerce").astype("float64")
        _reject(~df[col].between(0, upper), f"{col} must be between 0 and {upper}.")
    for col in ["kev", "fix_available", "exposed"]:
        values = df[col].str.lower().map({"true": True, "false": False, "1": True, "0": False})
        _reject(values.isna(), f"Invalid boolean in {col}. Use true or false.")
        df[col] = values.astype(bool)
    resolved = df["status"].eq("Resolved")
    _reject(
        resolved != df["resolved_date"].ne(""),
        "Provide resolved_date for resolved findings and leave it empty for open ones.",
    )
    today = date.today().isoformat()
    for col in ["first_detected", "resolved_date"]:
        values = df[col][df[col].ne("")]
        dates = pd.to_datetime(values, format="%Y-%m-%d", errors="coerce")
        _reject(
            ~values.str.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
            | ~values.between("1900-01-01", today)
            | dates.isna(),
            f"Invalid {col}. Use YYYY-MM-DD between 1900-01-01 and today.",
        )
        df[col] = dates.reindex(df.index)
    _reject(df["resolved_date"] < df["first_detected"], "Resolution cannot precede detection.")
    df = df.drop_duplicates()
    _reject(df["finding_id"].duplicated(keep=False), "Conflicting duplicate finding IDs.")
    df = df.reset_index(drop=True)
    df.attrs["duplicates_removed"] = len(frame) - len(df)
    return df
