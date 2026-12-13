"""Spreadsheet-safe text for downloads and interactive table copy paths."""

import pandas as pd


def spreadsheet_safe(frame: pd.DataFrame) -> pd.DataFrame:
    df = frame.copy()
    for col in df.select_dtypes(include=["object", "string"]).columns:
        df[col] = df[col].map(
            lambda v: (
                "'" + v if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@")) else v
            )
        )
    return df


def safe_csv(frame: pd.DataFrame) -> bytes:
    return spreadsheet_safe(frame).to_csv(index=False, date_format="%Y-%m-%d").encode("utf-8")
