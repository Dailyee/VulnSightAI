"""Synthetic finding snapshots with consistent vulnerability intelligence."""

import random
from datetime import date, timedelta

import pandas as pd

from .validation import COLUMNS, load_csv, validate

__all__ = ["COLUMNS", "load_csv", "sample_data", "validate"]


def sample_data(n: int = 2000, seed: int = 42) -> pd.DataFrame:
    """Generate fictional findings with repeatable per-ID scores for this snapshot."""
    rng = random.Random(seed)  # nosec B311
    today = date.today()
    catalogue = [
        (
            f"DEMO-{i:04}",
            round(rng.uniform(0, 10), 1),
            round(rng.random() ** 3, 4),
            rng.random() < 0.1,
            rng.choice(["openssl", "curl", "glibc", "zlib", "kernel", "requests"]),
        )
        for i in range(300)
    ]
    rows = []
    for i in range(n):
        cve, cvss, epss, kev, package = catalogue[i % len(catalogue)]
        first = today - timedelta(days=rng.randrange(90))
        resolved = rng.random() < 0.3
        rows.append(
            [
                f"F-{i:05}",
                cve,
                f"image-{rng.randrange(50):02}",
                rng.choice(["x86_64", "ppc64le", "s390x"]),
                package,
                rng.choice(["Production", "Staging", "Development"]),
                cvss,
                epss,
                kev,
                rng.random() < 0.75,
                rng.random() < 0.4,
                first.isoformat(),
                "Resolved" if resolved else "Open",
                (first + timedelta(days=rng.randrange((today - first).days + 1))).isoformat()
                if resolved
                else "",
            ]
        )
    return validate(pd.DataFrame(rows, columns=COLUMNS))
