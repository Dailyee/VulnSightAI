import pandas as pd
import pytest

from vulnsight.data import sample_data


@pytest.fixture
def snapshot() -> pd.DataFrame:
    return sample_data(2).assign(
        finding_id=["001", "1"],
        cve_id=["cve-2025-1234", "CVE-2025-1234"],
        environment=["production", "Staging"],
        package=["007", "NA"],
        cvss=9.0,
        epss=0.01,
        kev=False,
        exposed=True,
        fix_available=True,
        first_detected=["2025-01-01", "2025-01-03"],
        status="Open",
        resolved_date="",
    )
