from io import BytesIO

import pandas as pd
import pytest

from vulnsight import validation
from vulnsight.data import load_csv, sample_data, validate
from vulnsight.exports import safe_csv
from vulnsight.risk import enrich


def test_literal_csv(snapshot):
    df = load_csv(BytesIO(snapshot.to_csv(index=False).encode("utf-8-sig")))
    assert df.finding_id.tolist() == ["001", "1"]
    assert df.package.tolist() == ["007", "NA"]
    assert df.cve_id.unique().tolist() == ["CVE-2025-1234"]
    assert df.environment.tolist() == ["Production", "Staging"]


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\xff",
        b"kev,KEV\ntrue,false",
        b"extra\n1",
        b"kev\ntrue,false",
        b'kev\n"true',
        b"kev\n\x00",
    ],
)
def test_invalid_files(payload):
    with pytest.raises(ValueError):
        load_csv(BytesIO(payload))


@pytest.mark.parametrize(
    "changes",
    [{"cvss": v} for v in [True, "", 3.95, 6.95, 8.95, 10.1, -1, "NaN"]]
    + [{"epss": v} for v in [-0.01, 1.01, False, "inf", ""]]
    + [
        {"first_detected": v}
        for v in ["2024-01", "2024-01-01T00:00:00Z", "2025-02-29", "2999-01-01", ""]
    ]
    + [
        {"kev": "maybe"},
        {"fix_available": ""},
        {"exposed": "yes"},
        {"status": "Unknown"},
        {"cve_id": "INVALID"},
        {"cve_id": "CVE-2023-1"},
        {"environment": "prod"},
        {"status": "Resolved"},
        {"resolved_date": "2025-01-01"},
        {"status": "Resolved", "resolved_date": "2024-01-01"},
        {"status": "Resolved", "resolved_date": "2999-01-01"},
        {"image": "a" * 257},
    ],
)
def test_reject_invalid_snapshot(snapshot, changes):
    with pytest.raises(ValueError):
        load_csv(BytesIO(snapshot.assign(**changes).to_csv(index=False).encode()))


def test_limits(snapshot, monkeypatch):
    monkeypatch.setattr(validation, "MAX_ROWS", 1)
    with pytest.raises(ValueError, match="rows"):
        load_csv(BytesIO(safe_csv(snapshot)))
    monkeypatch.setattr(validation, "MAX_BYTES", 5)
    with pytest.raises(ValueError, match="MiB"):
        load_csv(BytesIO(safe_csv(snapshot)))


def test_headers_and_duplicates(snapshot):
    with pytest.raises(ValueError, match="No findings"):
        load_csv(BytesIO(safe_csv(snapshot.head(0))))
    with pytest.raises(ValueError, match="Missing columns"):
        validate(snapshot.drop(columns="package"))
    assert validate(pd.concat([snapshot, snapshot])).attrs["duplicates_removed"] == 2


def test_sample_catalogue():
    data = sample_data()
    pd.testing.assert_frame_equal(data, sample_data())
    assert data.cve_id.nunique() == 300
    assert data.groupby("cve_id")[["kev", "epss", "cvss"]].nunique().eq(1).all().all()
    pd.testing.assert_frame_equal(data, load_csv(BytesIO(safe_csv(enrich(data)))))


def test_bad_records_report_positions_without_raw_values(snapshot):
    raw = snapshot.assign(epss=["0.25", "private-text"]).to_csv(index=False)
    with pytest.raises(ValueError, match="epss.*records 2") as exc:
        load_csv(BytesIO(raw.encode()))
    assert "private-text" not in str(exc.value)


def test_empty_header_name():
    with pytest.raises(ValueError, match="Empty column"):
        load_csv(BytesIO(b"cvss,\n"))


def test_conflict_identifies_both_records(snapshot):
    with pytest.raises(ValueError, match="duplicate.*records 1, 2"):
        validate(snapshot.assign(finding_id="same"))
