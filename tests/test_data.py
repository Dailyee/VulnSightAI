import pandas as pd
import pytest

from vulnsight.data import sample_data, validate
from vulnsight.risk import enrich, safe_csv


def test_sample():
    df = sample_data()
    assert len(df) == 2000
    assert df["finding_id"].is_unique
    assert len(enrich(df)) == len(df)


def test_duplicate():
    df = sample_data(2)
    assert len(validate(pd.concat([df, df]))) == 2
    df.loc[1, "finding_id"] = df.loc[0, "finding_id"]
    with pytest.raises(ValueError, match="duplicate"):
        validate(df)


def test_invalid_score():
    df = sample_data(1)
    df.loc[0, "cvss"] = 11
    with pytest.raises(ValueError, match="cvss"):
        validate(df)


def test_known_exploitation():
    df = sample_data(1)
    df.loc[0, "kev"] = True
    assert enrich(df).iloc[0]["priority"] == "P1"


def test_export():
    assert b"'=1+1" in safe_csv(pd.DataFrame({"x": ["=1+1"]}))
