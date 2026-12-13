from io import BytesIO

import pandas as pd
import pytest

from vulnsight.data import load_csv, validate
from vulnsight.exports import safe_csv, spreadsheet_safe


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@", "  =", "\t+"])
def test_spreadsheet_text(prefix):
    value = prefix + "1"
    frame = pd.DataFrame({"text": [value], "score": [1.5]})
    assert spreadsheet_safe(frame).text.iloc[0] == "'" + value
    assert ("'" + value).encode() in safe_csv(frame)
    assert frame.text.iloc[0] == value


def test_export_roundtrip(snapshot):
    df = validate(snapshot.assign(epss=[0.000001, 1.0]))
    pd.testing.assert_frame_equal(load_csv(BytesIO(safe_csv(df))), df)
