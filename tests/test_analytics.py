from datetime import date

from vulnsight.analytics import daily_counts, risk_queue, search, summarize, within_sla
from vulnsight.data import validate
from vulnsight.risk import enrich


def test_counts(snapshot):
    df = enrich(validate(snapshot), date(2025, 1, 10))
    assert summarize(df) == {
        "Findings": 2,
        "Unique CVEs": 1,
        "Open critical": 2,
        "Open KEV": 0,
        "Open with fix": 2,
        "Overdue open": 1,
    }
    assert daily_counts(df, "first_detected").findings.tolist() == [1, 0, 1]
    assert within_sla(df) == 50
    assert within_sla(df.head(0)) is None
    assert risk_queue(df.iloc[::-1]).finding_id.tolist() == ["001", "1"]


def test_open_only(snapshot):
    df = enrich(
        validate(
            snapshot.assign(status=["Resolved", "Open"], resolved_date=["2025-02-01", ""], kev=True)
        )
    )
    assert summarize(df)["Open KEV"] == 1
    assert summarize(df)["Open critical"] == 1
    assert risk_queue(df).finding_id.tolist() == ["1"]


def test_search(snapshot):
    assert search(snapshot, ".*").empty
    assert len(search(snapshot, "cVe-")) == 2
    assert len(search(snapshot, " 007 ")) == 1


def test_severity_colors_and_limit():
    from vulnsight.charts import COLORS, asset_chart, severity_chart
    from vulnsight.data import sample_data

    df = enrich(sample_data())
    filtered = df[df.severity.isin(["Low", "Critical"])]
    pie = severity_chart(filtered).data[0]
    assert list(pie.labels) == ["Critical", "Low"]
    assert list(pie.marker.colors) == [COLORS["Critical"], COLORS["Low"]]
    traces = asset_chart(filtered, "image", 10).data
    assert len({item for trace in traces for item in trace.y}) == 10
    assert all(trace.marker.color == COLORS[trace.name] for trace in traces)
