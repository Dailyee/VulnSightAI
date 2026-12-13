from datetime import date

import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from vulnsight.analytics import (
    AGE_BUCKETS,
    asset_count,
    executive_summary,
    inspect_vulnerability,
    open_ages,
    risk_points,
)
from vulnsight.charts import COLORS, aging_chart, risk_scatter
from vulnsight.data import validate
from vulnsight.risk import enrich


@pytest.fixture
def findings(snapshot):
    return enrich(validate(snapshot), date(2025, 1, 10))


def test_age_boundaries_and_resolved_exclusion(findings):
    ages = [0, 7, 8, 30, 31, 60, 61, 90, 91, 400]
    frame = pd.concat([findings.head(1)] * len(ages), ignore_index=True).assign(age_days=ages)
    frame = pd.concat([frame, findings.assign(status="Resolved")])
    counts = open_ages(frame)
    assert counts.index.tolist() == AGE_BUCKETS
    assert counts["Critical"].tolist() == [2, 2, 2, 2, 2]
    bars = aging_chart(frame).data
    assert len(bars) == 1 and bars[0].marker.color == COLORS["Critical"]
    assert list(bars[0].y) == [2] * 5


def test_age_zero_fill(findings):
    assert open_ages(findings).sum(axis=1).tolist() == [1, 1, 0, 0, 0]
    assert open_ages(findings.assign(status="Resolved")).empty


def test_scatter_preserves_instance_counts_and_hover(findings):
    frame = findings.assign(status=["Open", "Resolved"])
    trace = risk_scatter(frame).data[0]
    assert list(trace.x) == [9.0] and list(trace.y) == [0.01]
    assert list(trace.customdata[0]) == ["CVE-2025-1234", "Critical", 2, 1, 2, "P1"]
    assert "EPSS %{y:.2%}" in trace.hovertemplate
    assert trace.marker.color == COLORS["Critical"]
    assert risk_points(frame.iloc[1:]).iloc[0].open_count == 0


def test_distinct_score_pairs_survive(findings):
    assert len(risk_points(findings.assign(epss=[0, 1]))) == 2
    assert len(risk_points(findings.assign(cve_id=["DEMO-0001", "DEMO-0002"]))) == 2


def test_summary_scope_and_priority(findings):
    result = executive_summary(findings)
    assert "2 of 2 (100.0%)" in result and "1 open P1" in result
    assert "9 days" in result
    assert executive_summary(findings.iloc[::-1]) == result
    assert "within their SLA" in executive_summary(findings.tail(1))
    assert "No open work" in executive_summary(findings.assign(status="Resolved"))
    assert "No findings" in executive_summary(findings.head(0))


def test_instances_do_not_inflate_asset_count(findings):
    frame = findings.assign(image="same", architecture="same", environment="Production")
    assert asset_count(frame) == 1
    assert asset_count(frame.assign(architecture=["a", "b"])) == 2
    assert len(inspect_vulnerability(frame, "CVE-2025-1234")) == 2
    assert inspect_vulnerability(frame, "DEMO-1234").empty


def upload(snapshot):
    app = AppTest.from_file("../app.py", default_timeout=12).run()
    app.file_uploader[0].upload(
        "snapshot.csv", snapshot.to_csv(index=False).encode(), "text/csv"
    ).run()
    assert not app.exception
    return app


def test_filters_reset_and_inspection(snapshot):
    app = upload(snapshot.assign(cve_id=["DEMO-0001", "DEMO-0002"]))
    assert "includes synthetic IDs" in " ".join(m.value for m in app.markdown)
    app.selectbox(key="inspect_id").select("DEMO-0002").run()
    assert app.selectbox(key="inspect_finding").value == "1"
    app.multiselect(key="environment").select("Production").run()
    assert not app.exception
    assert app.selectbox(key="inspect_id").options == ["DEMO-0001"]
    assert app.selectbox(key="inspect_finding").value == "001"
    assert app.dataframe[-1].value.finding_id.tolist() == ["001"]
    assert "1 of 1 (100.0%)" in " ".join(m.value for m in app.markdown)
    app.text_input(key="query").set_value("test").run()
    next(b for b in app.button if b.label == "Reset all filters").click().run()
    assert app.metric[0].value == "2" and app.text_input[0].value == ""
    assert len(app.selectbox(key="inspect_id").options) == 2


def test_resolved_selection_and_conflicts(snapshot):
    app = upload(
        snapshot.assign(status=["Open", "Resolved"], resolved_date=["", "2025-01-04"], epss=[0, 1])
    )
    assert any("Intelligence differs" in w.value for w in app.warning)
    app.multiselect(key="status").select("Resolved").run()
    assert not app.exception and not app.warning
    assert any("No open findings to age" in item.value for item in app.info)
    assert "No open work" in " ".join(m.value for m in app.markdown)
    assert app.selectbox(key="inspect_finding").value == "1"


def test_date_filter_propagates_to_charts_and_details(snapshot):
    import json

    app = upload(snapshot.assign(cve_id=["DEMO-0001", "DEMO-0002"]))
    day = date(2025, 1, 3)
    app.date_input(key="dates").set_value((day, day)).run()
    assert not app.exception
    assert app.metric[0].value == "1"
    assert app.selectbox(key="inspect_id").options == ["DEMO-0002"]
    figures = [json.loads(element.proto.spec) for element in app.get("plotly_chart")]
    assert figures[0]["data"][0]["customdata"] == [["DEMO-0002", "Critical", 1, 1, 1, "P2"]]
    assert sum(figures[1]["data"][0]["y"]) == 1
    assert "No open findings are P1" in " ".join(m.value for m in app.markdown)
    assert all(table.value.finding_id.tolist() == ["1"] for table in app.dataframe)
