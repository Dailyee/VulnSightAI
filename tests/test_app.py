from pathlib import Path

from streamlit.testing.v1 import AppTest

from vulnsight.data import sample_data
from vulnsight.exports import safe_csv


def test_application_shell():
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py")).run()
    assert not app.exception
    assert app.title[0].value == "VulnSight AI"


def test_filters_and_search():
    app = AppTest.from_file("../app.py", default_timeout=10).run()
    app.file_uploader[0].upload("test.csv", safe_csv(sample_data()), "text/csv").run()
    app.multiselect(key="environment").select("Production").run()
    assert app.dataframe[0].value.environment.eq("Production").all()
    app.multiselect(key="status").select("Resolved").run()
    assert app.metric[2].value == "0"
    assert app.metric[7].value == "N/A"
    app.text_input(key="query").set_value("no-match").run()
    assert any("No matches" in e.value for e in app.info)
    next(b for b in app.button if b.label == "Clear search").click().run()
    assert app.text_input[0].value == ""
    app.date_input[0].set_value((app.date_input[0].value[0],)).run()
    assert not app.metric and "both dates" in app.info[0].value
    next(b for b in app.button if b.label == "Reset all filters").click().run()
    assert app.metric[0].value == "2,000"
    assert not app.exception


def test_upload_and_recovery(snapshot):
    app = AppTest.from_file("../app.py", default_timeout=10).run()
    app.file_uploader[0].upload(
        "empty.csv", snapshot.head(0).to_csv(index=False).encode(), "text/csv"
    ).run()
    assert not app.exception and "No findings" in app.error[0].value
    app.file_uploader[0].clear().run()
    app.file_uploader[0].upload(
        "valid.csv", snapshot.to_csv(index=False).encode(), "text/csv"
    ).run()
    assert not app.exception and not app.error
    assert [m.value for m in app.metric[:2]] == ["2", "1"]
    assert app.dataframe[1].value.priority.tolist() == ["P1", "P2"]
    app.multiselect(key="environment").select("Production").run()
    assert app.metric[0].value == "1"
    app.multiselect(key="status").select("Open").run()
    assert not app.exception


def test_single_date_and_safe_table(snapshot):
    app = AppTest.from_file("../app.py", default_timeout=10).run()
    raw = snapshot.head(1).assign(package="=1+1").to_csv(index=False).encode()
    app.file_uploader[0].upload("single.csv", raw, "text/csv").run()
    assert not app.exception
    assert app.dataframe[0].value.package.iloc[0] == "'=1+1"
    assert app.dataframe[0].value.epss.iloc[0] == 0.01
    assert app.metric[0].value == "1"


def test_empty_filter_intersection(snapshot):
    app = AppTest.from_file("../app.py", default_timeout=10).run()
    raw = snapshot.assign(cvss=[9.0, 2.0]).to_csv(index=False).encode()
    app.file_uploader[0].upload("two.csv", raw, "text/csv").run()
    app.multiselect(key="environment").select("Production").run()
    app.multiselect(key="severity").select("Low").run()
    assert not app.exception and not app.metric
    assert "No findings" in app.warning[0].value


def test_upload_required_and_removal_clears_results(snapshot, monkeypatch):
    def forbid_demo():
        raise AssertionError("The dashboard must never generate demo findings")

    monkeypatch.setattr("vulnsight.data.sample_data", forbid_demo)
    app = AppTest.from_file("../app.py", default_timeout=10).run()

    def assert_empty():
        assert not app.exception
        assert not app.metric and not app.dataframe and not app.tabs
        assert not app.multiselect and not app.get("plotly_chart")
        assert len(app.get("download_button")) == 1

    assert_empty()
    app.file_uploader[0].upload("valid.csv", safe_csv(snapshot), "text/csv").run()
    assert app.metric[0].value == "2"
    app.file_uploader[0].clear().run()
    assert_empty()
    app.file_uploader[0].upload("invalid.csv", b"bad_header\n", "text/csv").run()
    assert app.error
    assert_empty()


def test_reset_sends_defaults_to_browser_and_keeps_upload(snapshot):
    from datetime import date

    data = snapshot.assign(
        cve_id=["DEMO-0001", "DEMO-0002"],
        architecture=["arm", "x86_64"],
        image=["one", "two"],
        cvss=[3.0, 9.0],
    )
    app = AppTest.from_file("../app.py", default_timeout=10).run()
    app.file_uploader[0].upload("two.csv", safe_csv(data), "text/csv").run()
    for control, choice in zip(
        app.multiselect, ["Staging", "x86_64", "Critical", "Open", "two"], strict=True
    ):
        control.select(choice)
    day = date(2025, 1, 3)
    app.date_input[0].set_value((day, day))
    app.radio[0].set_value(20)
    app.text_input[0].set_value("NA").run()
    assert app.metric[0].value == "1"
    assert app.selectbox(key="inspect_id").value == "DEMO-0002"
    next(b for b in app.button if b.label == "Reset all filters").click().run()
    assert not app.exception and not app.warning
    assert all(control.value == [] for control in app.multiselect)
    assert app.date_input[0].value == (date(2025, 1, 1), day)
    assert app.text_input[0].value == ""
    assert app.radio[0].value == 10
    assert app.selectbox(key="inspect_id").value == "DEMO-0001"
    assert app.selectbox(key="inspect_finding").value == "001"
    assert app.metric[0].value == "2"
    assert len(app.dataframe[0].value) == 2
    # A server-only reset leaves old values visible in a mounted browser widget.
    for widget in [*app.multiselect, *app.date_input, *app.text_input, *app.radio, *app.selectbox]:
        assert widget.proto.set_value, widget.label
    app.multiselect(key="environment").select("Production").run()
    assert app.dataframe[0].value.finding_id.tolist() == ["001"]


def test_reset_refreshes_chart_widgets_even_when_data_is_unchanged(snapshot):
    app = AppTest.from_file("../app.py", default_timeout=10).run()
    app.file_uploader[0].upload("data.csv", safe_csv(snapshot), "text/csv").run()
    before = [chart.proto.id for chart in app.get("plotly_chart")]
    next(b for b in app.button if b.label == "Reset all filters").click().run()
    after = [chart.proto.id for chart in app.get("plotly_chart")]
    assert not app.exception
    assert len(before) == len(after) > 0
    assert set(before).isdisjoint(after)
