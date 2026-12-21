"""Dashboard tests run without optional RAG packages or provider credentials."""

import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from vulnsight.evaluation_report import metrics, outcome, parse_report


@pytest.fixture(autouse=True)
def isolate_reports(tmp_path, monkeypatch):
    monkeypatch.setattr("vulnsight.evaluation_report.REPORT_ROOT", tmp_path)
    monkeypatch.delenv("VULNSIGHT_AUTOLOAD_REPORTS", raising=False)


def sample(rag=True):
    base = {
        "id": "fixture",
        "expected_abstain": False,
        "expected_no_generation": False,
        "question": "Example?",
        "error": None,
        "total_seconds": 3,
        "retrieval_seconds": 1,
        "generation_seconds": 2 if rag else None,
        "generation_calls": int(rag),
        "expected_cve_retrieved": True,
        "expected_source_hit": True,
        "reciprocal_rank": 1,
        "expected_source_recall": 1,
    }
    if rag:
        base.update(
            citation_ids_valid=True,
            expected_source_cited=True,
            answer="Example [SOURCE-1]",
            cited_evidence=[{"id": 1, "url": "https://example.org", "text": "Fixture text"}],
        )
    negative = base | {"id": "refusal", "expected_abstain": True, "abstained": False}
    return {
        "mode": "rag" if rag else "retrieval",
        "top_k": 5,
        "cases": 2,
        "results": [base, negative],
    }


def app():
    return AppTest.from_file(
        str(Path(__file__).resolve().parents[1] / "pages/02_RAG_Evaluation.py"), default_timeout=10
    ).run()


def test_dashboard_review_and_filter():
    page = app()
    assert not page.exception
    page.file_uploader[0].upload(
        "rag.json", json.dumps(sample()).encode(), "application/json"
    ).run()
    assert not page.exception
    assert page.metric[0].value == "2"
    assert page.metric[10].value == "0/1 · 0.0%"
    page.multiselect[0].select("Review response").run()
    assert page.metric[0].value == "1"
    page.radio[0].set_value("Pass").run()
    assert page.dataframe[0].value["Review"].tolist() == ["Pass"]
    assert page.metric[10].value == "0/1 · 0.0%"
    assert any("Fixture text" in t.value for t in page.text)
    assert not page.exception


def test_retrieval_and_invalid_upload():
    page = app()
    page.file_uploader[0].upload("broken.json", b"", "application/json").run()
    assert page.error and not page.exception
    page.file_uploader[0].clear().run()
    page.file_uploader[0].upload(
        "retrieval.json", json.dumps(sample(False)).encode(), "application/json"
    ).run()
    assert not page.exception and len(page.metric) == 8
    assert page.metric[3].value == "0"
    page.file_uploader[0].clear().upload(
        "retrieval.json", json.dumps(sample(False)).encode(), "application/json"
    ).upload("rag.json", json.dumps(sample()).encode(), "application/json").run()
    page.selectbox[0].select("2. rag.json").run()
    assert len(page.metric) == 12 and not page.exception


def test_empty_checkpoint():
    page = app()
    partial = sample() | {"cases": 0, "results": [], "complete": False, "cases_requested": 11}
    page.file_uploader[0].upload(
        "checkpoint.json", json.dumps(partial).encode(), "application/json"
    ).run()
    assert page.warning and not page.exception and not page.metric


@pytest.mark.parametrize(
    "change",
    [
        {"total_seconds": -1},
        {"retrieval_seconds": float("nan")},
        {"expected_urls": 123},
        {"id": "refusal"},
        {"cited_evidence": [False]},
    ],
)
def test_bad_case(change):
    report = sample()
    report["results"][0].update(change)
    with pytest.raises(ValueError):
        parse_report(json.dumps(report).encode())


def test_error_denominator_and_abstention():
    rows = sample()["results"]
    rows[0]["error"] = "Timeout"
    rows[1].update(
        abstained=True,
        expected_no_generation=True,
        generation_calls=0,
        correctly_skipped_generation=True,
    )
    assert outcome(rows[0], True) == "Provider error"
    assert metrics(rows, True)["CVE retrieved"] == "0/1 · 0.0%"
    assert metrics(rows, True)["Strict abstention"] == "1/1 · 100.0%"


def test_local_reports_refresh_and_switch(tmp_path):
    checkpoint = tmp_path / "rag-eval-progress.json"
    checkpoint.write_text(json.dumps(sample() | {"complete": False, "cases_requested": 11}))
    (tmp_path / "retrieval-eval.json").write_text(json.dumps(sample(False)))
    (tmp_path / "quick-rag-eval.json").write_text(json.dumps(sample()))
    page = app()
    assert not page.exception and page.warning
    assert page.selectbox[0].value == "Local · rag-eval-progress.json"
    assert len(page.selectbox[0].options) == 3
    updated = sample()
    updated["results"][0]["total_seconds"] = 7
    checkpoint.write_text(json.dumps(updated))
    page.button[0].click().run()
    assert not page.exception and not page.warning
    assert page.metric[2].value == "5.00 s"
    page.selectbox[0].select("Local · retrieval-eval.json").run()
    assert len(page.metric) == 8


def test_invalid_local_file_does_not_block_valid_report(tmp_path):
    (tmp_path / "rag-eval-progress.json").write_bytes(b"")
    (tmp_path / "quick-rag-eval.json").write_text(json.dumps(sample()))
    page = app()
    assert not page.exception and page.warning and page.metric
    assert page.selectbox[0].value == "Local · quick-rag-eval.json"


def test_only_named_regular_reports_and_opt_out(tmp_path, monkeypatch):
    other = tmp_path / "unrelated.json"
    other.write_text(json.dumps(sample()))
    (tmp_path / "retrieval-eval.json").symlink_to(other)
    assert not app().metric
    (tmp_path / "rag-eval-progress.json").write_text(json.dumps(sample()))
    monkeypatch.setenv("VULNSIGHT_AUTOLOAD_REPORTS", "false")
    assert not app().metric
