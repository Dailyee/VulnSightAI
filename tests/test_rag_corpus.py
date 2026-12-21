"""Offline tests of vendor provenance, chunk identities and evaluation arithmetic."""

import hashlib
import json
from unittest.mock import Mock, patch

import pytest

pytest.importorskip("langchain_text_splitters")
pytest.importorskip("pinecone")

from vulnsight.rag.advisories import fetch_advisory, normalize_advisory
from vulnsight.rag.corpus import ADVISORIES, STARTER_CVES, advisory_url, source_allowed
from vulnsight.rag.evaluate import CASES, Case, evaluate, nvd
from vulnsight.rag.ingest import chunk_record
from vulnsight.rag.pipeline import answer_question
from vulnsight.rag.store import Evidence

NOTICE = "USN-6409-1"
CVE = "CVE-2023-4911"
URL = advisory_url(NOTICE)


def fixture(notice=NOTICE):
    return {
        "id": notice,
        "upstream": list(ADVISORIES[notice]),
        "summary": "Synthetic vendor package notice",
        "details": "Example fixture, not an actual vendor statement.",
        "modified": "2024-01-01",
        "references": [{"url": advisory_url(notice)}],
        "affected": [
            {
                "package": {"ecosystem": "Ubuntu:fixture", "name": "fixture"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "9.9-fixture"}]}],
            }
        ],
    }


@pytest.mark.parametrize("notice", ADVISORIES)
def test_vendor_record_verifies_links_and_versions(notice):
    data = fixture(notice)
    records = normalize_advisory(notice, data)
    assert {r["cve_id"] for r in records} == set(ADVISORIES[notice])
    assert all(r["source_url"] == advisory_url(notice) for r in records)
    assert "Ubuntu:fixture / fixture: fixed versions 9.9-fixture" in records[0]["text"]


@pytest.mark.parametrize(
    "change",
    [
        {"id": "wrong"},
        {"upstream": []},
        {"references": []},
        {"withdrawn": "2024-01-01"},
    ],
)
def test_vendor_provenance_rejects_invalid_record(change):
    with pytest.raises(ValueError):
        normalize_advisory(NOTICE, fixture() | change)


def test_fetch_fixed_endpoint():
    resp = Mock(status_code=200)
    resp.iter_content.return_value = [json.dumps(fixture()).encode()]
    with patch("vulnsight.rag.advisories.requests.get") as get:
        get.return_value.__enter__.return_value = resp
        assert fetch_advisory(NOTICE)[0]["source_url"] == URL
        assert get.call_args.args[0] == f"https://api.osv.dev/v1/vulns/{NOTICE}"
        assert get.call_args.kwargs["allow_redirects"] is False
        with pytest.raises(ValueError):
            fetch_advisory("https://private.example")
        assert get.call_count == 1


def test_vendor_and_nvd_chunk_ids_are_distinct_and_stable():
    vendor = normalize_advisory(NOTICE, fixture())[0]
    upstream = vendor | {"source_url": nvd(CVE)}
    first = chunk_record(upstream)[0]
    assert first["_id"] == hashlib.sha256(f"{CVE}:0".encode()).hexdigest()
    assert chunk_record(vendor) == chunk_record(vendor)
    assert chunk_record(vendor)[0]["_id"] != first["_id"]
    assert "advisory-wide" in chunk_record(vendor)[0]["chunk_text"]


def evidence(url=URL, cve=CVE, id="one"):
    return Evidence(id, cve, "fixture", url, "Synthetic evidence", "today", 0.9)


def test_vendor_citation_accepted_and_wrong_cve_rejected():
    assert source_allowed(CVE, URL)
    assert not source_allowed("CVE-2024-6387", URL)
    retriever, generator = Mock(), Mock()
    retriever.search.return_value = [evidence(), evidence("https://evil.example", id="two")]
    generator.generate.return_value = json.dumps({"answer": "Fixture [SOURCE-1]", "citations": [1]})
    result = answer_question(CVE, retriever, generator)
    assert result.grounded and len(result.evidence) == 1
    assert URL in generator.generate.call_args.args[0]


def test_evaluation_arithmetic_and_missing_no_generation():
    positive = Case("vendor", CVE, CVE, (URL,))
    missing = Case("missing", "CVE-2099-99999", "CVE-2099-99999", abstain=True, no_generation=True)
    retriever, generator = Mock(), Mock()
    retriever.search.side_effect = [[evidence(nvd(CVE), id="nvd"), evidence()], []]
    generator.generate.return_value = json.dumps({"answer": "Fixture [SOURCE-2]", "citations": [2]})
    report = evaluate(retriever, generator, (positive, missing))
    assert report["expected_source_hit_rate"] == 1
    assert report["mean_reciprocal_rank"] == 0.5
    assert report["expected_source_citation_rate"] == 1
    assert report["negative_abstention_rate"] == 1
    assert report["missing_context_no_generation_rate"] == 1
    assert report["generation_calls"] == 1
    assert report["human_review_required"]


def test_retrieval_only_reports_no_generation_metrics():
    retriever = Mock()
    retriever.search.return_value = [evidence(nvd(CVE))]
    case = Case("vendor", CVE, CVE, (URL,))
    report = evaluate(retriever, None, (case,))
    assert report["expected_cve_hit_rate"] == 1
    assert report["expected_source_hit_rate"] == 0
    assert report["citation_id_valid_rate"] is None
    assert report["generation_calls"] == 0


def test_catalog_golden_cases_have_known_sources():
    assert len(CASES) == 11
    assert all(case.cve in STARTER_CVES for case in CASES if not case.abstain)
    assert all(source_allowed(case.cve, url) for case in CASES for url in case.expected_urls)
