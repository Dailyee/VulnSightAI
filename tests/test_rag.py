"""Offline RAG regression tests; no paid calls or real Bob processes."""

import json
import subprocess
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

pytest.importorskip("langchain_text_splitters")
pytest.importorskip("pinecone")

from pinecone.models.documents.document import Document

from vulnsight.rag.bob import BobError, BobProvider, parse_classic_response, parse_response
from vulnsight.rag.config import Settings
from vulnsight.rag.ingest import chunk_record, fetch_public_record
from vulnsight.rag.pipeline import answer_question
from vulnsight.rag.store import Evidence, PineconeStore

CVE = "CVE-2024-1234"
URL = f"https://nvd.nist.gov/vuln/detail/{CVE}"


def record():
    return {
        "cve_id": CVE,
        "source_url": URL,
        "title": "Test record",
        "text": "Fictional test evidence. " * 200,
        "modified": "2024-01-01",
        "retrieved_at": "2024-01-02",
    }


def hit():
    return Evidence("chunk-1", CVE, "Test record", URL, "Fictional fixture.", "today", 0.9)


def test_nvd_normalization_and_provenance():
    response = Mock(status_code=200)
    response.json.return_value = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": CVE,
                    "lastModified": "2024-01-01",
                    "descriptions": [{"lang": "en", "value": "Fictional fixture."}],
                }
            }
        ]
    }
    with patch("vulnsight.rag.ingest.requests.get", return_value=response) as get:
        result = fetch_public_record(CVE.lower())
    assert result["source_url"] == URL
    assert get.call_args.kwargs["params"] == {"cveId": CVE}
    assert get.call_args.kwargs["allow_redirects"] is False


def test_invalid_cve_never_calls_network():
    with patch("vulnsight.rag.ingest.requests.get") as get, pytest.raises(ValueError):
        fetch_public_record("https://example.com")
    get.assert_not_called()


def test_chunking_stable_ids():
    chunks = chunk_record(record())
    assert len(chunks) > 1
    assert chunks == chunk_record(record())
    assert len({c["_id"] for c in chunks}) == len(chunks)
    assert all(c["source_url"] == URL and len(c["chunk_text"]) <= 1250 for c in chunks)


def test_pinecone_document_api():
    client = Mock()
    docs = client.index.return_value.documents
    docs.upsert.return_value.upserted_count = 1
    docs.search.return_value.matches = [
        Document(
            {
                "_id": "a",
                "_score": 0.8,
                "cve_id": CVE,
                "title": "Test",
                "source_url": URL,
                "chunk_text": "Evidence",
                "modified": "2024",
            }
        )
    ]
    store = PineconeStore(Settings("test"), client)
    store.create_index()
    schema = client.indexes.create.call_args.kwargs["schema"]
    assert "embed" in schema["fields"]["chunk_text"]
    assert store.upsert(chunk_record(record())[:1]) == 1
    assert store.search("question", 4, [CVE])[0].source_url == URL
    kwargs = docs.search.call_args.kwargs
    assert kwargs["filter"] == {"cve_id": {"$in": [CVE]}}
    assert kwargs["score_by"][0]["type"] == "embed"


def test_valid_answer_and_citations():
    retriever = Mock()
    retriever.search.return_value = [hit()]
    generator = Mock()
    generator.generate.return_value = json.dumps(
        {"answer": "Fixture claim [SOURCE-1]", "citations": [1]}
    )
    result = answer_question(CVE, retriever, generator)
    assert result.grounded and result.cited_ids == (1,)
    assert "Fictional fixture" in generator.generate.call_args.args[0]


@pytest.mark.parametrize(
    "raw",
    [
        "not json",
        '{"answer":"claim [SOURCE-2]","citations":[2]}',
        '{"answer":"claim","citations":[1]}',
        '{"answer":"claim [SOURCE-1]","citations":[true]}',
    ],
)
def test_invalid_answer_abstains(raw):
    retriever, generator = Mock(), Mock()
    retriever.search.return_value = [hit()]
    generator.generate.return_value = raw
    assert not answer_question(CVE, retriever, generator).grounded


def test_missing_cve_abstains_without_bob():
    retriever, generator = Mock(), Mock()
    retriever.search.return_value = [hit()]
    result = answer_question("CVE-2025-9876", retriever, generator)
    assert not result.grounded
    generator.generate.assert_not_called()


def test_bob_parser_and_isolation(monkeypatch):
    monkeypatch.setenv("PINECONE_API_KEY", "secret")
    monkeypatch.setenv("GITHUB_TOKEN", "secret")
    output = json.dumps({"type": "result", "status": "success", "last_message": "answer"})

    def run(cmd, **kwargs):
        assert "--disable-mcp" in cmd and "--trust" not in cmd
        assert "PINECONE_API_KEY" not in kwargs["env"]
        assert "GITHUB_TOKEN" not in kwargs["env"]
        assert kwargs["env"]["BOB_API_KEY"] == "test"
        assert Path(kwargs["cwd"]).is_dir()
        assert Path(kwargs["env"]["HOME"]).parent == Path(kwargs["cwd"])
        assert kwargs["stdin"] == subprocess.DEVNULL
        assert kwargs["timeout"] == 180
        return subprocess.CompletedProcess(cmd, 0, output, "")

    with (
        patch("vulnsight.rag.bob.which", return_value="/usr/bin/bob"),
        patch("vulnsight.rag.bob.subprocess.run", side_effect=run) as process,
    ):
        assert (
            BobProvider(
                Settings("test", bob_key="test", bob_enabled=True, bob_cli_mode="run")
            ).generate("public question")
            == "answer"
        )
        assert not Path(process.call_args.kwargs["cwd"]).exists()
    assert parse_response('{"type":"progress"}\n' + output) == "answer"


def test_bob_rejects_failed_result_and_timeout():
    with pytest.raises(BobError):
        parse_response('{"type":"result","status":"failed","message":"secret"}')
    with (
        patch("vulnsight.rag.bob.which", return_value="/usr/bin/bob"),
        patch("vulnsight.rag.bob.subprocess.run", side_effect=subprocess.TimeoutExpired("bob", 1)),
        pytest.raises(BobError, match="could not finish"),
    ):
        BobProvider(Settings("test", bob_key="test", bob_enabled=True)).generate("question")


def test_bob_disabled_by_default():
    with pytest.raises(BobError, match="BOB_ENABLED"):
        BobProvider(Settings("test", bob_key="test")).generate("question")


def classic_output(answer: str, tools=None):
    envelope = {
        "response": "",
        "stats": {
            "tools": {
                "byName": tools if tools is not None else {"attempt_completion": {"count": 1}},
                "totalFail": 0,
            }
        },
    }
    return "---output---\n\n" + answer + "\n\n---output---\n" + json.dumps(envelope, indent=2)


def test_classic_parser_and_command(monkeypatch):
    monkeypatch.setenv("PINECONE_API_KEY", "secret")
    answer = '{"answer":"Fixture claim [SOURCE-1]","citations":[1]}'

    def run(cmd, **kwargs):
        assert cmd[:3] == ["/usr/bin/bob", "--chat-mode", "ask"]
        assert "--sandbox" in cmd and "--trust" not in cmd
        assert "--approval-mode" in cmd and "--disable-mcp" not in cmd
        assert "--output-format" in cmd and "--workspace" not in cmd
        assert "PINECONE_API_KEY" not in kwargs["env"]
        assert kwargs["env"]["HOME"] != str(Path.home())
        assert kwargs["stdin"] == subprocess.DEVNULL
        return subprocess.CompletedProcess(cmd, 0, classic_output(answer), "")

    with (
        patch("vulnsight.rag.bob.which", return_value="/usr/bin/bob"),
        patch("vulnsight.rag.bob.subprocess.run", side_effect=run),
    ):
        assert (
            BobProvider(Settings("test", bob_key="test", bob_enabled=True)).generate(
                "public question"
            )
            == answer
        )


@pytest.mark.parametrize(
    "raw",
    [
        "---output---\nSUCCESS",
        classic_output(""),
        classic_output("SUCCESS", {"unexpected_tool": {"count": 1}}),
        classic_output("SUCCESS") + "\nnot JSON",
    ],
)
def test_classic_parser_rejects_invalid_output(raw):
    with pytest.raises(BobError):
        parse_classic_response(raw)


def test_classic_mode_configuration(monkeypatch):
    monkeypatch.delenv("BOB_CLI_MODE", raising=False)
    assert Settings.from_env().bob_cli_mode == "classic"
    monkeypatch.setenv("BOB_CLI_MODE", "run")
    assert Settings.from_env().bob_cli_mode == "run"
    monkeypatch.setenv("BOB_CLI_MODE", "invalid")
    with pytest.raises(ValueError, match="BOB_CLI_MODE"):
        Settings.from_env()


def test_cli_error_is_sanitized():
    with (
        patch("vulnsight.rag.bob.which", return_value="/usr/bin/bob"),
        patch(
            "vulnsight.rag.bob.subprocess.run",
            return_value=subprocess.CompletedProcess([], 1, "", "Unknown arguments: secret"),
        ),
        pytest.raises(BobError, match="BOB_CLI_MODE") as exc,
    ):
        BobProvider(Settings("test", bob_key="test", bob_enabled=True)).generate("question")
    assert "secret" not in str(exc.value)


def test_dedicated_home_reuses_authentication_without_reusing_workspace(tmp_path, monkeypatch):
    home = tmp_path / "bob-home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("BOB_HOME_DIR", str(home))
    monkeypatch.setenv("BOB_API_KEY", "test")
    monkeypatch.setenv("BOB_ENABLED", "true")
    monkeypatch.setenv("PINECONE_API_KEY", "do-not-inherit")
    workspaces = []

    def run(cmd, **kwargs):
        assert kwargs["env"]["HOME"] == str(home)
        assert "PINECONE_API_KEY" not in kwargs["env"]
        workspaces.append(kwargs["cwd"])
        assert Path(kwargs["cwd"]).is_dir()
        marker = home / "synthetic-session"
        if len(workspaces) == 1:
            marker.write_text("test state")
        else:
            assert marker.read_text() == "test state"
        return subprocess.CompletedProcess(cmd, 0, classic_output("SUCCESS"), "")

    with (
        patch("vulnsight.rag.bob.which", return_value="/usr/bin/bob"),
        patch("vulnsight.rag.bob.subprocess.run", side_effect=run),
    ):
        provider = BobProvider(Settings.from_env())
        assert provider.generate("public question") == "SUCCESS"
        assert provider.generate("public question") == "SUCCESS"
    assert len(set(workspaces)) == 2
    assert all(not Path(p).exists() for p in workspaces)
    assert home.is_dir()


@pytest.mark.parametrize("kind", ["shared", "missing", "personal", "repo", "symlink"])
def test_unsafe_dedicated_home_rejected(tmp_path, kind):
    home = tmp_path / "home"
    if kind == "shared":
        home.mkdir(mode=0o755)
    elif kind == "personal":
        home = Path.home()
    elif kind == "repo":
        home = Path(__file__).resolve().parents[1]
    elif kind == "symlink":
        target = tmp_path / "target"
        target.mkdir(mode=0o700)
        home.symlink_to(target, target_is_directory=True)
    with (
        patch("vulnsight.rag.bob.which", return_value="/usr/bin/bob"),
        patch("vulnsight.rag.bob.subprocess.run") as run,
        pytest.raises(BobError, match="BOB_HOME_DIR"),
    ):
        BobProvider(
            Settings("test", bob_key="test", bob_enabled=True, bob_home_dir=str(home))
        ).generate("question")
    run.assert_not_called()


def test_fenced_partial_answer_and_citations():
    retriever, generator = Mock(), Mock()
    retriever.search.return_value = [hit()]
    generator.generate.return_value = (
        "```json\n"
        + json.dumps(
            {"answer": "Fixture claim [SOURCE-1]. Vendor fix not established.", "citations": [1]}
        )
        + "\n```"
    )
    result = answer_question(CVE, retriever, generator)
    assert result.grounded and result.cited_ids == (1,)
    assert "Answer the supported parts" in generator.generate.call_args.args[0]


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ("not json", "invalid JSON"),
        ("Prose\n```json\n{}\n```", "invalid JSON"),
        ("[]", "invalid answer object"),
        ('{"answer":"claim","citations":[]}', "did not identify"),
        ('{"answer":"claim [SOURCE-2]","citations":[1]}', "did not match"),
        ('{"answer":"claim [SOURCE-1]","citations":[2]}', "invalid answer fields"),
    ],
)
def test_inconclusive_reason(raw, reason):
    retriever, generator = Mock(), Mock()
    retriever.search.return_value = [hit()]
    generator.generate.return_value = raw
    result = answer_question(CVE, retriever, generator)
    assert not result.grounded and reason in result.failure_reason
    assert result.evidence == (hit(),)
