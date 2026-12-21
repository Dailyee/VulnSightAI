"""Offline evaluation report validation and case-level metrics."""

import hashlib
import json
import math
import os
import re
from pathlib import Path
from statistics import mean

REPORT_ROOT = Path(__file__).resolve().parents[1]
REPORT_NAMES = ("rag-eval-progress.json", "retrieval-eval.json", "quick-rag-eval.json")
MAX_REPORT_BYTES = 5_000_000


def local_reports() -> tuple[dict[str, tuple[dict, str]], list[str]]:
    """Read only the three known report names on the Streamlit host."""
    reports = {}
    warnings = []
    if os.getenv("VULNSIGHT_AUTOLOAD_REPORTS", "true").strip().lower() != "true":
        return reports, warnings
    for name in REPORT_NAMES:
        path = REPORT_ROOT / name
        try:
            if path.is_symlink() or not path.is_file():
                continue
            with path.open("rb") as handle:
                raw = handle.read(MAX_REPORT_BYTES + 1)
            reports[f"Local · {name}"] = (parse_report(raw), hashlib.sha256(raw).hexdigest())
        except OSError:
            warnings.append(f"Cannot read {name}. Check file permissions.")
        except ValueError as exc:
            warnings.append(f"Skipped {name} — {exc}")
    return reports, warnings


FLAGS = (
    "expected_cve_retrieved",
    "expected_source_hit",
    "citation_ids_valid",
    "expected_source_cited",
    "abstained",
    "correctly_skipped_generation",
)


def number(value: object, limit: float = 1_000_000) -> bool:
    return type(value) in (int, float) and 0 <= value <= limit and math.isfinite(value)


def parse_report(raw: bytes) -> dict:
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError("Choose a report under 5 MB.")
    try:
        report = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        raise ValueError("Empty or invalid JSON. Choose a saved evaluation checkpoint.") from exc
    if not isinstance(report, dict) or report.get("mode") not in ("rag", "retrieval"):
        raise ValueError("Expected a VulnSight retrieval or RAG report.")
    rows = report.get("results")
    if not isinstance(rows, list) or len(rows) > 1000 or report.get("cases") != len(rows):
        raise ValueError("Invalid results or case count.")
    requested = report.get("cases_requested", len(rows))
    if (
        type(requested) is not int
        or requested < len(rows)
        or report.get("complete", len(rows) == requested) is not (len(rows) == requested)
        or type(report.get("top_k")) is not int
        or not 1 <= report["top_k"] <= 10
    ):
        raise ValueError("Inconsistent checkpoint metadata.")
    seen = set()
    for row in rows:
        if (
            not isinstance(row, dict)
            or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,99}", str(row.get("id", "")))
            or not isinstance(row["id"], str)
            or row["id"] in seen
        ):
            raise ValueError("Case IDs must be unique and valid.")
        seen.add(row["id"])
        if (
            type(row.get("expected_abstain")) is not bool
            or type(row.get("expected_no_generation")) is not bool
            or type(row.get("generation_calls")) is not int
            or row["generation_calls"] < 0
            or not all(number(row.get(k)) for k in ("retrieval_seconds", "total_seconds"))
            or (report["mode"] == "rag" and not number(row.get("generation_seconds")))
            or any(row.get(k) is not None and type(row[k]) is not bool for k in FLAGS)
        ):
            raise ValueError("Invalid case timing, flags or call count.")
        if not isinstance(row.get("expected_urls", []), list) or any(
            not isinstance(url, str) for url in row.get("expected_urls", [])
        ):
            raise ValueError("Invalid expected sources.")
        for field in ("retrieved", "cited_evidence"):
            items = row.get(field, [])
            if (
                not isinstance(items, list)
                or len(items) > 100
                or any(not isinstance(i, dict) for i in items)
            ):
                raise ValueError("Invalid source records.")
        if not row.get("error"):
            required = []
            if not row["expected_abstain"]:
                required = ["expected_cve_retrieved", "expected_source_hit"]
                if not all(
                    number(row.get(k), 1) for k in ("reciprocal_rank", "expected_source_recall")
                ):
                    raise ValueError("Invalid retrieval metrics.")
                if report["mode"] == "rag":
                    required += ["citation_ids_valid", "expected_source_cited"]
            elif report["mode"] == "rag":
                required = ["abstained"]
                if row["expected_no_generation"]:
                    required.append("correctly_skipped_generation")
            if any(type(row.get(k)) is not bool for k in required):
                raise ValueError("Missing case outcome.")
    return report


def outcome(row: dict, rag: bool) -> str:
    if row.get("error"):
        return "Provider error"
    if row["expected_abstain"]:
        if not rag:
            return "Retrieval only"
        if row["expected_no_generation"] and row["generation_calls"]:
            return "Unexpected generation"
        return "Abstained" if row["abstained"] else "Review response"
    if not row["expected_source_hit"]:
        return "Source missed"
    if rag and not row["citation_ids_valid"]:
        return "No valid citation"
    if rag and not row["expected_source_cited"]:
        return "Expected citation missed"
    return "Source cited" if rag else "Source retrieved"


def metrics(rows: list[dict], rag: bool) -> dict[str, str]:
    positive = [r for r in rows if not r["expected_abstain"]]
    negative = [r for r in rows if r["expected_abstain"]]

    def rate(group: list[dict], key: str) -> str:
        if not group:
            return "—"
        hits = sum(1 for r in group if not r.get("error") and r.get(key))
        return f"{hits}/{len(group)} · {hits / len(group):.1%}"

    def average(key: str) -> str:
        if not positive:
            return "—"
        return f"{mean(0 if r.get('error') else r[key] for r in positive):.3f}"

    result = {
        "CVE retrieved": rate(positive, "expected_cve_retrieved"),
        "Expected source retrieved": rate(positive, "expected_source_hit"),
        "Mean reciprocal rank": average("reciprocal_rank"),
        "Mean source recall": average("expected_source_recall"),
    }
    if rag:
        result.update(
            {
                "Valid citation IDs": rate(positive, "citation_ids_valid"),
                "Expected source cited": rate(positive, "expected_source_cited"),
                "Strict abstention": rate(negative, "abstained"),
                "Skipped when context missing": rate(
                    [r for r in negative if r["expected_no_generation"]],
                    "correctly_skipped_generation",
                ),
            }
        )
    return result
