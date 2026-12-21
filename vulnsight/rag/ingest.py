"""Explicit CLI ingestion of public NVD records and curated vendor advisories."""

import argparse
import hashlib
import re
import time
from datetime import UTC, datetime

import requests

from .advisories import fetch_advisory
from .config import Settings
from .corpus import ADVISORIES, STARTER_CVES

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def normalize_cve(value: str) -> str:
    value = value.strip().upper()
    if not CVE_PATTERN.fullmatch(value) or len(value) > 32:
        raise ValueError("Expected a public CVE identifier.")
    return value


def fetch_public_record(cve_id: str) -> dict:
    """Use a fixed official endpoint, with no user-controlled URL."""
    cve_id = normalize_cve(cve_id)
    response = requests.get(
        NVD_API, params={"cveId": cve_id}, timeout=(5, 20), allow_redirects=False
    )
    if response.status_code != 200:
        raise RuntimeError(f"NVD request failed (HTTP {response.status_code}).")
    records = response.json().get("vulnerabilities", [])
    if len(records) != 1 or records[0]["cve"]["id"] != cve_id:
        raise ValueError("No matching NVD record.")
    record = records[0]["cve"]
    if record.get("vulnStatus", "").lower() == "rejected":
        raise ValueError("Rejected CVE records are not indexed.")
    descriptions = [d["value"] for d in record.get("descriptions", []) if d.get("lang") == "en"]
    if not descriptions:
        raise ValueError("No English CVE description available.")
    return {
        "cve_id": cve_id,
        "title": cve_id + " — NVD description",
        "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "modified": record.get("lastModified", "unknown"),
        "retrieved_at": datetime.now(UTC).isoformat(),
        "text": "\n".join(descriptions)[:24000],
    }


def chunk_record(record: dict) -> list[dict]:
    """LangChain recursive character splitting, with stable IDs per chunk slot."""
    from langchain_text_splitters import RecursiveCharacterTextSplitter

    splitter = RecursiveCharacterTextSplitter(chunk_size=1200, chunk_overlap=150)
    pieces = splitter.split_text(record["text"])
    # Preserve legacy NVD IDs; vendor source URL prevents collisions with NVD and other notices.
    cve = record["cve_id"]
    identity = (
        cve
        if record["source_url"] == f"https://nvd.nist.gov/vuln/detail/{cve}"
        else f"{cve}:{record['source_url']}"
    )
    prefix = cve if identity == cve else f"{cve} | {record['title']} (advisory-wide)"
    return [
        {
            "_id": hashlib.sha256(f"{identity}:{i}".encode()).hexdigest(),
            **{k: v for k, v in record.items() if k != "text"},
            "chunk_text": f"{prefix}\n{piece}",
        }
        for i, piece in enumerate(pieces)
    ]


def main() -> None:
    from pinecone.exceptions import PineconeException

    from .store import PineconeStore

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--create-index", action="store_true")
    parser.add_argument("--cve", nargs="+", default=[])
    parser.add_argument(
        "--starter-corpus",
        action="store_true",
        help="Ingest the curated CVEs and vendor advisories.",
    )
    parser.add_argument("--advisory", nargs="+", choices=sorted(ADVISORIES), default=[])
    args = parser.parse_args()
    if not args.create_index and not args.cve and not args.advisory and not args.starter_corpus:
        parser.error("Specify --create-index, --cve, --advisory or --starter-corpus.")
    cves = list(
        dict.fromkeys(
            map(normalize_cve, [*(STARTER_CVES if args.starter_corpus else ()), *args.cve])
        )
    )
    advisories = list(dict.fromkeys([*(ADVISORIES if args.starter_corpus else ()), *args.advisory]))
    if len(cves) > 20:
        parser.error("Index at most 20 CVEs per invocation.")
    store = PineconeStore(Settings.from_env())
    if args.create_index:
        store.create_index()
        print("Index ready.")
    failures = []
    for i, cve in enumerate(cves):
        if i:
            time.sleep(6)
        try:
            records = chunk_record(fetch_public_record(cve))
            count = store.upsert(records)
            if count != len(records):
                raise RuntimeError("Incomplete upsert.")
            print(f"{cve}: {count} chunks accepted; search visibility may lag.", flush=True)
        except (
            requests.RequestException,
            PineconeException,
            RuntimeError,
            ValueError,
            KeyError,
            TypeError,
        ) as exc:
            failures.append(cve)
            print(f"{cve}: failed ({type(exc).__name__}).", flush=True)
    for advisory in advisories:
        try:
            records = [
                chunk for record in fetch_advisory(advisory) for chunk in chunk_record(record)
            ]
            count = store.upsert(records)
            if count != len(records):
                raise RuntimeError("Incomplete upsert.")
            print(f"{advisory}: {count} chunks accepted; search visibility may lag.", flush=True)
        except (
            requests.RequestException,
            PineconeException,
            RuntimeError,
            ValueError,
            KeyError,
            TypeError,
        ) as exc:
            failures.append(advisory)
            print(f"{advisory}: failed ({type(exc).__name__}).", flush=True)
    if failures:
        raise SystemExit("Incomplete ingestion: " + ", ".join(failures))


if __name__ == "__main__":
    main()
