"""Explicit CLI ingestion of selected public NVD records."""

import argparse
import hashlib
import re
from datetime import UTC, datetime

import requests

from .config import Settings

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
    return [
        {
            "_id": hashlib.sha256(f"{record['cve_id']}:{i}".encode()).hexdigest(),
            **{k: v for k, v in record.items() if k != "text"},
            "chunk_text": f"{record['cve_id']}\n{piece}",
        }
        for i, piece in enumerate(pieces)
    ]


def main() -> None:
    from .store import PineconeStore

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--create-index", action="store_true")
    parser.add_argument("--cve", nargs="+", default=[])
    args = parser.parse_args()
    if not args.create_index and not args.cve:
        parser.error("Specify --create-index or --cve.")
    if len(args.cve) > 20:
        parser.error("Index at most 20 CVEs per invocation.")
    store = PineconeStore(Settings.from_env())
    if args.create_index:
        store.create_index()
        print("Index ready.")
    for cve in dict.fromkeys(map(normalize_cve, args.cve)):
        records = chunk_record(fetch_public_record(cve))
        count = store.upsert(records)
        print(f"{cve}: {count} chunks accepted; search visibility may lag.")


if __name__ == "__main__":
    main()
