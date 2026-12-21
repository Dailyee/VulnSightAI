"""Fetch curated Red Hat and Ubuntu advisory records via the public OSV API."""

import json
from datetime import UTC, datetime

import requests

from .corpus import ADVISORIES, advisory_url

OSV_API = "https://api.osv.dev/v1/vulns/"
MAX_BYTES = 2_000_000


def normalize_advisory(advisory_id: str, data: dict) -> list[dict]:
    url = advisory_url(advisory_id)
    if not isinstance(data, dict) or data.get("id") != advisory_id or data.get("withdrawn"):
        raise ValueError("Mismatched or withdrawn advisory.")
    linked = {
        item
        for field in ("aliases", "related", "upstream")
        for item in data.get(field, [])
        if isinstance(item, str)
    }
    if not set(ADVISORIES[advisory_id]) <= linked:
        raise ValueError("Advisory does not verify the expected CVE association.")
    if not any(ref.get("url") == url for ref in data.get("references", [])):
        raise ValueError("Advisory does not contain its canonical vendor reference.")
    vendor = "Red Hat" if advisory_id.startswith("RHSA-") else "Ubuntu"
    summary = str(data.get("summary", "")).strip()
    details = str(data.get("details", "")).strip()
    # Scope package versions to the recorded ecosystem and package, never
    # translate distro package versions to upstream versions.
    packages = []
    for affected in data.get("affected", []):
        package = affected.get("package", {})
        ecosystem, name = package.get("ecosystem"), package.get("name")
        if not ecosystem or not name:
            continue
        fixed = sorted(
            {
                str(event["fixed"])
                for version_range in affected.get("ranges", [])
                for event in version_range.get("events", [])
                if event.get("fixed")
            }
        )
        if fixed:
            packages.append(f"{ecosystem} / {name}: fixed versions {', '.join(fixed)}")
    text = "\n".join(
        [
            f"{vendor} advisory {advisory_id}; advisory-wide information, not necessarily specific to every listed CVE.",
            f"Verified linked CVEs in this catalog: {', '.join(ADVISORIES[advisory_id])}.",
            summary,
            details,
            "Vendor-reported package fixes (historical; verify current support and applicability):",
            *sorted(set(packages)),
        ]
    )[:24000]
    if not (summary or details or packages):
        raise ValueError("Empty advisory.")
    return [
        {
            "cve_id": cve,
            "title": f"{advisory_id} — {vendor} security advisory",
            "source_url": url,
            "modified": str(data.get("modified", "unknown")),
            "retrieved_at": datetime.now(UTC).isoformat(),
            "text": text,
        }
        for cve in ADVISORIES[advisory_id]
    ]


def fetch_advisory(advisory_id: str) -> list[dict]:
    advisory_url(advisory_id)  # allowlist before making a request
    with requests.get(
        OSV_API + advisory_id, timeout=(5, 20), allow_redirects=False, stream=True
    ) as response:
        if response.status_code != 200:
            raise RuntimeError(f"OSV request failed (HTTP {response.status_code}).")
        data = bytearray()
        for part in response.iter_content(chunk_size=65536):
            data.extend(part)
            if len(data) > MAX_BYTES:
                raise ValueError("Advisory response exceeds size limit.")
    return normalize_advisory(advisory_id, json.loads(data))
