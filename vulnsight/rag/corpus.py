"""Small public infrastructure corpus; identifiers, not copied advisory text."""

STARTER_CVES = (
    "CVE-2021-44228",  # Log4j
    "CVE-2024-3094",  # xz
    "CVE-2024-6387",  # OpenSSH
    "CVE-2023-4911",  # glibc
    "CVE-2023-38545",  # curl
    "CVE-2022-0778",  # OpenSSL
    "CVE-2021-3156",  # sudo
    "CVE-2021-4034",  # polkit
    "CVE-2022-0847",  # Linux kernel
    "CVE-2024-21626",  # runc
    "CVE-2022-22965",  # Spring
    "CVE-2023-38546",  # curl
)

# Vendor notice IDs and verified CVE associations. The OSV payload must also
# confirm the association and canonical vendor URL before it is indexed.
ADVISORIES = {
    "RHSA-2022:1065": ("CVE-2022-0778",),
    "RHSA-2023:5453": ("CVE-2023-4911",),
    "USN-6859-1": ("CVE-2024-6387",),
    "USN-6409-1": ("CVE-2023-4911",),
    "USN-6429-1": ("CVE-2023-38545", "CVE-2023-38546"),
}


def advisory_url(advisory_id: str) -> str:
    if advisory_id not in ADVISORIES:
        raise ValueError("Advisory is not in the curated catalog.")
    if advisory_id.startswith("RHSA-"):
        return f"https://access.redhat.com/errata/{advisory_id}"
    return f"https://ubuntu.com/security/notices/{advisory_id}"


def source_allowed(cve_id: str, url: str) -> bool:
    return url == f"https://nvd.nist.gov/vuln/detail/{cve_id}" or any(
        cve_id in cves and url == advisory_url(advisory_id)
        for advisory_id, cves in ADVISORIES.items()
    )
