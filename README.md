# VulnSight AI

Agentic security intelligence and vulnerability analytics platform, developed incrementally through an AI engineering course.

## Current status
The v0.1 development dashboard analyzes one CSV snapshot at a time. Start with the synthetic demo or upload a public or synthetic snapshot. See the [desktop](docs/screenshots/desktop.png) and [mobile](docs/screenshots/mobile.png) views.

## Roadmap
- v0.1: Streamlit vulnerability analytics, CSV ingestion, deterministic risk policy.
- v0.2: LLM copilot, structured outputs and tool calling.
- v0.3: RAG over trusted security advisories.
- v0.4: LangGraph investigations, MCP and A2A.
- v0.5: Ollama and comparative LoRA/QLoRA experiments.
- v0.6: Golden datasets, evaluation and observability.
- v1.0: AI security, governance and red-team validation.

Use only synthetic or public data. Keep risk calculations deterministic, recommendations evidence-based, and external write actions subject to human approval. No autonomous remediation.

## Run the v0.1 development dashboard

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
ruff check .
ruff format --check .
python -m pytest -q
streamlit run app.py
```

Use Python 3.11 or 3.12. Direct dependencies are pinned. CI runs lint, formatting, tests, Bandit and a dependency audit on both versions.

## Try the dashboard

1. Download the sample CSV and upload it again. The default snapshot contains 2,000 findings across 300 fictional vulnerability IDs.
2. Select Production and Open. All five tabs follow the sidebar selection. The date range includes both endpoints and filters by first detection, including on the Remediation tab.
3. Review the highest-priority open findings and the rule that determined each priority. Use Explorer for full asset details and literal text search. Search affects only Explorer and its export.
4. Reset all filters to restore the snapshot. Removing the upload restores demo data.

## CSV contract

Use the sample header. Files must be UTF-8 with at most 20 MiB, 100,000 data rows and 256 characters per field. Headers are trimmed and case-insensitive. Duplicate and unknown columns are rejected. Derived columns from dashboard CSV exports are accepted and recalculated.

| Fields | Required format |
|---|---|
| finding_id, image, architecture, package | Nonempty text. Leading zeroes are preserved. |
| cve_id | CVE-YYYY-NNNN or fictional DEMO-NNNN, with at least four sequence digits. Normalized to uppercase. |
| environment | Production, Staging or Development, case-insensitive |
| cvss, epss | CVSS from 0 to 10 with at most one decimal place. EPSS from 0 to 1, displayed as a percentage. |
| kev, exposed, fix_available | true or false, also accepted as 1 or 0 |
| status | Open or Resolved |
| first_detected, resolved_date | YYYY-MM-DD from 1900-01-01 through the server's current date. Only resolved rows require a resolution date, on or after detection. Leave it blank for open rows. |

Identical rows after normalization count once. Conflicting records with the same finding ID are rejected. Each other finding ID is counted independently, even when several share a CVE. Uploaded scores and KEV flags are taken from each row without external verification. Table and export text starting with spreadsheet formula prefixes receives a protective apostrophe. Use the explicit CSV buttons for machine-readable exports.

## Illustrative priority and SLA

The first matching rule determines the priority. The queue includes only open findings and breaks ties by descending EPSS, descending CVSS, then ascending finding ID.

| Priority | Rule | SLA in calendar days |
|---|---|---:|
| P1 | KEV, or exposed production with CVSS ≥ 9 or EPSS ≥ 50% | 7 |
| P2 | CVSS ≥ 7 or EPSS ≥ 20% | 30 |
| P3 | CVSS ≥ 4 | 60 |
| P4 | Remaining findings | 90 |

Open age runs from first detection through today. A finding becomes overdue when age exceeds its SLA. Open SLA compliance divides open findings within SLA by all filtered open findings. Median resolution time uses resolved findings only. Daily charts fill gaps between observed dates with zero reported events. These are snapshot metrics. Missing records do not establish remediation or scan coverage. Historical reconciliation and live intelligence integrations remain outside v0.1.
