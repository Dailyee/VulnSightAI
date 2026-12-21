# VulnSight AI

## Week 1 · Vulnerability analytics dashboard v0.1

Explore one finding snapshot at a time in Streamlit. The dashboard runs locally with pandas and Plotly. It computes the executive summary, risk priorities and SLA status directly from the selected data. No API keys or external intelligence services are required. Use public or synthetic data only.

[Desktop overview](docs/screenshots/desktop.png) · [Mobile overview](docs/screenshots/mobile.png) · [Inspection view](docs/screenshots/inspection.png) · [Roadmap](docs/ROADMAP.md)

## Install and run

Use Python 3.11 or 3.12. Run these commands from the repository root in a Bash shell. For Windows PowerShell, activate with `.venv\Scripts\Activate.ps1`.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m streamlit run app.py
```

Open the local URL printed by Streamlit (normally http://localhost:8501). For a runtime-only installation use `requirements.txt` instead. To check the development installation, stop the server with Ctrl+C and run the following commands.

```bash
ruff check .
ruff format --check .
python -m pytest -q
```

## Explore the dashboard

The dashboard starts empty. Upload a CSV using the sidebar to display analytics. Download the blank CSV template for the required headers and add at least one finding before uploading. Removing the file clears the dashboard. Invalid uploads show validation errors without displaying the previous snapshot. Uploads containing DEMO- identifiers retain a synthetic data warning. The screenshots show examples with synthetic data loaded.

All six tabs use the same environment, architecture, severity, status, image and inclusive first-detection date filters. **Reset all filters** restores the full current snapshot, clears Explorer search and resets inspection and chart selections. Source totals in the sidebar describe the entire import.

| View | What to try |
|---|---|
| Overview | Compare finding counts with distinct IDs. Read the filtered executive summary, hover over CVSS vs EPSS points and review age, severity, status and daily detections. |
| Explorer | Search literally by CVE, finding ID, image or package. Search narrows only this table and its export. |
| Assets & packages | Compare the top 10 or 20 entries by number of findings, stacked by severity. |
| Risk queue | Review the highest matching rule for each open finding and export the queue. |
| Remediation | Compare open SLA compliance, overdue priorities, resolution dates and median resolution time. |
| Inspect | Choose a vulnerability ID and then a finding ID to inspect asset context, scores, fix availability, priority, dates and remediation status. |

Each scatter point groups one vulnerability ID and one CVSS/EPSS pair. Hover counts include selected resolved instances, with open counts shown separately. Different IDs at identical coordinates can overlap. Use Inspect to review individual records. An affected asset is a distinct image, architecture and environment combination within the selection. The hover image count counts distinct image names only.

Aging counts open findings in 0–7, 8–30, 31–60, 61–90 and 91+ elapsed calendar days. An empty interval means zero selected open findings. Resolved durations appear separately on Remediation. The executive summary reports the open share, open P1 fix availability and overdue status within the selected snapshot.

## CSV contract

Use the CSV template header. Files must be UTF-8 with at most 20 MiB, 100,000 data rows and 256 characters per field. Validation messages identify up to three failing data records for common field errors. Record 1 is the first data row, excluding the header and blank lines. Headers are trimmed and case-insensitive. Duplicate and unknown columns are rejected. Derived columns from dashboard CSV exports are accepted and recalculated.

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

## RAG milestone · Security Knowledge (optional)

The dashboard still runs without external credentials. To enable the separate Security
Knowledge page, install `requirements-rag.txt` and follow the
[RAG setup and architecture guide](docs/rag/ARCHITECTURE.md). It uses public NVD
descriptions and curated Red Hat/Ubuntu advisories via OSV, LangChain chunking, Pinecone integrated embeddings and IBM Bob Shell
generation. It does not use LangGraph or perform remediation actions.

For the starter corpus and live golden-case evaluation, see the [evaluation guide](docs/rag/EVALUATION.md).

### RAG Evaluation dashboard

Run `python -m streamlit run app.py` and open **RAG Evaluation** in the sidebar.
The three standard reports beside `app.py` load automatically. Use **Refresh local reports** after a checkpoint update. Set `VULNSIGHT_AUTOLOAD_REPORTS=false` to keep server reports private on shared deployments. Manual upload remains available. The page uses the base
Streamlit dependencies and makes no model or vector database requests.
See [Review saved reports](docs/rag/EVALUATION.md#review-saved-reports).
