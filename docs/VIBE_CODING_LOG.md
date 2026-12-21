# Vibe coding log

## Repository initialization

The user selected Path C, VulnSight AI, and requested a single project spanning analytics, Gen AI, RAG, agents, fine-tuning, evaluation and security. GitHub inspection confirmed an empty private repository. README initialization and a separate architecture branch were chosen to enable review.

Record future actual prompts, implementation changes, bugs, screenshots and test outputs here. No application tests have been run at initialization.

## v0.1 dashboard implementation

User request: Can we start the next objective. Implemented synthetic snapshot generation, CSV validation, deterministic risk policy, five Streamlit views, export, tests and CI on the existing feature branch. Chose snapshot-based analysis rather than inferring closure from missing scans. No real vulnerability intelligence or LLM calls. Runtime and CI results have not yet been verified.

## 2026-12-13 · v0.1 dashboard review and implementation

Review request

> Act as a senior Python developer, DevSecOps engineer and UI/UX designer. Review the existing VulnSight AI repository. Read AGENTS.md, README.md and docs/ROADMAP.md before making changes. Run linting and automated tests. Inspect the Streamlit application for functional bugs, incorrect vulnerability calculations, data validation issues, security weaknesses and UI improvements. Present your findings and proposed changes before modifying any files. Focus exclusively on the v0.1 vulnerability analytics dashboard. Do not introduce RAG, LLMs or agentic frameworks yet. Do not commit or push changes without my approval.

Implementation request

> Approved. Implement the proposed v0.1 fixes, UI improvements and expanded tests on feature/course-aligned-architecture. Run linting and tests, then present the results for my review. Do not commit or push without my approval.

The original feature revision 3a23cb1 passed six tests. Additional checks reproduced a header-only crash, duplicate header ambiguity, identifier coercion, case-sensitive priorities and CVE counts, unsupported score precision, and inconsistent demo intelligence. The dashboard now validates literal CSV records before scoring, uses one synthetic catalogue per snapshot, explains the winning priority rule and protects spreadsheet text in both tables and downloads. Shared filters, reset controls, top asset charts, search feedback and open SLA compliance were added.

Local verification used synthetic data only.

- Ruff lint and formatting passed. Bandit reported no findings. pip-audit reported no known vulnerabilities in the installed application and development packages for either Python version.
- Python 3.12.14 and 3.11.18 each passed 84 tests. During development a duplicate-index regression and an incorrect AppTest path were caught and corrected.
- The core loaded and enriched a 100,000-row CSV and rejected a 100,001-row CSV. Browser performance at that limit was not measured.
- Headless Chromium rendered the [desktop overview](screenshots/desktop.png) and [mobile overview](screenshots/mobile.png) without page-level horizontal overflow. All five tabs opened on desktop. The downloaded sample was uploaded again and a search for F-00001 exported exactly one row.
- These are local results. Hosted CI has not run for these changes. Browser checks were limited to Chromium and did not include a formal accessibility audit.

## 2026-12-13 · Week 1 release review

Request excerpts

> Our objective is to complete the Week 1 release of the vulnerability analytics dashboard.

> Add an interactive CVSS versus EPSS risk scatter plot with vulnerability details on hover.

> Add a vulnerability aging chart with appropriate age buckets.

> Add a deterministic executive security summary based on the filtered dataset.

> Add a detailed vulnerability inspection view showing affected assets, severity, risk priority, fix availability and remediation status.

> Ensure all charts, metrics and summaries respect global filters.

> Run Ruff and Pytest after implementation. Report actual test results, changed files, known limitations and remaining issues.

Started from feature/course-aligned-architecture at 46644c2 after reading AGENTS.md, README.md, docs/ARCHITECTURE.md and docs/ROADMAP.md. Retained snapshot-based scoring and the existing SLA thresholds. Added a responsive KPI layout, a synthetic data badge for demo uploads, an executive summary, a risk scatter plot and stacked open age buckets. Inspect now shows filtered asset instances, cross-instance score or KEV discrepancies and individual finding details. The existing reset action now also clears inspection and top-entry selections.

### Observations and fixes

- Repeated findings at the same score can obscure one another. The scatter groups by ID and score pair while retaining instance counts. Different IDs can still coincide at the same coordinates.
- Open age and resolution duration answer different questions. Age buckets exclude resolved rows. A resolved-only filter displays an explicit empty state for aging and the open queue.
- Upload errors previously left users searching whole columns. Common field errors now identify up to three affected data records without displaying the rejected values. Blank header names are rejected.
- The previous preview process held a stale analytics module and raised an import error. Restarting Streamlit restored the dashboard. An initial test checked the representation of a widget list instead of the badge text. The corrected assertion checks the rendered value.

### Local verification

| Check | Result |
|---|---|
| Ruff check | Passed |
| Ruff format --check | 21 files already formatted |
| Python 3.11.18 pytest | 96 passed in 12.46 seconds |
| Python 3.12.14 pytest | 96 passed in 9.61 seconds |
| Bandit on app.py and vulnsight | No reported findings |

Chromium rendered all six tabs. The [desktop](screenshots/desktop.png) and [mobile](screenshots/mobile.png) overview captures came from 1440 and 390 pixel viewports with matching document widths. The [Inspect capture](screenshots/inspection.png) uses the fictional demo. Hovering on DEMO-0012 showed CVSS 9.9, EPSS 62.57%, seven findings and five open. A sample download and re-upload succeeded. Searching F-00001 exported one data row.

The demo snapshot showed 1,392 open findings out of 2,000. The five open age buckets totaled 1,392 (106, 341, 465, 480, 0). The demo generator covers 0–89 days, so the oldest bucket was checked with test fixtures. Local verification did not include load testing of the new charts at the upload limit, a formal accessibility audit or hosted CI. No live advisory data or automated remediation was added.

## 2026-12-13 · Start with an empty dashboard

> please make the default dashboard empty or plane without any data, only construct data when csv is uploaded

Removed synthetic generation from the Streamlit app and replaced the sample download with a header-only CSV template. The app stops before analytics on startup, file removal and invalid uploads. Existing tests now upload their own fixtures. Added a regression test that forbids demo generation and checks the empty states.

Ruff lint and format checks passed. Local pytest passed 97 tests in 7.71 seconds. Chromium confirmed the template contained only the 14 headers, a one-row upload opened six tabs and removing the file cleared the tabs.

## 2026-12-13 · Reset all filters

> reset filter not cleaning all filter used

Reproduced in Chromium with a three-row synthetic upload. Reset restored the totals while all five selected sidebar values and Explorer search text stayed visible. A hidden Plotly series also remained hidden. Deleting session keys alone failed to send reset values to mounted browser controls.

Reset now writes explicit widget values, restores the current file's full date range and initial inspection selections, and refreshes charts and tables while preserving the upload. Added regression tests for the browser update signals and chart refresh. Chromium confirmed the controls cleared, the next filter worked independently, the full date range returned and hidden series reappeared.

Ruff lint and format checks passed. Local pytest passed 99 tests on Python 3.12 (9.00 seconds) and 3.11 (9.02 seconds).

## 2026-12-21 · RAG foundation

> Inspect the latest Dailyee/VulnSightAI GitHub repository and implement the RAG
> foundation on a dedicated feature/rag-security-knowledge-engine branch.

Inspected the latest main after Week 1 PR #2 was merged. Preserved the dashboard,
CSV schema and existing tests. Chose the Pinecone v10 document index API with
integrated embeddings after checking the installed SDK and official docs. Reused
the supplied Bob summary invocation pattern, replacing trusted repo execution
with a fresh workspace and HOME, fixed arguments, explicit opt-in and strict
JSON/citation validation. No LangGraph or agents.

Initial linting identified a broad exception handler and nested test contexts;
replaced the catch with specific errors and simplified the tests. First complete
local pytest run passed 112 tests on Python 3.12 (13 RAG tests, 99 preexisting).
Ruff lint and format subsequently passed. Live NVD/Pinecone/Bob and hosted CI
are not verified yet. The initial corpus supports NVD descriptions only.

## Bob CLI compatibility follow-up

User verified live Pinecone retrieval for an indexed CVE (one document).
Bob returned exit code 1 and reported unknown flags on the original adapter.
A direct classic CLI command in ask/sandbox mode returned SUCCESS inside paired
output delimiters followed by JSON statistics with an empty response field.
Added selectable classic (default) and run modes, observed-format parsing,
post-run unexpected tool activity rejection, and sanitized Bob-specific UI
errors. Preserved temporary HOME, no trust and restricted environment.
The operator's direct run discovered MCP servers and reported a permissive
macOS sandbox; real adapter isolation and generation still need validation.
The 20 RAG unit tests passed locally, including seven new compatibility cases.

Full local regression: 119 tests passed, one dependency deprecation warning; Ruff lint and formatting passed.

## Persistent Bob authentication and RAG validation follow-up

User confirmed live Bob adapter SUCCESS, then a live RAG query returned one
relevant NVD source but no validated citations. The exact model output was not
observed, so the cause of rejection is not established. User reported repeated
browser login. Direct CLI with a dedicated HOME returned SUCCESS and no MCP
discovery errors in the shared output. Added opt-in private BOB_HOME_DIR, kept
per-request workspaces, improved structured-output handling for complete JSON
fences, clarified partial-evidence prompting, and exposed safe rejection reasons.
The directory may retain credentials/configuration; external isolation remains
necessary. Live persisted-HOME adapter and RAG retests are pending.

Local regression: 132 tests passed (33 RAG); one dependency deprecation warning. Ruff lint and format passed.

## Expanded corpus and evaluation

The user shared a successful live Log4j response: one chunk, score 0.843,
34.38s total, matching citation IDs and answer text consistent with the supplied
NVD excerpt. Expanded the target manifest to twelve public CVEs and five
vendor notices. Checked official Ubuntu/Red Hat notice associations and OSV API
documentation; raw API payload retrieval was not available from this environment.
Added explicit ingestion, provenance checks, separate stable vendor chunk IDs,
source-aware prompts, and an eleven-case retrieval/RAG evaluation runner.
Automated fixture tests exercise normalization, ID isolation, vendor provenance
and metric calculations. The initial lint run found import ordering and broad
exception handlers; fixed both. Final local regression: 147 passed (48 RAG),
one dependency deprecation warning; Ruff lint and format passed.
No live expanded indexing or paid Bob evaluation was run here, and no live
accuracy metric is claimed. Operator instructions are in docs/rag/EVALUATION.md.

## Live retrieval and evaluation recovery

Operator confirmed 40 accepted chunks across all 17 source records. The live
retrieval-only suite completed 11 cases without errors, with 1.0 expected CVE
hit rate, expected source hit rate, MRR and expected source recall (eight
positive cases), mean latency 1.5181s across all cases. The full RAG run was
interrupted during a Pinecone read; stdout redirection yielded an empty file
because previous code printed only at the end. Added stderr per-case progress,
atomic output checkpoints, selected cases, and explicit resume with metadata
validation. Completed cases are not repeated; interrupted active cases may
incur costs again. No new live generation scores are claimed.

Checkpoint regression: 150 tests passed (51 RAG), one dependency deprecation warning; Ruff lint and format passed.

## Offline evaluation dashboard

The user asked to build a RAG Evaluation Dashboard using existing JSON reports
and update GitHub. Added multi-file selection, scoped metrics, latency chart,
case review and filtered CSV export. Reviewer decisions are session-local and
independent of automated abstention. The page uses the base dependencies.
The initial multi-upload test incorrectly staged the uploads across separate
test reruns. Selecting both files in the same test interaction fixed the fixture.
Local regression passed 159 tests including nine new dashboard checks, with one
dependency deprecation warning. Ruff lint and formatting passed. Both report
modes were also parsed from the evaluator with mocked providers. Original Mac
report files were unavailable here. No live provider calls were made.

## Automatic evaluation report loading

The user requested automatic loading of existing JSON reports. The dashboard
now checks the three standard filenames beside app.py, prioritizes the full
checkpoint and keeps manual upload available. Added refresh and an environment
opt-out for shared instances. Synthetic Streamlit tests covered switching runs,
refreshing checkpoints, malformed files, symlinks and disabling automatic loading.
Local regression passed 162 tests with one dependency deprecation warning.
Ruff lint and format passed. Original Mac reports were unavailable locally.
