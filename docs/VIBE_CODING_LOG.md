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
