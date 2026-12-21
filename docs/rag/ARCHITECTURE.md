# VulnSight Security Knowledge — RAG foundation

## Architecture

```mermaid
flowchart LR
    N[NVD record by CVE] --> C[LangChain character chunks]
    A[Vendor notices via OSV] --> C
    C --> P[Pinecone document index with integrated embeddings]
    Q[Public user question] --> R[CVE extraction and vector retrieval]
    P --> R
    R --> B[Bounded evidence context]
    B --> L[IBM Bob Shell CLI]
    L --> V[JSON and citation ID validation]
    V --> U[Streamlit answer and original sources]
```

Week 1 remains unchanged. The optional Streamlit page works without a CSV upload and
does not send the dashboard snapshot to either provider. This is a single retrieval
and generation pipeline, not an agent workflow.

## Local setup

Use Python 3.11 or 3.12. Install the optional dependencies in the existing venv:

```bash
python -m pip install -r requirements-rag.txt -r requirements-dev.txt
cp .env.example .env
```

Edit the local file; never paste the real keys into GitHub or a prompt. The app reads
environment variables, not .env automatically. In Bash/Zsh, source only your own
trusted configuration file (quote values containing shell special characters):

```bash
chmod 600 .env
set -a
source .env
set +a
```

Set PINECONE_API_KEY. Choose a new, dedicated document index name and namespace.
The default index uses the v10 document API and an integrated embedding field,
not the legacy Records API. The configured embedding model and region must be
available on your plan. Choose another supported embedding model before creating
the index if necessary.

Create the index explicitly (this may incur service costs):

```bash
python -m vulnsight.rag.ingest --create-index
```

If the index already exists, reuse it only if it has the expected integrated
`chunk_text` field. To ingest selected public records (no credentials for NVD):

```bash
python -m vulnsight.rag.ingest --cve CVE-2021-44228 CVE-2024-3094
```

NVD requests use the exact CVE identifier and a fixed official URL, with timeouts.
The command accepts at most 20 IDs per execution. If an API is unavailable or rate
limited, retry manually later. Search visibility may lag writes. Use a new
namespace when refreshing a corpus; the prototype overwrites matching chunk IDs but
does not remove stale trailing chunks if the source shrinks. No automatic sync or deletion is implemented. The curated corpus includes 12 CVEs
and five vendor notices (Red Hat RHSA and Ubuntu USN), fetched via the fixed
OSV API after verifying the notice ID, curated CVE linkage, and canonical vendor
reference. Existing NVD IDs are preserved; vendor chunks use source-specific IDs.
Use a new namespace with the existing index for clean corpus evaluation:

```bash
export PINECONE_NAMESPACE=public-security-v2
python -m vulnsight.rag.ingest --starter-corpus
```

For targeted ingestion, use `--advisory USN-6859-1 RHSA-2022:1065`.
The ingestion command paces NVD requests, reports failures and exits nonzero if
any record fails. The same namespace must be used by Streamlit and evaluation.
See [evaluation guide](EVALUATION.md) for the live test procedure.

## IBM Bob

Based on the supplied SecureFix AI headless summarization and JSON parser pattern.
Confirm your organization permits this use of Bob. Install the approved Bob CLI
and verify `bob --version` and `bob run --help` on the execution host.

Set BOB_API_KEY, optionally BOB_TEAM_ID, and BOB_ACCEPT_LICENSE=true only after
authorized acceptance. BOB_ENABLED is false by default. Enable it only on an
approved isolated execution host (e.g. a dedicated disposable VM or non-root
container with restricted mounts, resource limits and approved network egress).

The default BOB_CLI_MODE=classic selects the observed macOS Bob Shell syntax:
`bob --chat-mode ask --sandbox --approval-mode default --output-format json`.
Set BOB_CLI_MODE=run only for installations advertising the alternative
`bob run --format json --log-level silent --disable-mcp` syntax.

The classic parser recognizes the observed paired completion delimiters and
JSON statistics even when the response field is empty. It rejects conflicting
or malformed output and reported tool activity other than attempt_completion.
This is an after-the-fact output check, not a prevention control.

Both modes use a fresh workspace and, by default, a fresh HOME, fixed argv without a shell, no
inherited Pinecone/GitHub keys, no stdin and bounded timeout. No --trust or
repository workspace is passed. The classic CLI does not advertise --disable-mcp;
a direct macOS test reported MCP discovery errors from existing configuration.
A fresh HOME reduces inherited configuration but does not guarantee that
server discovery or tools are disabled. The reported macOS sandbox profile was
permissive-open. Ask mode, default approval and sandbox flag are not sufficient
on their own: enforce filesystem/network/process isolation outside the CLI.
Do not enable on a host with accessible sensitive files.

The operator confirmed live adapter generation and exact CVE retrieval, but
reported repeated browser authentication and an inconclusive RAG answer. A
direct classic CLI run with a dedicated HOME returned SUCCESS without the
previous MCP discovery errors. This does not establish that all tools are disabled.

Optional single-user persistent authentication on an approved isolated macOS/Linux host:

```bash
mkdir -p "$HOME/.vulnsight/bob-home"
chmod 700 "$HOME/.vulnsight/bob-home"
export BOB_HOME_DIR="$HOME/.vulnsight/bob-home"
```

The directory must already exist, be owned by the current user, have no group
or other permissions, and be separate from the repository and normal HOME.
Do not copy normal HOME configuration, keys or MCP extensions into it.
This is opt-in; leaving BOB_HOME_DIR empty retains per-request temporary HOME.
The execution workspace remains temporary in both modes. Bob may retain
credentials, sessions, prompts and configuration in this private directory.
Use only public data, do not share or commit it, avoid concurrent use, and
review state and remove it or revoke sessions when no longer needed.
This directory is not a sandbox. The persisted-HOME adapter still needs a
live end-to-end retest; it is not a guarantee against browser prompts.

```bash
python -m streamlit run app.py
```

Open **Security Knowledge** in the sidebar. Try a question about an indexed
CVE and confirm the public-data checkbox. Compare the source excerpt against
the answer. Try a non-indexed CVE for an evidence-insufficient result.

## Context engineering and limitations

- LangChain recursive character splitter: 1,200 characters, 150 overlap (not tokens).
- Pinecone embeds text and queries server-side; exact CVE metadata filter when an
  identifier is supplied. Top K is bounded to 1–10; context JSON is capped at 12,000
  encoded characters. No embedding, retrieval or inference happens on startup.
- Evidence IDs are assigned by the pipeline, not Bob. URLs must match the exact
  canonical NVD record or an explicitly cataloged vendor notice for that CVE. JSON and inline citation IDs must agree; no valid citations
  means abstention. A single complete Markdown JSON fence is accepted; arbitrary
  surrounding prose is rejected. The prompt requests supported partial answers
  with explicit limitations. Safe diagnostic reasons distinguish missing context,
  malformed output and citation mismatch without displaying raw model output.
  This validates references, not factual entailment or completeness.
- NVD descriptions alone do not establish applicable distro fixes, EPSS, KEV or
  local exposure. Vendor notices add historical distro-specific package data, not current patch
  guarantees. Multi-CVE advisory text is labeled advisory-wide; actual local
  applicability and current supported fixes remain unverified.
- Only public inputs are permitted. User confirmation is not a data-loss prevention
  system. No internal data, real asset identifiers or company credentials in queries.
- Basic semantic retrieval only. Hybrid search, reranking, relevance calibration,
  PDF ingestion, wider vendor coverage and measured retrieval quality at scale are future iterations.

## Validation

```bash
python -m ruff check .
python -m ruff format --check .
python -m pytest -q
```

RAG tests use mocked NVD, Pinecone and Bob calls, including a real SDK Document
object for response shape. No external credentials or paid requests are used.
The optional RAG tests are skipped if RAG dependencies are absent; the CI RAG
job installs them explicitly.

## SDK reference

- https://docs.pinecone.io/guides/search/semantic-search
- https://docs.pinecone.io/guides/data/manage-document-chunks
- https://nvd.nist.gov/developers/vulnerabilities
