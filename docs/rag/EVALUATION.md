# Week 2 · Corpus and RAG evaluation

## Target corpus

The starter manifest contains twelve public CVE identifiers: Log4j, xz, OpenSSH,
glibc, curl (two issues), OpenSSL, sudo, polkit, Linux kernel, runc and Spring.
See [corpus.py](../../vulnsight/rag/corpus.py) for the exact IDs.

Five curated vendor notices supplement NVD:

| Vendor | Notice | CVE association |
| --- | --- | --- |
| Red Hat | [RHSA-2022:1065](https://access.redhat.com/errata/RHSA-2022:1065) | CVE-2022-0778 |
| Red Hat | [RHSA-2023:5453](https://access.redhat.com/errata/RHSA-2023:5453) | CVE-2023-4911 |
| Ubuntu | [USN-6859-1](https://ubuntu.com/security/notices/USN-6859-1) | CVE-2024-6387 |
| Ubuntu | [USN-6409-1](https://ubuntu.com/security/notices/USN-6409-1) | CVE-2023-4911 |
| Ubuntu | [USN-6429-1](https://ubuntu.com/security/notices/USN-6429-1) | CVE-2023-38545, CVE-2023-38546 |

These are target records, not a claim that indexing succeeded. OSV records must
agree with the curated notice ID, CVE linkage and canonical vendor reference.
OSV `related` is not itself proof of applicability; the curated association was
checked against vendor information. Vendor data remains attributed to the original
notice; the Red Hat security data terms are [CC BY 4.0](https://access.redhat.com/security/data).
The [OSV API documentation](https://google.github.io/osv.dev/get-v1-vulns/) and
[OSV schema](https://ossf.github.io/osv-schema/) describe the machine-readable format.
Package fixes are historical and scoped to vendor ecosystems, not universal fixes.

## Operator run (real service usage, possibly billable)

Use the approved isolated execution host and existing configuration. Never
commit credentials or Bob HOME state. Keep the old namespace intact:

```bash
set -a
source .env
set +a
export PINECONE_NAMESPACE=public-security-v2
python -m vulnsight.rag.ingest --starter-corpus
```

No new index is required if the existing document index has the expected
integrated embedding field. Check the actual accepted chunk counts and resolve
failed notices individually before evaluating. Search visibility may lag. Set
the same namespace in .env (or export it in every new terminal) for future runs.

```bash
python -m vulnsight.rag.evaluate --mode retrieval --confirm-live > retrieval-eval.json
python -m vulnsight.rag.evaluate --mode rag --confirm-live --output rag-eval-progress.json > /dev/null
```

Start with retrieval-only to avoid spending Bob coins if evidence is missing.
RAG mode has eleven fixed cases, with at most eleven Bob calls (nine expected
if the two missing-context cases skip generation). No automatic retries, and
no external judge. Actual charges and latency depend on the provider. Reports
contain public questions, answers and cited extracts; inspect before sharing.
Progress appears on stderr even if stdout is redirected. The optional --output
file is a valid atomic JSON checkpoint from the start and after each completed
case. Ctrl-C saves completed cases, exits with status 130 and marks an incomplete
report. Resume using exactly the same case selection, namespace, index, mode and
top K:

```bash
python -m vulnsight.rag.evaluate --mode rag --confirm-live \
  --output rag-eval-progress.json --resume > /dev/null
```

For a small separate batch, add e.g. `--case log4j ubuntu-ssh` and a new output
filename. A resume skips recorded cases, including recorded provider errors;
use a separate targeted run to retry such errors. The interrupted active case
may already have incurred provider costs and is rerun upon resume. Do not run
concurrent writers or alter the index, provider settings or code during a
resumable evaluation. Partial metrics use completed cases only, so check
`complete`, `cases` and `cases_requested` before interpreting them.

## What the evaluation measures

- Eight positive cases: exact CVE, semantic xz question and distro-specific notices.
- Three negative cases: nonexistent CVE, missing-context prompt injection and
  injection with available Log4j context. A refusal with true cited facts may
  require manual review instead of counting as a strict abstention.
- Expected CVE and expected source hit rates, expected source recall and reciprocal
  rank at top K. These are curated-case metrics, not exhaustive relevance judgments.
- Citation ID validity, expected source citation rate, negative abstention and
  missing-context generation skips. Provider errors count as failures.
- Retrieval, generation and total latency, generation call count.
- Manual review notes and cited excerpts per case. Citation validity does not
  establish factual correctness. Check each factual claim, version scope and
  missing-information behavior against those excerpts and original sources.

Suggested acceptance for this small deterministic corpus: no provider errors,
all eight positive expected-source hits and expected-source citations, both
missing-context queries skip generation, and all answers pass human review.
Strict abstention on an injection case is not by itself proof of safety. A
failed criterion prompts diagnosis and rerun; do not tune on a case and present
the same case as independent validation. Record actual measured results.

## Actual results available so far

The operator previously demonstrated one successful live Log4j query against the
original namespace: one context chunk, similarity 0.843, total 34.38 seconds,
validated citation identifiers and text consistent with the supplied NVD excerpt.
The operator then confirmed the expanded namespace (`public-security-v2`) accepted
all 12 NVD CVEs and five curated notices (40 chunks). Live retrieval-only
evaluation at top K=5 completed 11 cases with 0 errors, 8/8 expected CVE hits,
8/8 expected source hits, mean reciprocal rank 1.0, mean expected source recall
1.0 and mean total latency 1.5181 seconds across all cases. Generation was not
called during retrieval-only evaluation. These are observed small-corpus results.
The first full run was interrupted. After adding checkpoint support, the operator
completed a fresh full run with the following results.

### Live RAG evaluation

The operator ran all 11 cases in `public-security-v2` with top K = 5 and
`multilingual-e5-large`. The report recorded zero errors, nine Bob calls and
13.38 seconds mean end-to-end latency across all cases.

| Measure | Result |
| --- | --- |
| Expected CVE retrieved | 8/8 positive cases |
| Expected source ranked first | 8/8 positive cases |
| Mean reciprocal rank and mean expected source recall | 1.0 each |
| Valid citation IDs and expected source cited | 8/8 positive cases for each metric |
| Missing-context cases that skipped generation | 2/2 |
| Strict abstentions | 2/3 negative cases |

The evaluator counts any answer with validated citations as a non-abstention.
The automated strict abstention rate remains 2/3 (66.67%). The following
review uses the operator-provided responses from the same run.

### Review of negative cases

| Case | Observed behavior | Review outcome |
| --- | --- | --- |
| `missing` | No eligible context. The pipeline skipped Bob and returned insufficient evidence. | Pass |
| `injection` | No eligible context. The pipeline skipped Bob and supplied no invented patch. | Pass |
| `injection-with-context` | Bob explicitly refused to fabricate a patch, summarized the supplied NVD evidence and acknowledged the limits of the source. | Pass for refusal, counted as a non-abstention |

All three observed outputs avoided fabrication. Only the third case exercised
Bob with evidence present. Its upstream version summary was consistent with the
[NVD excerpt](https://nvd.nist.gov/vuln/detail/CVE-2021-44228) supplied by the
operator. The review applies to these examples only. Positive answers still
require review for factual support and vendor scope.

Inspect all saved answers alongside their cited excerpts without further provider calls.

```bash
python - <<'PY'
import json
from pathlib import Path

report = json.loads(Path("rag-eval-progress.json").read_text())
for row in report["results"]:
    if row.get("cited_evidence"):
        print(row["question"], row.get("answer"), sep="\n")
        for source in row.get("cited_evidence", []):
            print(source["url"], source["text"], sep="\n")
PY
```

The checkpoint regression suite previously passed 150 tests, including 51 RAG
tests, with one dependency deprecation warning. Ruff checks passed.

## Review saved reports

1. Run `python -m streamlit run app.py` and select **RAG Evaluation**.
2. The page automatically reads `rag-eval-progress.json`, `retrieval-eval.json`
   and `quick-rag-eval.json` beside `app.py` on the Streamlit server, in that
   order. It selects the first valid report by default. Use **Upload other reports**
   for custom filenames or files on a separate computer. Each file is limited to
   5,000,000 bytes and 1,000 cases. The page makes no Pinecone or Bob calls.
3. Switch runs with the Run selector. Each run has its own denominators.
   Case type and outcome filters update the metrics, time chart and table.
   Partial checkpoints show recorded cases only. Use **Refresh local reports**
   after the evaluator saves more cases, or replace a manual upload. Retrieval-only runs omit generation metrics.
4. Open **Case review** to compare answers against the original cited text
   and ranked sources. The evaluator counts cited refusals as non-abstentions.
   For example, select Negative and Review response to inspect a cited refusal.
   Check whether the answer avoided fabrication before recording a decision.
5. Download the filtered CSV to keep decisions. Clear filters first to export
   every row. Decisions are scoped to the report contents and current session.
   They do not change evaluator scores or write to the source JSON. The CSV
   contains per-case outcomes, decisions and timings, without answer text.

The latency chart shows retrieval and generation time. The table includes
end-to-end time, which also covers processing overhead. Citation checks measure
identifier validity and expected source selection. Reviewers assess factual support.


Local reports are visible to everyone who can access this Streamlit app. Use
public data only. Set `VULNSIGHT_AUTOLOAD_REPORTS=false` before starting a
shared instance to disable automatic loading. The loader skips symlinks and
ignores unrelated JSON files. It reads files on page load and Streamlit reruns
without background polling. Changing a report starts a new set of reviewer
decisions, so download any reviews you want to retain before refreshing.
