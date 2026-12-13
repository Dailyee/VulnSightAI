# Course-aligned roadmap

| Release | Scope | Acceptance criteria |
|---|---|---|
| v0.1 | CSV analytics and dashboard | Validated upload, shared filters, unique CVEs vs findings, risk queue, export, tests |
| v0.2 | Gen AI copilot | Typed tool calls, structured outputs, provider abstraction, token and latency budgets, fallback |
| v0.3 | RAG | Advisory ingestion, chunking, embeddings, hybrid retrieval, metadata filters, reranking, evidence citations and abstention |
| v0.4 | Agents | Bounded LangGraph workflow, read-only MCP tools, A2A demo, human review |
| v0.5 | Local models | Ollama benchmark, separate training and held-out eval sets, LoRA/QLoRA comparison where hardware permits |
| v0.6 | Assurance | Golden datasets, groundedness and tool evals, calibrated judge, traces, CI regression gates |
| v1.0 | Security | Injection and leakage tests, tool authorization, redaction, audit, execution budgets and deployment review |

Each release records actual prompts, screenshots, test results, limitations and demo. Security and deterministic tests start in v0.1, not only in the final release.
