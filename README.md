# VulnSight AI

Agentic security intelligence and vulnerability analytics platform, developed incrementally through an AI engineering course.

## Current status
Project initialization; no working application or measured evaluation results yet.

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
python -m pytest -v
streamlit run app.py
```

The development branch implements five views with synthetic data, CSV upload and export. Download the sample CSV for the input schema. EPSS is a fraction from 0 to 1; booleans are true/false; dates are ISO dates. Each finding ID identifies one snapshot record. Risk and SLA thresholds are illustrative policies. Historical scan reconciliation and real intelligence integrations are not implemented. Runtime validation is pending.
