# Architecture

## Initial architecture

```mermaid
flowchart TD
 U[Streamlit UI] --> C[Python core]
 C --> I[CSV validation and normalization]
 C --> A[Analytics]
 C --> R[Deterministic risk policy]
 I --> D[Synthetic dataset]
```

Keep UI, ingestion, analytics and risk logic separate. Introduce stable typed finding and scan models; distinguish unique CVEs, affected instances and repeated observations. Missing findings in incomplete scans do not establish remediation.

## Target architecture (proposed)

```mermaid
flowchart TD
 U[UI] --> G[Policy and application gateway]
 G --> O[Bounded agent orchestration]
 O --> T[Read-only tools and MCP]
 O --> R[Hybrid RAG]
 O --> M[Model provider gateway]
 T --> C[Deterministic analytics]
 R --> Q[Vector store and advisory metadata]
 O --> H[Human review]
 O --> E[Evaluation and tracing]
```

Add FastAPI, persistent storage and independent agents only when justified. Exact package applicability and risk calculations remain deterministic. Treat retrieved text as data, not instructions. No external write without authorization.
