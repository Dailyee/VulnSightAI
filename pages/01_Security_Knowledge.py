"""Optional RAG page; the Week 1 dashboard remains independent."""

import time

import streamlit as st

st.set_page_config(page_title="Security Knowledge | VulnSight AI", layout="wide")
st.title("Security Knowledge")
st.caption("Public NVD and vendor evidence · Pinecone integrated embeddings · IBM Bob Shell")
st.info("Use public questions only. Do not enter internal scan data, hostnames or credentials.")
try:
    from pinecone.exceptions import PineconeException

    from vulnsight.rag.bob import BobError, BobProvider
    from vulnsight.rag.config import Settings
    from vulnsight.rag.pipeline import answer_question
    from vulnsight.rag.store import PineconeStore
except ImportError:
    st.warning("Install optional dependencies: pip install -r requirements-rag.txt")
    st.stop()

with st.form("rag_question"):
    question = st.text_area("Question", max_chars=1000)
    top_k = st.slider("Retrieved chunks", 1, 10, 5)
    approved = st.checkbox("This question is public and may be sent to Pinecone and IBM Bob.")
    submitted = st.form_submit_button("Retrieve and answer")
if submitted:
    if not approved:
        st.warning("Confirm public-data use before retrieval.")
        st.stop()
    try:
        start = time.monotonic()
        settings = Settings.from_env()
        if not settings.bob_enabled or not settings.bob_key:
            st.warning("Configure Bob on an approved isolated host before enabling generation.")
            st.stop()
        with st.spinner("Retrieving evidence and generating an answer..."):
            result = answer_question(
                question, PineconeStore(settings), BobProvider(settings), top_k
            )
        st.caption(f"{len(result.evidence)} context chunks · {time.monotonic() - start:.2f}s")
        st.text(result.text)
        if not result.grounded:
            st.warning("No validated citations. Treat this result as inconclusive.")
            if result.failure_reason:
                st.caption(result.failure_reason)
        else:
            st.caption("Citation identifiers validated; factual entailment requires human review.")
        for i, source in enumerate(result.evidence, 1):
            with st.expander(f"SOURCE-{i} · {source.cve_id} · score {source.score:.3f}"):
                st.caption(source.title)
                st.link_button("Open original source", source.source_url)
                st.caption(f"Source last modified: {source.modified}")
                st.text(source.text)
    except BobError as exc:
        st.error(f"IBM Bob generation failed: {exc}")
    except (ValueError, PineconeException, OSError):
        st.error(
            "RAG request failed. Check configuration, index readiness and service availability."
        )
