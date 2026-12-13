"""Initial VulnSight AI application shell."""
import streamlit as st

st.set_page_config(page_title="VulnSight AI", page_icon="🛡️", layout="wide")
st.title("VulnSight AI")
st.caption("Security intelligence and vulnerability analytics")
st.sidebar.header("VulnSight AI")
st.info("Project foundation: vulnerability dataset ingestion and analytics are planned for the next milestone.")
st.subheader("Course roadmap")
st.write("Analytics → Gen AI → RAG → Agents → Local models → Evals → Security")
