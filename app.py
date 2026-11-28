"""Streamlit entry point for the cloud security and resilience project."""

import tempfile
from pathlib import Path

import pandas as pd
import streamlit as st

import config_user_arg_credentials as config
from cloudsec.comparison import build_comparison
from cloudsec.scanner import calculate_score, scan_azure_storage, scan_demo
from cloudsec.static_scanner import scan_static


st.set_page_config(page_title="Cloud Security Framework", layout="wide")
st.title("Cloud Security & Resilience Framework")
st.caption(
    "Course-project prototype: a read-only Azure storage posture check and a "
    "qualitative redundancy/failover comparison."
)

scan_tab, compare_tab, roadmap_tab = st.tabs(
    ["Security posture", "Redundancy comparison", "Project roadmap"]
)

with scan_tab:
    st.subheader("Storage security posture")
    mode = st.radio(
        "Data source",
        [
            "Local demonstration data",
            "Read-only Azure scan",
            "Static analysis (Terraform / YAML)",
        ],
        horizontal=True,
    )
    findings = []
    scan_completed = False
    if mode == "Local demonstration data":
        findings = scan_demo()
        scan_completed = True
        st.info("Showing illustrative findings only; no Azure account is accessed.")
    elif mode == "Read-only Azure scan":
        subscription_id = st.text_input(
            "Azure subscription ID",
            value=config.AZURE_SUBSCRIPTION_ID,
        )
        st.caption(
            "Uses your Azure CLI/DefaultAzureCredential login and reads Azure Resource "
            "Graph data. It does not create, modify, or delete resources."
        )
        if st.button("Scan storage accounts", type="primary"):
            if not subscription_id.strip():
                st.error("Enter a subscription ID or set AZURE_SUBSCRIPTION_ID.")
            else:
                from azure.core.exceptions import AzureError

                try:
                    findings = scan_azure_storage(subscription_id.strip())
                    scan_completed = True
                except AzureError as exc:
                    st.error(
                        f"Azure scan failed: {exc}. Confirm you are signed in and have "
                        "Reader access plus permission to query Azure Resource Graph."
                    )
    else:
        uploaded_file = st.file_uploader(
            "Upload Terraform, YAML, or JSON/ARM",
            type=["tf", "yaml", "yml", "json"],
        )
        if uploaded_file is not None:
            temporary_path = None
            try:
                suffix = Path(uploaded_file.name).suffix.lower()
                with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as temp_file:
                    temp_file.write(uploaded_file.getvalue())
                    temporary_path = temp_file.name
                findings = scan_static([temporary_path])
                scan_completed = True
            except (OSError, RuntimeError, ValueError) as exc:
                st.error(f"Static scan failed: {exc}")
            finally:
                if temporary_path is not None:
                    try:
                        Path(temporary_path).unlink(missing_ok=True)
                    except OSError as exc:
                        st.warning(f"Could not remove temporary upload: {exc}")

    if scan_completed:
        score = calculate_score(findings)
        metric_col, count_col = st.columns(2)
        metric_col.metric("Framework score (prototype)", f"{score}/100")
        count_col.metric("Findings", len(findings))
        st.warning(
            "This is a simple project rubric score, not Microsoft's Azure Secure Score "
            "or a CIS certification."
        )
        st.dataframe(
            pd.DataFrame(
                [finding.to_dict() for finding in findings],
                columns=["severity", "resource", "issue", "recommendation"],
            ),
            hide_index=True,
        )
    elif mode == "Read-only Azure scan":
        st.info("Run a scan to see results. An empty result means no configured checks failed.")
    elif mode == "Static analysis (Terraform / YAML)" and uploaded_file is None:
        st.info("Upload a supported file to run the pre-deployment Checkov scan.")

with compare_tab:
    st.subheader("Storage redundancy × failover strategy")
    st.write(
        "This first version compares design trade-offs. Cost and latency are qualitative "
        "because actual results depend on region, workload, traffic, and current Azure prices."
    )
    st.dataframe(build_comparison(), hide_index=True, width="stretch")
    st.info(
        "No storage accounts or failovers are deployed or triggered by this prototype. "
        "Add measured workload results to the report as a later project milestone."
    )

with roadmap_tab:
    st.subheader("Suggested implementation sequence")
    st.markdown(
        """
        1. Run the local demo and confirm the two modules work.
        2. Sign in with Azure CLI and test the read-only storage scan on a sandbox subscription.
        3. Add a scoped set of security checks and document the scoring rubric.
        4. Choose one small, non-production workload and define its read/write test and
           failover procedure before deploying anything.
        5. Capture real latency and recovery measurements; get current cost estimates from
           Azure Cost Management or the Azure pricing calculator.
        6. Compare measurements with the qualitative baseline and write recommendations.

        See `README.md` for setup, limitations, and the full report outline.
        """
    )
