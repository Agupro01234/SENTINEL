import streamlit as st
import pandas as pd
import random
from datetime import datetime

st.set_page_config(
    page_title="SENTINEL | Cyber Defense",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
.stApp {
    background: #05080f;
    color: #d8e6f5;
}
[data-testid="stSidebar"] {
    background: #090f1b;
    border-right: 1px solid #123044;
}
h1, h2, h3 {
    color: #00e5ff !important;
}
div[data-testid="stMetric"] {
    background: #0b1422;
    border: 1px solid #123044;
    padding: 18px;
    border-radius: 12px;
}
div[data-testid="stMetricValue"] {
    color: #00ff9c;
}
.stButton button {
    background: #00d9ff;
    color: #061018;
    border-radius: 8px;
    font-weight: bold;
}
</style>
""", unsafe_allow_html=True)

st.sidebar.title("🛡️ SENTINEL")
st.sidebar.caption("NEXT-GEN CYBER DEFENSE")
st.sidebar.markdown("---")

page = st.sidebar.radio(
    "SYSTEM NAVIGATION",
    [
        "Command Center",
        "Threat Intelligence",
        "Sentinel AI",
        "Security Lab",
        "Incident Response",
        "Sentinel Predict",
        "Security DNA",
        "Settings"
    ]
)

st.sidebar.markdown("---")
st.sidebar.caption("SYSTEM STATUS: ONLINE")
st.sidebar.caption("VERSION: 0.1.0")

if page == "Command Center":

    st.title("🛡️ SENTINEL COMMAND CENTER")
    st.caption("NEXT-GENERATION DEFENSIVE SECURITY PLATFORM")

    st.success("SYSTEM ONLINE | DEMONSTRATION MODE")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Security Score", "87/100", "+3")
    col2.metric("Threat Alerts", "12", "-2")
    col3.metric("Systems Monitored", "8", "+1")
    col4.metric("Critical Incidents", "0", "Stable")

    st.markdown("---")

    left, right = st.columns([2, 1])

    with left:
        st.subheader("Security Activity")

        events = pd.DataFrame({
            "Time": [
                "12:01:04",
                "12:02:15",
                "12:04:30",
                "12:06:42",
                "12:08:10",
                "12:10:55"
            ],
            "Event": [
                "System integrity check",
                "Unusual login pattern",
                "Firewall policy reviewed",
                "Suspicious request detected",
                "Application scan completed",
                "Access control verified"
            ],
            "Severity": [
                "INFO",
                "MEDIUM",
                "INFO",
                "HIGH",
                "INFO",
                "INFO"
            ]
        })

        st.dataframe(
            events,
            use_container_width=True,
            hide_index=True
        )

    with right:
        st.subheader("Security DNA")

        st.write("Exposure")
        st.progress(0.82)

        st.write("Resilience")
        st.progress(0.91)

        st.write("Identity")
        st.progress(0.88)

        st.write("Integrity")
        st.progress(0.94)

    st.markdown("---")

    st.subheader("Threat Distribution")

    chart_data = pd.DataFrame({
        "Category": [
            "Low",
            "Medium",
            "High",
            "Critical"
        ],
        "Events": [18, 9, 3, 0]
    })

    st.bar_chart(
        chart_data,
        x="Category",
        y="Events",
        color="#00d9ff"
    )

    st.caption(
        "All metrics and events shown are illustrative demo data, "
        "not live security findings."
    )

else:
    st.title(f"🛡️ {page.upper()}")
    st.info(
        f"{page} module initialized. "
        "Full functionality will be developed in a future phase."
    )

    st.markdown("""
    ### SENTINEL SYSTEM

    - Module status: INITIALIZED
    - Core platform: ONLINE
    - Security mode: DEFENSIVE
    - Development status: IN PROGRESS
    """)
