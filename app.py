
import streamlit as st
import pandas as pd
from modules.database import database
from modules.security_engine import security_engine

st.set_page_config(
    page_title="SENTINEL | Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# SENTINEL THEME
st.markdown("""
<style>
.stApp {
    background-color: #050b14;
    color: #e6f1ff;
}
section[data-testid="stSidebar"] {
    background-color: #091321;
    border-right: 1px solid #00e5ff33;
}
h1, h2, h3 {
    color: #00e5ff !important;
}
div[data-testid="stMetric"] {
    background-color: #0b1726;
    border: 1px solid #00e5ff33;
    padding: 16px;
    border-radius: 12px;
}
</style>
""", unsafe_allow_html=True)

# HEADER
st.title("🛡️ SENTINEL")
st.caption("Next-Generation Defensive Cybersecurity Platform")
st.markdown("`SYSTEM STATUS: ONLINE`  |  `DEFENSIVE MODE`")

st.divider()

# NAVIGATION
modules = [
    "Command Center",
    "Threat Intelligence",
    "Sentinel AI",
    "Security Lab",
    "Incident Response",
    "Sentinel Predict",
    "Security DNA",
    "Settings"
]

selected_module = st.sidebar.radio(
    "SENTINEL NAVIGATION",
    modules
)

st.sidebar.divider()
st.sidebar.success("Platform Online")
st.sidebar.caption("Defensive Security Operations")

# LOAD DATABASE DATA
try:
    events = database.get_events()
except Exception:
    events = []

try:
    incidents = database.get_incidents()
except Exception:
    incidents = []

events_df = pd.DataFrame(events)
incidents_df = pd.DataFrame(incidents)

# COMMAND CENTER
if selected_module == "Command Center":

    st.subheader("⚡ Security Operations Center")

    total_events = len(events_df)
    total_incidents = len(incidents_df)

    if not incidents_df.empty and "status" in incidents_df.columns:
        open_incidents = incidents_df[
            incidents_df["status"].astype(str).str.lower().isin(
                ["open", "investigating"]
            )
        ]
        open_count = len(open_incidents)
    else:
        open_count = 0

    if not events_df.empty and "severity" in events_df.columns:
        critical_events = events_df[
            events_df["severity"].astype(str).str.lower() == "critical"
        ]
        critical_count = len(critical_events)
    else:
        critical_count = 0

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Security Events", total_events)
    col2.metric("Total Incidents", total_incidents)
    col3.metric("Open Incidents", open_count)
    col4.metric("Critical Events", critical_count)

    st.divider()

    st.subheader("Recent Security Events")

    if not events_df.empty:

        if "timestamp" in events_df.columns:
            events_df = events_df.sort_values(
                "timestamp",
                ascending=False
            )

        st.dataframe(
            events_df.head(15),
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info(
            "No security events recorded yet. "
            "Visit Threat Intelligence to analyze your first event."
        )

    st.divider()

    st.subheader("Incident Status")

    if not incidents_df.empty and "status" in incidents_df.columns:

        status_counts = incidents_df["status"].value_counts()

        st.bar_chart(status_counts)

    else:
        st.info("No incident data available.")

    st.divider()

    st.subheader("Security Engine")

    try:
        score = security_engine.calculate_security_score()

        st.metric(
            "Security Engine Score",
            f"{score}/100"
        )

    except Exception:
        st.info("Security engine score unavailable.")

# MODULE STATUS
else:

    module_descriptions = {
        "Threat Intelligence": "Security event analysis and threat classification.",
        "Sentinel AI": "AI-assisted defensive security intelligence.",
        "Security Lab": "Safe security testing and configuration analysis.",
        "Incident Response": "Security incident tracking and remediation.",
        "Sentinel Predict": "Security trends and explainable risk forecasting.",
        "Security DNA": "Multidimensional defensive security profiling.",
        "Settings": "Platform preferences and configuration."
    }

    st.subheader(f"🔐 {selected_module}")

    st.write(
        module_descriptions.get(
            selected_module,
            "SENTINEL security module."
        )
    )

    st.info(
        "Use the Streamlit Pages navigation to open the detailed module. "
        "This Command Center currently provides centralized overview navigation."
    )

st.divider()

st.caption(
    "SENTINEL | Defensive Cybersecurity Operations Platform"
)

st.caption(
    "Security analytics are based on recorded data and configured rules."
)
