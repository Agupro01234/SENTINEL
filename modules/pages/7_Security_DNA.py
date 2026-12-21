
import streamlit as st
import pandas as pd
from datetime import datetime

from modules.database import database

st.set_page_config(
    page_title="Sentinel Security DNA",
    page_icon="🧬",
    layout="wide"
)

st.title("🧬 SENTINEL SECURITY DNA")
st.caption("Live security posture analytics powered by Sentinel event and incident data.")

# Load live database records
try:
    events = database.get_events() or []
    incidents = database.get_incidents() or []
except Exception as error:
    st.error(f"Unable to load security analytics: {error}")
    events = []
    incidents = []

events_df = pd.DataFrame(events)
incidents_df = pd.DataFrame(incidents)

# Normalize security values
def get_risk(event):
    try:
        return float(event.get("risk_score", event.get("score", 0)))
    except (TypeError, ValueError):
        return 0.0

def get_severity(event):
    return str(event.get("severity", "Unknown")).lower()

event_count = len(events)
incident_count = len(incidents)

high_risk_events = sum(
    1 for event in events
    if get_risk(event) >= 70
)

critical_events = sum(
    1 for event in events
    if get_severity(event) == "critical"
)

open_incidents = sum(
    1 for incident in incidents
    if str(incident.get("status", "Open")).lower()
    not in ("resolved", "closed")
)

average_risk = (
    sum(get_risk(event) for event in events) / event_count
    if event_count else 0
)

# Security DNA dimensions
exposure_score = max(0, 100 - min(100, average_risk))
resilience_score = max(0, 100 - min(100, open_incidents * 15))
behavior_score = max(0, 100 - min(100, high_risk_events * 10))
identity_score = 100
integrity_score = max(0, 100 - min(100, critical_events * 20))
response_score = max(0, 100 - min(100, open_incidents * 20))

dna_scores = {
    "Exposure": exposure_score,
    "Resilience": resilience_score,
    "Behavior": behavior_score,
    "Identity": identity_score,
    "Integrity": integrity_score,
    "Response": response_score
}

overall_score = sum(dna_scores.values()) / len(dna_scores)

# Dashboard metrics
col1, col2, col3, col4 = st.columns(4)

col1.metric("DNA Score", f"{overall_score:.1f}/100")
col2.metric("Security Events", event_count)
col3.metric("Security Incidents", incident_count)
col4.metric("Open Incidents", open_incidents)

st.divider()

# DNA dimensions
st.subheader("Security DNA Profile")

for dimension, score in dna_scores.items():
    st.write(f"**{dimension}** — {score:.1f}/100")
    st.progress(int(score))

st.divider()

# Analytics details
left, right = st.columns(2)

with left:
    st.subheader("Event Risk Analytics")

    if events:
        risk_data = pd.DataFrame({
            "Event": range(1, len(events) + 1),
            "Risk Score": [get_risk(event) for event in events]
        })

        st.line_chart(risk_data.set_index("Event"))
        st.write(f"High-risk events: {high_risk_events}")
        st.write(f"Critical events: {critical_events}")
        st.write(f"Average risk score: {average_risk:.1f}")
    else:
        st.info("No security events found yet. Run an analysis in Threat Intelligence.")

with right:
    st.subheader("Incident Resilience")

    if incidents:
        status_counts = incidents_df["status"].fillna("Unknown").value_counts()
        st.bar_chart(status_counts)
    else:
        st.info("No incidents found yet.")

    st.write(f"Open incidents: {open_incidents}")
    st.write(f"Total incidents: {incident_count}")

st.divider()

# Latest security activity
st.subheader("Latest Security Activity")

if events:
    st.dataframe(
        events_df.head(10),
        use_container_width=True,
        hide_index=True
    )
else:
    st.info("Security activity will appear here when events are recorded.")

# Export profile
st.subheader("Export Security DNA")

report = pd.DataFrame({
    "Dimension": list(dna_scores.keys()),
    "Score": list(dna_scores.values())
})

st.download_button(
    label="Download Security DNA Report",
    data=report.to_csv(index=False),
    file_name="sentinel_security_dna.csv",
    mime="text/csv"
)

st.caption(
    "Security DNA is a rule-based posture indicator, not a certified security rating "
    "or a machine-learning prediction."
)
