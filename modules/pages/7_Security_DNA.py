
import streamlit as st
import pandas as pd
from datetime import datetime

from modules.database import database

st.set_page_config(
    page_title="SENTINEL | Security DNA",
    page_icon="🧬",
    layout="wide"
)

st.title("🧬 SENTINEL SECURITY DNA")
st.caption(
    "Security posture profiling • Risk dimensions • Defensive resilience"
)

st.divider()

st.info(
    "Security DNA generates an explainable security profile from "
    "recorded SENTINEL events and incidents. It is an analytical "
    "indicator, not a full infrastructure audit."
)

# LOAD DATA
try:
    events = database.get_events()
except Exception as e:
    st.error(f"Unable to load security events: {e}")
    events = []

try:
    incidents = database.get_incidents()
except Exception as e:
    st.error(f"Unable to load incidents: {e}")
    incidents = []

events_df = pd.DataFrame(events)
incidents_df = pd.DataFrame(incidents)

# DIMENSION SCORING
# Scores begin at 100 and decrease based on recorded risk indicators.
# These are transparent demo rules, not validated security benchmarks.

dimensions = {
    "Exposure": 100,
    "Resilience": 100,
    "Behavior": 100,
    "Identity": 100,
    "Integrity": 100,
    "Response": 100
}

findings = {
    "Exposure": [],
    "Resilience": [],
    "Behavior": [],
    "Identity": [],
    "Integrity": [],
    "Response": []
}

def lower_score(dimension, points, reason):
    dimensions[dimension] = max(
        0,
        dimensions[dimension] - points
    )
    findings[dimension].append(reason)

if not events_df.empty:

    # Use available event text fields for transparent keyword checks.
    text_columns = [
        column for column in
        ["event", "description", "message", "findings", "category"]
        if column in events_df.columns
    ]

    if text_columns:
        event_text = events_df[text_columns].fillna("").astype(str)
        combined_text = event_text.agg(" ".join, axis=1).str.lower()
    else:
        combined_text = pd.Series(
            [""] * len(events_df)
        )

    severity_column = (
        "severity" if "severity" in events_df.columns else None
    )

    if severity_column:
        severity = (
            events_df[severity_column]
            .fillna("Unknown")
            .astype(str)
            .str.lower()
        )
    else:
        severity = pd.Series(
            ["unknown"] * len(events_df)
        )

    critical_count = (severity == "critical").sum()
    high_count = (severity == "high").sum()

    if critical_count:
        lower_score(
            "Exposure",
            min(40, critical_count * 15),
            f"{critical_count} Critical event(s) recorded."
        )

    if high_count:
        lower_score(
            "Exposure",
            min(30, high_count * 8),
            f"{high_count} High severity event(s) recorded."
        )

    suspicious_count = combined_text.str.contains(
        "suspicious|anomal|unusual|malicious",
        regex=True,
        na=False
    ).sum()

    if suspicious_count:
        lower_score(
            "Behavior",
            min(35, suspicious_count * 8),
            f"{suspicious_count} event(s) mention suspicious or unusual behavior."
        )

    identity_count = combined_text.str.contains(
        "login|authentication|brute force|credential|privilege",
        regex=True,
        na=False
    ).sum()

    if identity_count:
        lower_score(
            "Identity",
            min(35, identity_count * 6),
            f"{identity_count} identity or authentication-related event(s) recorded."
        )

    integrity_count = combined_text.str.contains(
        "malware|integrity|unauthorized change|tamper",
        regex=True,
        na=False
    ).sum()

    if integrity_count:
        lower_score(
            "Integrity",
            min(40, integrity_count * 10),
            f"{integrity_count} integrity-related event(s) recorded."
        )

    if critical_count or high_count:
        lower_score(
            "Resilience",
            min(35, critical_count * 10 + high_count * 5),
            "High-severity activity may indicate resilience risks."
        )

# INCIDENT RESPONSE PROFILE
if not incidents_df.empty:

    if "status" in incidents_df.columns:

        status = (
            incidents_df["status"]
            .fillna("Unknown")
            .astype(str)
            .str.lower()
        )

        open_incidents = status.isin(
            ["open", "investigating"]
        ).sum()

        resolved_incidents = status.isin(
            ["resolved", "closed"]
        ).sum()

        if open_incidents:
            lower_score(
                "Response",
                min(50, open_incidents * 10),
                f"{open_incidents} incident(s) remain open or under investigation."
            )

        if resolved_incidents:
            findings["Response"].append(
                f"{resolved_incidents} incident(s) marked resolved or closed."
            )

# OVERALL SCORE
overall_score = round(
    sum(dimensions.values()) / len(dimensions)
)

if overall_score >= 85:
    profile = "STRONG"
elif overall_score >= 70:
    profile = "MODERATE"
elif overall_score >= 50:
    profile = "ELEVATED RISK"
else:
    profile = "HIGH RISK"

# PROFILE DASHBOARD
st.subheader("Security Profile")

col1, col2, col3 = st.columns(3)

col1.metric(
    "Overall DNA Score",
    f"{overall_score}/100"
)

col2.metric(
    "Security Profile",
    profile
)

col3.metric(
    "Dimensions",
    len(dimensions)
)

st.divider()

# DIMENSION VISUALIZATION
st.subheader("Security Dimensions")

score_df = pd.DataFrame(
    {
        "Dimension": list(dimensions.keys()),
        "Score": list(dimensions.values())
    }
)

st.bar_chart(
    score_df.set_index("Dimension")
)

st.divider()

# DIMENSION DETAILS
st.subheader("Dimension Analysis")

for dimension, score in dimensions.items():

    with st.expander(
        f"{dimension} — {score}/100"
    ):

        st.progress(score / 100)

        if findings[dimension]:

            for finding in findings[dimension]:
                st.write(f"• {finding}")

        else:

            st.success(
                "No negative indicators were found in the "
                "currently recorded data for this dimension."
            )

st.divider()

# PROFILE RECOMMENDATIONS
st.subheader("Defensive Recommendations")

recommendations = {
    "Exposure": "Review asset exposure, security configurations, and recorded critical findings.",
    "Resilience": "Review recovery plans, backups, and protective controls.",
    "Behavior": "Continue monitoring for unusual activity and investigate relevant alerts.",
    "Identity": "Review authentication policies, account protections, and access permissions.",
    "Integrity": "Review change controls, software integrity, and endpoint protection.",
    "Response": "Track open incidents, document actions, and verify remediation."
}

weakest_dimension = min(
    dimensions,
    key=dimensions.get
)

st.warning(
    f"Priority dimension: {weakest_dimension} "
    f"({dimensions[weakest_dimension]}/100)"
)

st.write(
    recommendations[weakest_dimension]
)

for dimension, score in dimensions.items():

    if score < 85:
        st.write(
            f"**{dimension}:** {recommendations[dimension]}"
        )

st.divider()

# EXPORT PROFILE
report = pd.DataFrame(
    [
        {
            "Dimension": dimension,
            "Score": score,
            "Findings": " | ".join(findings[dimension])
        }
        for dimension, score in dimensions.items()
    ]
)

st.download_button(
    "Export Security DNA Report",
    data=report.to_csv(index=False),
    file_name="sentinel_security_dna.csv",
    mime="text/csv"
)

st.caption(
    "SENTINEL Security DNA | Explainable Defensive Security Profiling"
)

st.caption(
    f"Profile generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
)
