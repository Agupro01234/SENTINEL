
import streamlit as st
import pandas as pd
from datetime import datetime, timedelta
from modules.database import database

st.set_page_config(
    page_title="SENTINEL | Predict",
    page_icon="📈",
    layout="wide"
)

st.title("📈 SENTINEL PREDICT")
st.caption("Security analytics • Risk forecasting • Pattern detection")

st.divider()

st.info(
    "Predict uses explainable statistical analysis of recorded security events. "
    "It is an analytical risk indicator, not a trained machine-learning model."
)

# LOAD SECURITY EVENTS
try:
    events = database.get_events()

except Exception as e:
    st.error(f"Unable to load security events: {e}")
    st.stop()

if not events:

    st.warning(
        "No security events available. "
        "Run event analysis in Threat Intelligence first."
    )

    st.stop()

df = pd.DataFrame(events)

# NORMALIZE DATA
if "timestamp" not in df.columns:
    st.error("Event records do not contain timestamps.")
    st.stop()

df["timestamp"] = pd.to_datetime(
    df["timestamp"],
    errors="coerce"
)

df = df.dropna(subset=["timestamp"])

if df.empty:
    st.warning("No valid timestamped events found.")
    st.stop()

if "severity" not in df.columns:
    df["severity"] = "Unknown"

df["severity"] = (
    df["severity"]
    .astype(str)
    .str.title()
)

if "risk_score" in df.columns:
    df["risk_score"] = pd.to_numeric(
        df["risk_score"],
        errors="coerce"
    ).fillna(0)

elif "score" in df.columns:
    df["risk_score"] = pd.to_numeric(
        df["score"],
        errors="coerce"
    ).fillna(0)

else:
    severity_scores = {
        "Critical": 100,
        "High": 75,
        "Medium": 50,
        "Low": 25,
        "Info": 10,
        "Unknown": 0
    }

    df["risk_score"] = df["severity"].map(
        severity_scores
    ).fillna(0)

# SECURITY RISK SCORE
risk_score = round(
    df["risk_score"].mean()
)

risk_score = max(
    0,
    min(100, risk_score)
)

if risk_score >= 75:
    risk_label = "HIGH RISK"
elif risk_score >= 45:
    risk_label = "MODERATE RISK"
else:
    risk_label = "LOW RISK"

# TIME WINDOWS
now = datetime.now()

recent_start = now - timedelta(days=7)
previous_start = now - timedelta(days=14)

recent_events = df[
    df["timestamp"] >= recent_start
]

previous_events = df[
    (df["timestamp"] >= previous_start)
    & (df["timestamp"] < recent_start)
]

recent_count = len(recent_events)
previous_count = len(previous_events)

# TREND ANALYSIS
if recent_count > previous_count:
    trend = "Increasing"
    trend_description = (
        "Recorded event activity has increased "
        "compared with the previous 7-day period."
    )

elif recent_count < previous_count:
    trend = "Decreasing"
    trend_description = (
        "Recorded event activity has decreased "
        "compared with the previous 7-day period."
    )

else:
    trend = "Stable"
    trend_description = (
        "Recorded event activity is stable "
        "compared with the previous 7-day period."
    )

# DASHBOARD
st.subheader("Security Risk Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric(
    "Risk Score",
    f"{risk_score}/100"
)

col2.metric(
    "Risk Classification",
    risk_label
)

col3.metric(
    "Events: Last 7 Days",
    recent_count
)

col4.metric(
    "Activity Trend",
    trend
)

st.divider()

# SEVERITY DISTRIBUTION
st.subheader("Threat Severity Distribution")

severity_counts = df["severity"].value_counts()

st.bar_chart(severity_counts)

st.divider()

# EVENT ACTIVITY TREND
st.subheader("Security Event Activity")

df["event_day"] = df["timestamp"].dt.date

daily_activity = (
    df.groupby("event_day")
    .size()
    .reset_index(name="events")
)

daily_activity = daily_activity.set_index(
    "event_day"
)

st.line_chart(
    daily_activity["events"]
)

st.divider()

# TREND ANALYSIS
st.subheader("7-Day Activity Analysis")

col1, col2 = st.columns(2)

with col1:
    st.metric(
        "Previous 7 Days",
        previous_count
    )

with col2:
    st.metric(
        "Latest 7 Days",
        recent_count,
        delta=recent_count - previous_count
    )

st.write(trend_description)

if recent_count > previous_count:

    st.warning(
        "Activity is increasing. Review recent high-severity "
        "events and investigate unusual activity."
    )

elif recent_count < previous_count:

    st.success(
        "Recorded activity is decreasing. "
        "Continue monitoring to confirm this trend."
    )

else:

    st.info(
        "Activity remains stable. "
        "Continue routine security monitoring."
    )

st.divider()

# HIGH-RISK EVENT REVIEW
st.subheader("High-Risk Events")

high_risk = df[
    df["severity"].isin(
        ["Critical", "High"]
    )
]

if not high_risk.empty:

    st.dataframe(
        high_risk.sort_values(
            "timestamp",
            ascending=False
        ),
        use_container_width=True,
        hide_index=True
    )

else:

    st.success(
        "No Critical or High severity events "
        "were found in the stored records."
    )

st.divider()

# EXPORT
st.download_button(
    "Export Predict Analytics",
    data=df.to_csv(index=False),
    file_name="sentinel_predict_report.csv",
    mime="text/csv"
)

st.caption(
    "SENTINEL Predict | Explainable Defensive Risk Analytics"
)
