
import streamlit as st
import pandas as pd

from modules.security_engine import security_engine
from modules.database import database

st.set_page_config(
    page_title="SENTINEL | Threat Intelligence",
    page_icon="🔎",
    layout="wide"
)

st.markdown("""
<style>
.stApp {
    background: #05080f;
    color: #d8e6f5;
}
[data-testid="stSidebar"] {
    background: #090f1b;
}
h1, h2, h3 {
    color: #00d9ff !important;
}
div[data-testid="stMetric"] {
    background: #0b1422;
    border: 1px solid #123044;
    padding: 16px;
    border-radius: 12px;
}
</style>
""", unsafe_allow_html=True)

st.title("🔎 THREAT INTELLIGENCE")
st.caption("SENTINEL | DEFENSIVE SECURITY EVENT ANALYSIS")

st.info(
    "Analyze security events using SENTINEL's "
    "initial rule-based detection engine."
)

st.markdown("---")

st.subheader("Event Analysis")

with st.form("threat_analysis_form"):

    event_text = st.text_area(
        "Security Event",
        placeholder=(
            "Example: Multiple failed login attempts "
            "detected on our application"
        ),
        height=120
    )

    submitted = st.form_submit_button(
        "ANALYZE EVENT",
        use_container_width=True
    )

if submitted:

    if not event_text.strip():

        st.warning("Please enter a security event.")

    else:

        result = security_engine.analyze_event(
            event_text
        )

        database.save_event(result)

        st.session_state["latest_threat_result"] = result

        st.success("Event analysis completed.")

result = st.session_state.get(
    "latest_threat_result"
)

if result:

    st.markdown("---")
    st.subheader("Analysis Results")

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Severity",
        result["severity"]
    )

    col2.metric(
        "Risk Score",
        f'{result["risk_score"]}/100'
    )

    col3.metric(
        "Classification",
        result["status"]
    )

    st.write("**Analyzed Event**")
    st.write(result["event"])

    st.write("**Detection Findings**")

    for finding in result["findings"]:

        st.warning(finding)

    st.caption(
        "Rule-based match only. This is not proof of an attack."
    )

st.markdown("---")

st.subheader("Saved Security Events")

saved_events = database.get_events(limit=100)

if saved_events:

    df = pd.DataFrame(saved_events)

    df["findings"] = df["findings"].apply(
        lambda x: ", ".join(x)
        if isinstance(x, list)
        else str(x)
    )

    st.dataframe(
        df,
        use_container_width=True,
        hide_index=True
    )

    st.download_button(
        "EXPORT SECURITY EVENTS",
        data=df.to_csv(index=False),
        file_name="sentinel_security_events.csv",
        mime="text/csv"
    )

else:

    st.info("No saved security events yet.")

st.markdown("---")

st.caption(
    "SENTINEL THREAT INTELLIGENCE | VERSION 0.2"
)
