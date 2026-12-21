
import streamlit as st
import pandas as pd
from google import genai

from modules.security_engine import security_engine
from modules.database import database

st.set_page_config(
    page_title="SENTINEL | Threat Intelligence",
    page_icon="🔍",
    layout="wide"
)

st.title("🔍 SENTINEL THREAT INTELLIGENCE")
st.caption("Threat detection • Event analysis • AI investigation")

st.divider()

# GEMINI CONFIGURATION
try:
    client = genai.Client(
        api_key=st.secrets["GEMINI_API_KEY"]
    )
except Exception:
    client = None

# EVENT ANALYSIS
st.subheader("Security Event Analysis")

with st.form("event_analysis_form"):

    event_text = st.text_area(
        "Security Event",
        placeholder="Paste a defensive security log or describe a suspicious event...",
        height=180
    )

    submitted = st.form_submit_button(
        "ANALYZE EVENT",
        use_container_width=True
    )

if submitted:

    if not event_text.strip():

        st.warning("Enter a security event first.")

    else:

        try:

            result = security_engine.analyze_event(
                event_text
            )

            database.save_event(
                {
                    "event": event_text,
                    "severity": result.get("severity", "Unknown"),
                    "risk_score": result.get("score", 0),
                    "findings": str(result.get("findings", [])),
                    "timestamp": result.get("timestamp", "")
                }
            )

            st.session_state["sentinel_last_event"] = event_text
            st.session_state["sentinel_last_result"] = result

            st.success("Event analyzed and saved.")

        except Exception as e:

            st.error("Event analysis failed.")
            st.code(str(e))

# DISPLAY ANALYSIS
if "sentinel_last_result" in st.session_state:

    result = st.session_state["sentinel_last_result"]
    analyzed_event = st.session_state["sentinel_last_event"]

    st.divider()

    st.subheader("Rule-Based Analysis")

    col1, col2 = st.columns(2)

    col1.metric(
        "Severity",
        str(result.get("severity", "Unknown"))
    )

    col2.metric(
        "Risk Score",
        str(result.get("score", 0))
    )

    st.write("### Findings")

    st.write(
        result.get("findings", "No findings available.")
    )

    st.divider()

    # GEMINI AI INVESTIGATION
    st.subheader("🤖 Sentinel AI Investigation")

    st.caption(
        "Gemini will review the event and rule-based findings "
        "to provide defensive analysis."
    )

    if st.button(
        "INVESTIGATE WITH SENTINEL AI",
        use_container_width=True
    ):

        if client is None:

            st.error(
                "Gemini is unavailable. Check GEMINI_API_KEY "
                "in Streamlit Cloud Secrets."
            )

        else:

            prompt = f"""
You are SENTINEL AI, a defensive cybersecurity analyst.

Analyze the following security event for a system the user owns
or is authorized to assess.

Security Event:
{analyzed_event}

SENTINEL Rule-Based Results:
Severity: {result.get("severity", "Unknown")}
Risk Score: {result.get("score", 0)}
Findings: {result.get("findings", [])}

Provide:

1. Executive Summary
2. Potential Security Concern
3. Risk Interpretation
4. Defensive Investigation Steps
5. Recommended Mitigations
6. Additional Evidence to Collect
7. Confidence and Limitations

Do not claim that the event is confirmed malicious without evidence.
Focus only on defensive analysis and remediation.
"""

            with st.spinner(
                "Sentinel AI is investigating the event..."
            ):

                try:

                    response = client.models.generate_content(
                        model="gemini-2.5-flash",
                        contents=prompt
                    )

                    ai_result = response.text

                    st.session_state[
                        "sentinel_ai_investigation"
                    ] = ai_result

                except Exception as e:

                    st.error("AI investigation failed.")
                    st.code(str(e))

    if "sentinel_ai_investigation" in st.session_state:

        st.markdown(
            st.session_state["sentinel_ai_investigation"]
        )

        st.download_button(
            "Export AI Investigation",
            data=st.session_state["sentinel_ai_investigation"],
            file_name="sentinel_ai_investigation.md",
            mime="text/markdown"
        )

st.divider()

# EVENT HISTORY
st.subheader("Recorded Security Events")

try:

    events = database.get_events()

    if events:

        df = pd.DataFrame(events)

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Export Event History",
            data=df.to_csv(index=False),
            file_name="sentinel_threat_events.csv",
            mime="text/csv"
        )

    else:

        st.info("No recorded security events yet.")

except Exception as e:

    st.warning("Unable to load event history.")
    st.code(str(e))

st.caption(
    "SENTINEL Threat Intelligence | Defensive Security"
)
