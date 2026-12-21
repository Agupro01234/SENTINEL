
import streamlit as st
import pandas as pd

from modules.security_engine import security_engine
from modules.database import database

st.set_page_config(
    page_title="SENTINEL | Threat Intelligence",
    page_icon="🔍",
    layout="wide"
)

st.title("🔍 SENTINEL THREAT INTELLIGENCE")
st.caption("Threat detection • Event analysis • Incident integration")

st.divider()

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

            result = security_engine.analyze_event(event_text)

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
            st.session_state["sentinel_ai_investigation"] = ""

            st.success("Event analyzed and saved.")

        except Exception as e:

            st.error("Event analysis failed.")
            st.code(str(e))

# DISPLAY RESULTS
if "sentinel_last_result" in st.session_state:

    result = st.session_state["sentinel_last_result"]
    analyzed_event = st.session_state["sentinel_last_event"]

    severity = result.get("severity", "Unknown")
    risk_score = result.get("score", 0)
    findings = result.get("findings", [])

    st.divider()

    st.subheader("Analysis Results")

    col1, col2 = st.columns(2)

    col1.metric("Severity", str(severity))
    col2.metric("Risk Score", str(risk_score))

    st.write("### Findings")
    st.write(findings)

    # CREATE INCIDENT FROM EVENT
    st.divider()

    st.subheader("🚨 Incident Response Integration")

    st.write(
        "Convert this analyzed security event into a tracked incident."
    )

    incident_title = st.text_input(
        "Incident Title",
        value=f"{severity} Security Event"
    )

    assigned_to = st.text_input(
        "Assigned Analyst",
        value="Security Team"
    )

    if st.button(
        "CREATE INCIDENT FROM THIS EVENT",
        use_container_width=True
    ):

        if not incident_title.strip():

            st.warning("Enter an incident title.")

        else:

            incident_data = {
                "title": incident_title,
                "description": (
                    f"Original Event:\n{analyzed_event}\n\n"
                    f"Analysis Findings:\n{findings}\n\n"
                    f"Risk Score: {risk_score}"
                ),
                "severity": severity,
                "category": "Threat Intelligence",
                "assigned_to": assigned_to or "Unassigned",
                "status": "Open",
                "created_at": result.get("timestamp", "")
            }

            try:

                database.create_incident(incident_data)

                st.success(
                    "Incident created successfully! "
                    "Open Incident Response to track it."
                )

            except Exception as e:

                st.error("Incident creation failed.")
                st.code(str(e))

    # AI INVESTIGATION
    st.divider()

    st.subheader("🤖 Sentinel AI Investigation")

    if st.button(
        "INVESTIGATE WITH SENTINEL AI",
        use_container_width=True
    ):

        try:

            from google import genai

            client = genai.Client(
                api_key=st.secrets["GEMINI_API_KEY"]
            )

            prompt = f"""
You are SENTINEL AI, a defensive cybersecurity analyst.

Analyze this security event for a system the user owns
or is authorized to assess.

Event:
{analyzed_event}

Rule-Based Severity:
{severity}

Risk Score:
{risk_score}

Findings:
{findings}

Provide:
1. Executive Summary
2. Potential Security Concern
3. Risk Interpretation
4. Defensive Investigation Steps
5. Recommended Mitigations
6. Additional Evidence to Collect
7. Confidence and Limitations

Do not claim confirmed malicious activity without evidence.
Focus on defensive analysis and remediation.
"""

            with st.spinner("Sentinel AI is investigating..."):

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

    if st.session_state.get("sentinel_ai_investigation"):

        st.markdown(
            st.session_state["sentinel_ai_investigation"]
        )

        st.download_button(
            "Export AI Investigation",
            data=st.session_state["sentinel_ai_investigation"],
            file_name="sentinel_ai_investigation.md",
            mime="text/markdown"
        )

# EVENT HISTORY
st.divider()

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
    "SENTINEL Threat Intelligence | Defensive Security Operations"
)
