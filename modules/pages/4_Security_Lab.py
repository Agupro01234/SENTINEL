
import streamlit as st
import pandas as pd
from datetime import datetime

st.set_page_config(
    page_title="SENTINEL | Security Lab",
    page_icon="🧪",
    layout="wide"
)

st.title("🧪 SENTINEL SECURITY LAB")
st.caption("Defensive configuration assessment • Security hardening")

st.divider()

st.info(
    "Security Lab performs safe, local analysis of supplied security "
    "configuration details. It does not scan or attack external systems."
)

# SECURITY CHECK DEFINITIONS
CHECKS = {
    "MFA": {
        "question": "Is multi-factor authentication enabled?",
        "risk": "Identity compromise risk",
        "recommendation": "Enable MFA for administrator and user accounts."
    },
    "Encryption": {
        "question": "Is sensitive data encrypted at rest?",
        "risk": "Data exposure risk",
        "recommendation": "Use appropriate encryption for sensitive stored data."
    },
    "Access Control": {
        "question": "Are accounts assigned least-privilege permissions?",
        "risk": "Excessive privilege risk",
        "recommendation": "Review permissions and remove unnecessary access."
    },
    "Logging": {
        "question": "Are security events recorded and reviewed?",
        "risk": "Detection and investigation risk",
        "recommendation": "Enable useful audit logging and review security events."
    },
    "Patch Management": {
        "question": "Are operating systems and applications regularly patched?",
        "risk": "Known vulnerability risk",
        "recommendation": "Maintain a documented patching and update process."
    },
    "Backups": {
        "question": "Are important backups maintained and tested?",
        "risk": "Recovery risk",
        "recommendation": "Maintain protected backups and test restoration procedures."
    },
    "Network Security": {
        "question": "Are network access rules reviewed and restricted?",
        "risk": "Unnecessary exposure risk",
        "recommendation": "Review firewall rules and restrict unnecessary services."
    },
    "Endpoint Protection": {
        "question": "Are endpoints protected and monitored?",
        "risk": "Malware and endpoint risk",
        "recommendation": "Use supported endpoint protection and security monitoring."
    }
}

# ASSESSMENT
st.subheader("Security Configuration Assessment")

with st.form("security_lab_form"):

    st.write(
        "Select the current status of each defensive control."
    )

    answers = {}

    for control, details in CHECKS.items():

        answers[control] = st.selectbox(
            details["question"],
            ["Implemented", "Partially Implemented", "Not Implemented", "Unknown"],
            key=f"check_{control}"
        )

    submitted = st.form_submit_button(
        "RUN SECURITY ASSESSMENT",
        use_container_width=True
    )

if submitted:

    results = []

    score = 100

    for control, answer in answers.items():

        details = CHECKS[control]

        if answer == "Implemented":
            points = 0
            status = "PASS"

        elif answer == "Partially Implemented":
            points = 8
            status = "PARTIAL"

        elif answer == "Not Implemented":
            points = 15
            status = "REVIEW"

        else:
            points = 5
            status = "UNKNOWN"

        score -= points

        results.append(
            {
                "Control": control,
                "Status": status,
                "Assessment": answer,
                "Risk": details["risk"],
                "Recommendation": details["recommendation"]
            }
        )

    score = max(0, score)

    report = pd.DataFrame(results)

    st.session_state["security_lab_report"] = report
    st.session_state["security_lab_score"] = score
    st.session_state["security_lab_timestamp"] = datetime.now().isoformat()

# RESULTS
if "security_lab_report" in st.session_state:

    report = st.session_state["security_lab_report"]
    score = st.session_state["security_lab_score"]

    st.divider()

    st.subheader("Assessment Results")

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Configuration Score",
        f"{score}/100"
    )

    col2.metric(
        "Controls Reviewed",
        len(report)
    )

    col3.metric(
        "Controls Needing Review",
        len(
            report[
                report["Status"].isin(
                    ["REVIEW", "PARTIAL", "UNKNOWN"]
                )
            ]
        )
    )

    st.progress(score / 100)

    st.dataframe(
        report,
        use_container_width=True,
        hide_index=True
    )

    st.divider()

    st.subheader("Recommended Hardening Actions")

    for _, row in report.iterrows():

        if row["Status"] != "PASS":

            st.warning(
                f"**{row['Control']}** — {row['Recommendation']}"
            )

    st.download_button(
        "EXPORT SECURITY LAB REPORT",
        data=report.to_csv(index=False),
        file_name="sentinel_security_lab_report.csv",
        mime="text/csv"
    )

    st.caption(
        "Assessment generated: "
        + st.session_state["security_lab_timestamp"]
    )

st.divider()

st.subheader("Security Lab Capabilities")

st.markdown("""
- Defensive configuration reviews
- Security control assessments
- Risk-based hardening recommendations
- Exportable assessment reports
- Safe security awareness simulations
""")

st.caption(
    "SENTINEL Security Lab | Authorized Defensive Assessment"
)
