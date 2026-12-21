
import streamlit as st
import pandas as pd
from datetime import datetime
from modules.database import database

st.set_page_config(
    page_title="SENTINEL | Incident Response",
    page_icon="🚨",
    layout="wide"
)

st.title("🚨 SENTINEL INCIDENT RESPONSE")
st.caption("Incident management • Investigation • Remediation")

st.divider()

# CREATE INCIDENT
st.subheader("Create Security Incident")

with st.form("create_incident_form"):

    title = st.text_input(
        "Incident Title",
        placeholder="Example: Suspicious authentication activity"
    )

    description = st.text_area(
        "Incident Description",
        placeholder="Describe the security event and relevant observations..."
    )

    col1, col2 = st.columns(2)

    with col1:
        severity = st.selectbox(
            "Severity",
            ["Critical", "High", "Medium", "Low"]
        )

    with col2:
        category = st.selectbox(
            "Incident Category",
            [
                "Unauthorized Access",
                "Suspicious Login",
                "Malware Detection",
                "Data Exposure",
                "Configuration Issue",
                "Network Anomaly",
                "Other"
            ]
        )

    assigned_to = st.text_input(
        "Assigned Analyst",
        placeholder="Security Team"
    )

    submitted = st.form_submit_button(
        "CREATE INCIDENT",
        use_container_width=True
    )

    if submitted:

        if not title.strip():
            st.error("Incident title is required.")

        else:
            incident_data = {
                "title": title,
                "description": description,
                "severity": severity,
                "category": category,
                "assigned_to": assigned_to or "Unassigned",
                "status": "Open",
                "created_at": datetime.now().isoformat()
            }

            try:
                database.create_incident(incident_data)
                st.success("Incident created successfully!")
                st.rerun()

            except Exception as e:
                st.error(f"Could not create incident: {e}")

st.divider()

# INCIDENT OVERVIEW
st.subheader("Incident Overview")

try:
    incidents = database.get_incidents()

    if incidents:

        df = pd.DataFrame(incidents)

        if "severity" in df.columns:

            critical = len(
                df[df["severity"].str.lower() == "critical"]
            )

            high = len(
                df[df["severity"].str.lower() == "high"]
            )

        else:
            critical = 0
            high = 0

        total = len(df)

        if "status" in df.columns:
            open_count = len(
                df[df["status"].str.lower() == "open"]
            )
        else:
            open_count = 0

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Incidents", total)
        col2.metric("Open Incidents", open_count)
        col3.metric("Critical Incidents", critical)
        col4.metric("High Severity", high)

        st.divider()

        st.subheader("Incident Records")

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Export Incident Records",
            data=df.to_csv(index=False),
            file_name="sentinel_incidents.csv",
            mime="text/csv"
        )

        st.divider()

        # UPDATE INCIDENT
        st.subheader("Update Incident Status")

        if "id" in df.columns:

            incident_ids = df["id"].tolist()

            selected_id = st.selectbox(
                "Select Incident ID",
                incident_ids
            )

            new_status = st.selectbox(
                "New Status",
                [
                    "Open",
                    "Investigating",
                    "Contained",
                    "Resolved",
                    "Closed"
                ]
            )

            if st.button("UPDATE INCIDENT"):

                try:
                    database.update_incident(
                        selected_id,
                        {"status": new_status}
                    )

                    st.success("Incident status updated.")
                    st.rerun()

                except Exception as e:
                    st.error(f"Status update failed: {e}")

    else:
        st.info(
            "No incidents recorded yet. "
            "Create your first incident above."
        )

except Exception as e:
    st.warning(
        "Incident database could not be loaded. "
        "Check the database module and schema."
    )

    st.code(str(e))

st.divider()

st.caption(
    "SENTINEL Incident Response | Defensive Security Operations"
)
