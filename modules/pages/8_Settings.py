
import streamlit as st
import json
from pathlib import Path

st.set_page_config(
    page_title="Sentinel Settings",
    page_icon="⚙️",
    layout="wide"
)

st.title("⚙️ SENTINEL SYSTEM SETTINGS")
st.caption("Central configuration dashboard for Sentinel security operations.")

# Persistent configuration file
CONFIG_PATH = Path("database/sentinel_config.json")
CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)

DEFAULT_SETTINGS = {
    "security_mode": "Defensive",
    "minimum_alert_risk": 60,
    "critical_alert_risk": 85,
    "ai_assistant_enabled": True,
    "security_monitoring_enabled": True,
    "event_retention_days": 30,
    "automatic_incident_creation": False,
    "notifications_enabled": True
}

def load_settings():
    try:
        if CONFIG_PATH.exists():
            with open(CONFIG_PATH, "r", encoding="utf-8") as file:
                saved = json.load(file)
            return {**DEFAULT_SETTINGS, **saved}
    except Exception:
        pass

    return DEFAULT_SETTINGS.copy()

def save_settings(settings):
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as file:
            json.dump(settings, file, indent=4)
        return True
    except Exception as error:
        st.error(f"Unable to save settings: {error}")
        return False

settings = load_settings()

st.success(f"System Mode: {settings['security_mode'].upper()}")

st.divider()

st.subheader("Security Configuration")

security_mode = st.selectbox(
    "Security Mode",
    ["Defensive", "Strict Defensive", "Monitoring"],
    index=["Defensive", "Strict Defensive", "Monitoring"].index(
        settings["security_mode"]
    ) if settings["security_mode"] in
    ["Defensive", "Strict Defensive", "Monitoring"] else 0
)

minimum_alert_risk = st.slider(
    "Minimum Risk Alert Threshold",
    0, 100,
    int(settings["minimum_alert_risk"])
)

critical_alert_risk = st.slider(
    "Critical Risk Threshold",
    0, 100,
    int(settings["critical_alert_risk"])
)

st.divider()

st.subheader("Platform Services")

ai_assistant_enabled = st.toggle(
    "Enable Sentinel AI Assistant",
    value=bool(settings["ai_assistant_enabled"])
)

security_monitoring_enabled = st.toggle(
    "Enable Security Monitoring",
    value=bool(settings["security_monitoring_enabled"])
)

automatic_incident_creation = st.toggle(
    "Automatic Incident Creation",
    value=bool(settings["automatic_incident_creation"])
)

notifications_enabled = st.toggle(
    "Enable Security Notifications",
    value=bool(settings["notifications_enabled"])
)

st.divider()

st.subheader("Data Management")

event_retention_days = st.selectbox(
    "Event Retention Period",
    [7, 14, 30, 60, 90, 180, 365],
    index=[7, 14, 30, 60, 90, 180, 365].index(
        settings["event_retention_days"]
    ) if settings["event_retention_days"] in
    [7, 14, 30, 60, 90, 180, 365] else 2
)

st.divider()

# Save settings
if st.button("Save Global Configuration", type="primary"):
    updated_settings = {
        "security_mode": security_mode,
        "minimum_alert_risk": minimum_alert_risk,
        "critical_alert_risk": critical_alert_risk,
        "ai_assistant_enabled": ai_assistant_enabled,
        "security_monitoring_enabled": security_monitoring_enabled,
        "event_retention_days": event_retention_days,
        "automatic_incident_creation": automatic_incident_creation,
        "notifications_enabled": notifications_enabled
    }

    if save_settings(updated_settings):
        st.success("Sentinel configuration saved successfully!")
        st.rerun()

# Export settings
st.subheader("Configuration Export")

st.download_button(
    "Download Configuration",
    data=json.dumps(settings, indent=4),
    file_name="sentinel_configuration.json",
    mime="application/json"
)

st.caption(
    "Configuration currently saves to local app storage. "
    "On Streamlit Cloud, local files may reset after redeployment or restart."
)
