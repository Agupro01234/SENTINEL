
import streamlit as st
import json

st.set_page_config(
    page_title="SENTINEL | Settings",
    page_icon="⚙️",
    layout="wide"
)

st.title("⚙️ SENTINEL SETTINGS")
st.caption("Platform configuration • Security preferences • System controls")

st.divider()

# DEFAULT SETTINGS
DEFAULT_SETTINGS = {
    "critical_threshold": 85,
    "high_threshold": 65,
    "medium_threshold": 40,
    "automatic_analysis": True,
    "demo_mode": True,
    "show_security_metrics": True,
    "ai_assistant_enabled": True,
    "alert_notifications": True,
    "event_retention_days": 30,
    "risk_monitoring": True
}

# SESSION SETTINGS
if "sentinel_settings" not in st.session_state:
    st.session_state.sentinel_settings = DEFAULT_SETTINGS.copy()

settings = st.session_state.sentinel_settings

# SYSTEM CONFIGURATION
st.subheader("System Configuration")

col1, col2 = st.columns(2)

with col1:

    settings["automatic_analysis"] = st.toggle(
        "Automatic Event Analysis",
        value=settings["automatic_analysis"],
        help="Enable automatic analysis of submitted security events."
    )

    settings["risk_monitoring"] = st.toggle(
        "Risk Monitoring",
        value=settings["risk_monitoring"],
        help="Enable risk monitoring features in the dashboard."
    )

    settings["show_security_metrics"] = st.toggle(
        "Display Security Metrics",
        value=settings["show_security_metrics"]
    )

with col2:

    settings["ai_assistant_enabled"] = st.toggle(
        "Sentinel AI Assistant",
        value=settings["ai_assistant_enabled"]
    )

    settings["alert_notifications"] = st.toggle(
        "Security Alert Notifications",
        value=settings["alert_notifications"]
    )

    settings["demo_mode"] = st.toggle(
        "Demo Mode",
        value=settings["demo_mode"],
        help="Use demo data and simulated activity instead of live integrations."
    )

st.divider()

# SEVERITY CONFIGURATION
st.subheader("Threat Severity Thresholds")

st.caption(
    "Configure how SENTINEL classifies event risk scores."
)

settings["critical_threshold"] = st.slider(
    "Critical Threshold",
    min_value=70,
    max_value=100,
    value=settings["critical_threshold"]
)

settings["high_threshold"] = st.slider(
    "High Threshold",
    min_value=50,
    max_value=95,
    value=settings["high_threshold"]
)

settings["medium_threshold"] = st.slider(
    "Medium Threshold",
    min_value=20,
    max_value=80,
    value=settings["medium_threshold"]
)

if not (
    settings["critical_threshold"]
    > settings["high_threshold"]
    > settings["medium_threshold"]
):

    st.warning(
        "Thresholds should follow this order: "
        "Critical > High > Medium."
    )

st.divider()

# DATA CONFIGURATION
st.subheader("Data Management")

settings["event_retention_days"] = st.selectbox(
    "Event Retention Period",
    [7, 14, 30, 60, 90, 180, 365],
    index=[7, 14, 30, 60, 90, 180, 365].index(
        settings["event_retention_days"]
    )
)

st.caption(
    "Retention is a configuration preference only. "
    "It does not currently delete database records."
)

st.divider()

# SETTINGS SUMMARY
st.subheader("Current Configuration")

st.json(settings)

# EXPORT
st.download_button(
    "Export Settings",
    data=json.dumps(settings, indent=4),
    file_name="sentinel_settings.json",
    mime="application/json"
)

# RESET
st.divider()

st.subheader("System Controls")

if st.button(
    "RESET SETTINGS TO DEFAULTS",
    type="secondary"
):

    st.session_state.sentinel_settings = (
        DEFAULT_SETTINGS.copy()
    )

    st.success("Settings reset to default values.")
    st.rerun()

st.caption(
    "SENTINEL Settings | Configuration Management"
)

st.caption(
    "Current settings are stored in the active Streamlit session."
)
