
import streamlit as st
from google import genai

st.set_page_config(
    page_title="SENTINEL | AI Assistant",
    page_icon="🤖",
    layout="wide"
)

st.title("🤖 SENTINEL AI")
st.caption("AI-powered defensive cybersecurity intelligence")

st.divider()

# API CONFIGURATION
try:
    api_key = st.secrets["GEMINI_API_KEY"]

    client = genai.Client(
        api_key=api_key
    )

except Exception:
    st.error(
        "Gemini API key not configured. "
        "Add GEMINI_API_KEY to Streamlit Cloud Secrets."
    )
    st.stop()

# SECURITY CONTEXT
SYSTEM_PROMPT = """
You are SENTINEL AI, a defensive cybersecurity assistant.

Your mission:
- Help users protect systems, applications, and networks they own or are authorized to assess.
- Explain cybersecurity threats and defensive security concepts.
- Analyze security logs and user-provided security events.
- Recommend practical mitigations, detection methods, and incident response steps.
- Explain findings clearly and accurately.
- Distinguish confirmed evidence from assumptions.
- Never claim to have scanned a system or verified security unless data was actually provided.

Focus on defensive security, authorized testing, incident response,
security monitoring, risk analysis, and remediation.

Do not provide instructions to compromise systems, steal credentials,
deploy malware, evade detection, or conduct unauthorized attacks.

When evidence is insufficient, explain the limitations.
"""

# MODEL
MODEL_NAME = "gemini-2.5-flash"

# CHAT HISTORY
if "sentinel_ai_chat" not in st.session_state:
    st.session_state.sentinel_ai_chat = []

# DISPLAY CHAT
for message in st.session_state.sentinel_ai_chat:

    with st.chat_message(message["role"]):

        st.markdown(message["content"])

# USER INPUT
user_prompt = st.chat_input(
    "Ask SENTINEL about defensive cybersecurity..."
)

if user_prompt:

    st.session_state.sentinel_ai_chat.append(
        {
            "role": "user",
            "content": user_prompt
        }
    )

    with st.chat_message("user"):
        st.markdown(user_prompt)

    with st.chat_message("assistant"):

        with st.spinner("SENTINEL AI is analyzing..."):

            try:

                conversation = SYSTEM_PROMPT + "\n\n"

                for message in st.session_state.sentinel_ai_chat:

                    role = message["role"].upper()

                    conversation += (
                        f"{role}: {message['content']}\n\n"
                    )

                response = client.models.generate_content(
                    model=MODEL_NAME,
                    contents=conversation
                )

                answer = response.text

                st.markdown(answer)

                st.session_state.sentinel_ai_chat.append(
                    {
                        "role": "assistant",
                        "content": answer
                    }
                )

            except Exception as e:

                st.error(
                    "SENTINEL AI request failed. "
                    "Check the Gemini model name, API quota, "
                    "and Streamlit Secrets."
                )

                st.code(str(e))

# CHAT CONTROLS
st.divider()

col1, col2 = st.columns(2)

with col1:

    if st.button("Clear Conversation"):

        st.session_state.sentinel_ai_chat = []

        st.rerun()

with col2:

    st.caption(
        "AI analysis is advisory. Validate recommendations "
        "before applying them to production systems."
    )

st.divider()

st.subheader("Suggested Defensive Queries")

suggestions = [
    "Analyze a suspicious login event",
    "How can I strengthen authentication security?",
    "Help me create an incident response checklist",
    "Explain how to investigate a security alert",
    "Review a sample security configuration"
]

for suggestion in suggestions:

    st.markdown(f"- {suggestion}")

st.caption(
    "SENTINEL AI | Gemini-powered Defensive Security Assistant"
)
