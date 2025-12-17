import streamlit as st
import requests

st.title("AI Cyber Incident Response Assistant")

if st.button("Analyze Logs"):
    headers = {"api-key": "SECRET_API_KEY"}
    res = requests.get("http://localhost:8000/analyze", headers=headers)

    if res.status_code == 200:
        st.json(res.json())
    else:
        st.error("Unauthorized or API error")
