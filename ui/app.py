import streamlit as st
import requests
import json
import pandas as pd
import os

st.set_page_config(
    page_title="SOC Incident Response",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
    [data-testid="stMetricValue"] {
        font-size: 28px;
    }
    .threat-high {
        padding: 12px 16px;
        border-left: 4px solid #ff4444;
        background-color: #fff5f5;
        border-radius: 4px;
    }
    .threat-medium {
        padding: 12px 16px;
        border-left: 4px solid #ffaa00;
        background-color: #fffaf0;
        border-radius: 4px;
    }
    .threat-low {
        padding: 12px 16px;
        border-left: 4px solid #44aa00;
        background-color: #f5fff5;
        border-radius: 4px;
    }
    .incident-card {
        padding: 16px;
        border-radius: 8px;
        border: 1px solid #e0e0e0;
        margin-bottom: 12px;
        background-color: #f9f9f9;
    }
</style>
""", unsafe_allow_html=True)

st.markdown("<h1 style='text-align: center; color: #1f77b4;'>Security Incident Response System</h1>", 
            unsafe_allow_html=True)
st.markdown("<p style='text-align: center; color: #666; margin-bottom: 30px;'>Real-time threat detection and incident analysis</p>", 
            unsafe_allow_html=True)

# Sidebar configuration
with st.sidebar:
    st.markdown("### ⚙️ Configuration")
    st.divider()
    api_key = st.text_input("API Key", value="SECRET_API_KEY", type="password")
    
    # Use environment variable or input field
    default_api_url = os.getenv("API_URL", "http://localhost:8000")
    api_url = st.text_input("API URL", value=default_api_url)
    st.divider()
    
    st.markdown("### 📋 Analysis Mode")
    analysis_type = st.radio(
        "Select mode",
        ["Sample Logs", "Custom Logs", "Threat Database"],
        help="Choose the type of analysis to perform",
        label_visibility="collapsed"
    )
    
    st.divider()
    st.markdown("### About")
    st.caption("Multi-agent SOC system using FAISS-based threat intelligence for real-time incident response and threat classification.")

# API health check and stats
col1, col2, col3 = st.columns(3)
try:
    health = requests.get(f"{api_url}/health", timeout=5)
    if health.status_code == 200:
        col1.metric("API Status", "Connected", "Active")
    else:
        col1.metric("API Status", "Error", "Inactive")
except:
    col1.metric("API Status", "Offline", "Unavailable")

col2.metric("Backend", "FastAPI", "v0.104+")
col3.metric("Threats", "8 Types", "MITRE ATT&CK")

st.divider()

# Analysis section
if analysis_type == "Sample Logs":
    st.markdown("### 📊 Sample Log Analysis")
    st.write("Analyze 40+ pre-configured security logs with multi-agent threat detection")
    
    col_info1, col_info2 = st.columns(2)
    with col_info1:
        st.info("Includes failed logins, port scans, SSH brute force, ransomware attempts, and more")
    with col_info2:
        st.info("Uses FAISS for semantic threat matching and LLM for incident response recommendations")
    
    if st.button("Start Analysis", use_container_width=True, type="primary"):
        with st.spinner("Analyzing logs..."):
            try:
                headers = {"api-key": api_key}
                response = requests.get(f"{api_url}/analyze", headers=headers, timeout=30)
                
                if response.status_code == 200:
                    data = response.json()
                    st.success("Analysis complete")
                    
                    # Summary metrics
                    col1, col2, col3 = st.columns(3)
                    col1.metric("Logs Analyzed", data.get("total_logs_analyzed", 0))
                    col2.metric("Threats Detected", data.get("threats_detected", 0))
                    col3.metric("Incidents", len(data.get("incidents", [])))
                    
                    st.divider()
                    
                    # Display incidents
                    if data.get("incidents"):
                        st.subheader("Detected Incidents")
                        for idx, incident in enumerate(data["incidents"], 1):
                            analysis = incident.get("threat_analysis", {})
                            response_data = incident.get("incident_response", {})
                            severity = analysis.get('severity', 'low').lower()
                            
                            with st.container():
                                col1, col2 = st.columns([1, 4])
                                with col1:
                                    if severity == 'high':
                                        st.markdown('<span style="background-color: #ff4444; color: white; padding: 6px 12px; border-radius: 4px; font-weight: bold;">HIGH</span>', unsafe_allow_html=True)
                                    elif severity == 'medium':
                                        st.markdown('<span style="background-color: #ffaa00; color: white; padding: 6px 12px; border-radius: 4px; font-weight: bold;">MEDIUM</span>', unsafe_allow_html=True)
                                    else:
                                        st.markdown('<span style="background-color: #44aa00; color: white; padding: 6px 12px; border-radius: 4px; font-weight: bold;">LOW</span>', unsafe_allow_html=True)
                                
                                with col2:
                                    st.markdown(f"**{analysis.get('attack_type')}** - IP: {analysis.get('source_ip')}")
                            
                            with st.expander(f"Incident #{idx} Details"):
                                col1, col2 = st.columns(2)
                                with col1:
                                    st.markdown(f"**Severity:** {severity.upper()}")
                                    st.markdown(f"**Type:** {analysis.get('attack_type')}")
                                with col2:
                                    st.markdown(f"**Confidence:** {analysis.get('confidence', 0):.1%}")
                                    st.markdown(f"**Source IP:** {analysis.get('source_ip')}")
                                
                                st.markdown("**Raw Log:**")
                                st.code(analysis.get("raw_log"), language="text")
                                
                                if response_data.get("mitigation_steps"):
                                    st.markdown("**Recommended Actions:**")
                                    for step in response_data["mitigation_steps"]:
                                        st.markdown(f"• {step}")
                    else:
                        st.info("No threats detected in the sample logs")
                else:
                    st.error(f"API Error: {response.status_code}")
            except Exception as e:
                st.error(f"Error: {str(e)}")

elif analysis_type == "Custom Logs":
    st.markdown("### 🔍 Custom Log Analysis")
    st.write("Upload and analyze your own security logs for threat detection")
    
    st.info("Paste raw security logs (one per line). System will extract IPs, services, and classify threats")
    
    logs_input = st.text_area(
        "Enter logs (one per line):",
        height=200,
        placeholder="Failed login attempt from IP 192.168.1.10\nPort scanning detected...",
        label_visibility="collapsed"
    )
    
    col_tips1, col_tips2 = st.columns(2)
    with col_tips1:
        st.caption("💡 Tip: Use realistic log formats like syslog, Apache, or firewall logs")
    with col_tips2:
        st.caption("⚡ Tip: System extracts IPs, services, and detects SQL injection, brute force, port scans")
    
    if st.button("Analyze", use_container_width=True, type="primary"):
        if not logs_input.strip():
            st.warning("Enter at least one log to analyze")
        else:
            with st.spinner("Analyzing logs..."):
                try:
                    logs = [log.strip() for log in logs_input.split('\n') if log.strip()]
                    headers = {"api-key": api_key}
                    response = requests.post(
                        f"{api_url}/analyze-custom",
                        json={"logs": logs},
                        headers=headers,
                        timeout=30
                    )
                    
                    if response.status_code == 200:
                        data = response.json()
                        st.success("Analysis complete")
                        
                        col1, col2 = st.columns(2)
                        col1.metric("Logs Processed", data.get("logs_processed", 0))
                        col2.metric("Threats Detected", data.get("threats_detected", 0))
                        
                        if data.get("incidents"):
                            st.divider()
                            st.subheader("Detected Incidents")
                            for idx, incident in enumerate(data["incidents"], 1):
                                analysis = incident.get("threat_analysis", {})
                                severity = analysis.get('severity', 'low').lower()
                                
                                with st.expander(f"Incident #{idx}: {analysis.get('attack_type')} - {severity.upper()}"):
                                    col1, col2 = st.columns(2)
                                    with col1:
                                        st.markdown(f"**Type:** {analysis.get('attack_type')}")
                                        st.markdown(f"**Severity:** {severity.upper()}")
                                    with col2:
                                        st.markdown(f"**Source IP:** {analysis.get('source_ip')}")
                                        st.markdown(f"**Confidence:** {analysis.get('confidence', 0):.1%}")
                        else:
                            st.info("No threats detected in the provided logs")
                    else:
                        st.error(f"API Error: {response.status_code}")
                except Exception as e:
                    st.error(f"Error: {str(e)}")

elif analysis_type == "Threat Database":
    st.markdown("### 🗄️ Threat Intelligence Database")
    st.write("Browse 8 threat types with MITRE ATT&CK mappings and mitigation strategies")
    
    st.info("Database includes: Brute Force, Port Scanning, Valid Accounts, RCE, Phishing, Masquerading, Protocol Abuse, Ransomware")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("Browse All Threats")
        st.caption("Load complete threat intelligence database")
        if st.button("Load Database", use_container_width=True, type="primary"):
            with st.spinner("Loading threats..."):
                try:
                    headers = {"api-key": api_key}
                    response = requests.get(f"{api_url}/threats/database", headers=headers, timeout=10)
                    
                    if response.status_code == 200:
                        data = response.json()
                        st.success(f"Loaded {data.get('total_threats', 0)} threats")
                        
                        for threat in data.get("threats", []):
                            with st.expander(f"**{threat.get('name')}** ({threat.get('id')})"):
                                st.markdown(f"**Category:** {threat.get('category')}")
                                st.markdown(f"**Description:** {threat.get('description')}")
                                st.markdown("**Mitigation Steps:**")
                                for step in threat.get('mitigation', []):
                                    st.markdown(f"• {step}")
                except Exception as e:
                    st.error(f"Error: {str(e)}")
    
    with col2:
        st.subheader("Search Threats")
        st.caption("Find threats by keyword using semantic search")
        search_query = st.text_input("Search for threat:", placeholder="e.g., Brute Force, SQL Injection", label_visibility="collapsed")
        if search_query:
            with st.spinner("Searching..."):
                try:
                    headers = {"api-key": api_key}
                    response = requests.post(
                        f"{api_url}/threat-search",
                        json={"query": search_query},
                        headers=headers,
                        timeout=10
                    )
                    
                    if response.status_code == 200:
                        data = response.json()
                        if data.get('results_found', 0) > 0:
                            st.success(f"Found {data.get('results_found', 0)} result(s)")
                            for result in data.get('results', []):
                                with st.expander(f"**{result.get('name')}**"):
                                    st.markdown(f"**ID:** {result.get('id')}")
                                    st.markdown(f"**Category:** {result.get('category')}")
                                    st.markdown(f"**Description:** {result.get('description')}")
                        else:
                            st.info("No threats found matching your search")
                except Exception as e:
                    st.error(f"Error: {str(e)}")

st.divider()
st.caption("Built with FastAPI, Streamlit, FAISS, and LangChain | Multi-agent threat detection system")
