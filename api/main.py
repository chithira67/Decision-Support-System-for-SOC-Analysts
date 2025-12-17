from fastapi import FastAPI, Header, HTTPException
from agents.log_monitor_agent import LogMonitoringAgent
from agents.threat_analysis_agent import ThreatAnalysisAgent
from agents.threat_intel_agent import ThreatIntelAgent
from agents.response_agent import ResponseAgent
from security.auth import authenticate

app = FastAPI()

@app.get("/analyze")
def analyze_logs(api_key: str = Header(None)):
    if not authenticate(api_key):
        raise HTTPException(status_code=401, detail="Unauthorized")

    logs = LogMonitoringAgent("data/sample_logs.txt").detect_suspicious_activity()
    threat = ThreatAnalysisAgent().classify(logs)
    intel = ThreatIntelAgent().get_intel(threat)
    response = ResponseAgent().generate(threat, intel)

    return {
        "threat": threat,
        "response": response
    }
