import logging
import os
from fastapi import FastAPI, Header, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from agents.log_monitor_agent import LogMonitoringAgent
from agents.threat_analysis_agent import ThreatAnalysisAgent
from agents.threat_intel_agent import ThreatIntelAgent
from agents.response_agent import ResponseAgent
from security.auth import authenticate

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="AI Cybersecurity Incident Response API",
    description="Multi-agent AI system for automated security incident detection and response",
    version="1.0.0"
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize agents
log_monitor = LogMonitoringAgent("data/sample_logs.txt")
threat_analyzer = ThreatAnalysisAgent()
threat_intel_agent = ThreatIntelAgent("ir/threat_data.json")
response_agent = ResponseAgent()


@app.get("/health")
def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "Incident Response System"}


@app.get("/analyze")
def analyze_logs(api_key: str = Header(None)):
    """
    Analyze logs for security threats.
    
    Requires API key authentication.
    Returns detected threats with recommendations.
    """
    try:
        if not authenticate(api_key):
            logger.warning(f"Unauthorized access attempt with key: {api_key[:5]}...")
            raise HTTPException(status_code=401, detail="Unauthorized")

        logger.info("Starting log analysis...")
        
        # Step 1: Monitor logs for suspicious activity
        suspicious_logs = log_monitor.detect_suspicious_activity()
        logger.info(f"Found {len(suspicious_logs)} suspicious log entries")
        
        # Step 2: Analyze threats
        threat_analyses = threat_analyzer.analyze_batch(suspicious_logs)
        logger.info(f"Analyzed {len(threat_analyses)} threats")
        
        # Step 3: Get threat intelligence and generate responses
        incidents = []
        for analysis in threat_analyses:
            if analysis.get("attack_detected"):
                intel = threat_intel_agent.get_intel(analysis)
                response = response_agent.generate(analysis, intel)
                
                incident = {
                    "threat_analysis": analysis,
                    "threat_intelligence": intel,
                    "incident_response": response
                }
                incidents.append(incident)
        
        logger.info(f"Generated responses for {len(incidents)} incidents")
        
        return {
            "status": "success",
            "total_logs_analyzed": len(suspicious_logs),
            "threats_detected": len(incidents),
            "incidents": incidents
        }
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error during analysis: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Analysis error: {str(e)}")


@app.post("/analyze-custom")
def analyze_custom_logs(logs_data: dict, api_key: str = Header(None)):
    """
    Analyze custom log entries.
    
    Expects: {"logs": ["log1", "log2", ...]}
    """
    try:
        if not authenticate(api_key):
            raise HTTPException(status_code=401, detail="Unauthorized")
        
        if "logs" not in logs_data or not isinstance(logs_data["logs"], list):
            raise HTTPException(status_code=400, detail="Invalid request format. Expected {\"logs\": [...]}")
        
        logger.info(f"Analyzing {len(logs_data['logs'])} custom logs")
        
        # Process custom logs
        processed_logs = []
        for log_line in logs_data["logs"]:
            processed = log_monitor.process_log(log_line)
            processed_logs.append(processed)
        
        # Analyze threats
        threat_analyses = threat_analyzer.analyze_batch(processed_logs)
        
        # Generate responses for detected threats
        incidents = []
        for analysis in threat_analyses:
            if analysis.get("attack_detected"):
                intel = threat_intel_agent.get_intel(analysis)
                response = response_agent.generate(analysis, intel)
                incidents.append({
                    "threat_analysis": analysis,
                    "threat_intelligence": intel,
                    "incident_response": response
                })
        
        return {
            "status": "success",
            "logs_processed": len(processed_logs),
            "threats_detected": len(incidents),
            "incidents": incidents
        }
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error analyzing custom logs: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Analysis error: {str(e)}")


@app.get("/threats/database")
def get_threat_database(api_key: str = Header(None)):
    """Get available threat intelligence database."""
    try:
        if not authenticate(api_key):
            raise HTTPException(status_code=401, detail="Unauthorized")
        
        if not threat_intel_agent.vector_store:
            return {"status": "error", "message": "Threat database not available"}
        
        return {
            "status": "success",
            "total_threats": len(threat_intel_agent.vector_store.threat_data),
            "threats": threat_intel_agent.vector_store.threat_data
        }
    except Exception as e:
        logger.error(f"Error fetching threat database: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/threat-search")
def search_threats(search_data: dict, api_key: str = Header(None)):
    """Search threat intelligence by name or category."""
    try:
        if not authenticate(api_key):
            raise HTTPException(status_code=401, detail="Unauthorized")
        
        if "query" not in search_data:
            raise HTTPException(status_code=400, detail="Missing 'query' parameter")
        
        query = search_data["query"]
        results = threat_intel_agent.get_threat_intelligence(query)
        
        return {
            "status": "success",
            "query": query,
            "results_found": len(results),
            "results": results
        }
    except Exception as e:
        logger.error(f"Error searching threats: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
