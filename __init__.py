"""
AI Cybersecurity Incident Response Assistant
A multi-agent system for automated threat detection and response
"""

__version__ = "1.0.0"
__author__ = "Chithira Jayarathna"
__description__ = "Multi-agent AI system for automated security incident detection and response"

from agents.log_monitor_agent import LogMonitoringAgent
from agents.threat_analysis_agent import ThreatAnalysisAgent
from agents.threat_intel_agent import ThreatIntelAgent
from agents.response_agent import ResponseAgent

__all__ = [
    "LogMonitoringAgent",
    "ThreatAnalysisAgent",
    "ThreatIntelAgent",
    "ResponseAgent"
]
