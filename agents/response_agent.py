from typing import Dict, List
import os


class ResponseAgent:
    def __init__(self, model_name: str = "gpt-3.5-turbo"):
        self.model_name = model_name
        self.llm = None
        
        api_key = os.getenv("OPENAI_API_KEY")
        if api_key:
            try:
                from langchain.chat_models import ChatOpenAI
                self.llm = ChatOpenAI(model=model_name, temperature=0)
            except:
                self.llm = None

    def generate(self, threat: Dict, threat_intel: List[Dict]) -> Dict:
        return self.generate_response(threat, threat_intel)

    def generate_response(self, threat: Dict, threat_intel: List[Dict]) -> Dict:
        if not threat_intel:
            return {
                "status": "No threat intelligence available",
                "recommendation": "Manual investigation required",
                "mitigation_steps": [],
                "severity": threat.get("severity", "Unknown")
            }

        threat_info = threat_intel[0]
        
        response = {
            "incident_summary": f"Detected {threat.get('attack_type', 'Unknown')} attack",
            "threat_id": threat_info.get("id"),
            "threat_name": threat_info.get("name"),
            "category": threat_info.get("category"),
            "description": threat_info.get("description"),
            "mitigation_steps": threat_info.get("mitigation", []),
            "severity": threat.get("severity", "Medium"),
            "confidence": threat.get("confidence", 0.0),
            "source_ip": threat.get("source_ip"),
            "recommended_actions": self._get_recommended_actions(threat_info)
        }
        
        return response

    def _get_recommended_actions(self, threat_info: Dict) -> List[str]:
        actions = []
        category = threat_info.get("category", "").lower()
        
        if "credential" in category:
            actions.extend([
                "Reset compromised user credentials",
                "Enable MFA on affected accounts",
                "Review account access logs"
            ])
        elif "discovery" in category:
            actions.extend([
                "Block suspicious IP at firewall",
                "Monitor for lateral movement",
                "Increase network monitoring sensitivity"
            ])
        elif "persistence" in category:
            actions.extend([
                "Search for unauthorized accounts",
                "Review user privilege escalations",
                "Audit scheduled tasks and services"
            ])
        else:
            actions.extend([
                "Isolate affected system",
                "Preserve logs for forensics",
                "Notify security team"
            ])
        
        return actions
