import os
from ir.vector_store import ThreatIntelligenceVectorStore


class ThreatIntelAgent:
    def __init__(self, data_path: str = None):
        if data_path is None:
            data_path = "ir/threat_data.json"
        
        self.data_path = data_path
        self.vector_store = None
        
        if os.path.exists(data_path):
            self.vector_store = ThreatIntelligenceVectorStore(data_path)

    def get_intel(self, threat: dict) -> list:
        if not self.vector_store:
            return []
            
        threat_name = threat.get("attack_type", "Unknown")
        return self.get_threat_intelligence(threat_name)

    def get_threat_intelligence(self, threat_name: str) -> list:
        if not self.vector_store:
            return []
        return self.vector_store.search(threat_name, top_k=3)
