"""
Threat Intelligence Agent
-------------------------
Role:
- Acts as an interface between analysis agents and the IR module
- Retrieves factual threat intelligence from a vector database
"""

from ir.vector_store import ThreatIntelligenceVectorStore


class ThreatIntelAgent:
    def __init__(self, data_path: str = "ir/cve_data.json"):
        """
        Initialize the Threat Intelligence Agent
        """
        self.vector_store = ThreatIntelligenceVectorStore(data_path)

    def get_threat_intelligence(self, threat_name: str):
        """
        Retrieve relevant threat intelligence for a given threat name
        """
        return self.vector_store.search(threat_name)
