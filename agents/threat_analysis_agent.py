from typing import Dict, List
from collections import defaultdict


class ThreatAnalysisAgent:
    def __init__(self):
        self.failed_login_threshold = 5
        self.failed_login_counter = defaultdict(int)

    def analyze_event(self, structured_log: Dict) -> Dict:
        ip = structured_log.get("ip_address")
        event_type = structured_log.get("event_type")

        analysis_result = {
            "attack_detected": False,
            "attack_type": None,
            "severity": "Low",
            "confidence": 0.0,
            "source_ip": ip
        }

        if event_type == "failed_login" and ip:
            self.failed_login_counter[ip] += 1

            if self.failed_login_counter[ip] >= self.failed_login_threshold:
                analysis_result.update({
                    "attack_detected": True,
                    "attack_type": "Brute Force",
                    "severity": "High",
                    "confidence": 0.9
                })
            else:
                analysis_result.update({
                    "attack_detected": True,
                    "attack_type": "Suspicious Login Activity",
                    "severity": "Medium",
                    "confidence": 0.6
                })

        return analysis_result

    def analyze_batch(self, structured_logs: List[Dict]) -> List[Dict]:
        results = []
        for log in structured_logs:
            result = self.analyze_event(log)
            results.append(result)
        return results
