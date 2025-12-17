import re
from typing import Dict, Optional, List


class LogMonitoringAgent:
    def __init__(self, log_file_path: str = None):
        self.log_file_path = log_file_path
        
        self.ip_pattern = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")

        self.failed_login_keywords = [
            "failed password", "authentication failure", "invalid user", "failed login"
        ]

        self.suspicious_keywords = [
            "unauthorized", "access denied", "port scan", "exploit", "vulnerability"
        ]

        self.service_patterns = {
            "ssh": re.compile(r"sshd", re.IGNORECASE),
            "ftp": re.compile(r"ftp", re.IGNORECASE),
            "http": re.compile(r"http|apache|nginx", re.IGNORECASE),
            "sql": re.compile(r"sql|mysql|database", re.IGNORECASE),
            "firewall": re.compile(r"firewall|iptables", re.IGNORECASE)
        }

    def sanitize_log(self, log_line: str) -> str:
        log_line = log_line.strip()
        MAX_LENGTH = 1000
        if len(log_line) > MAX_LENGTH:
            log_line = log_line[:MAX_LENGTH]
        return log_line

    def extract_ip(self, log_line: str) -> Optional[str]:
        match = self.ip_pattern.search(log_line)
        return match.group() if match else None

    def detect_service(self, log_line: str) -> Optional[str]:
        for service, pattern in self.service_patterns.items():
            if pattern.search(log_line):
                return service
        return None

    def detect_event_type(self, log_line: str) -> str:
        lowered = log_line.lower()

        for keyword in self.failed_login_keywords:
            if keyword in lowered:
                return "failed_login"

        for keyword in self.suspicious_keywords:
            if keyword in lowered:
                return "suspicious_activity"

        return "unknown_event"

    def detect_suspicious_activity(self) -> List[Dict]:
        if not self.log_file_path:
            return []
        
        suspicious_logs = []
        try:
            with open(self.log_file_path, 'r') as f:
                lines = f.readlines()
                
            for line in lines:
                if not line.strip():
                    continue
                    
                structured_log = self.process_log(line)
                
                if (structured_log["event_type"] in ["failed_login", "suspicious_activity"] 
                    or structured_log["ip_address"]):
                    suspicious_logs.append(structured_log)
            
            return suspicious_logs
        except Exception as e:
            print(f"Error reading log file: {e}")
            return []

    def process_log(self, log_line: str) -> Dict:
        sanitized_log = self.sanitize_log(log_line)

        return {
            "raw_log": sanitized_log,
            "ip_address": self.extract_ip(sanitized_log),
            "service": self.detect_service(sanitized_log),
            "event_type": self.detect_event_type(sanitized_log)
        }
