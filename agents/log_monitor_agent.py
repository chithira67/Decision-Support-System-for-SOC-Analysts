import re
from typing import Dict, Optional


class LogMonitoringAgent:
    """
    Log Monitoring Agent
    --------------------
    Responsibility:
    - Accept raw log entries
    - Sanitize input
    - Extract structured security-relevant information
    """

    def __init__(self):
        # Regex patterns for common log elements
        self.ip_pattern = re.compile(
            r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
        )

        self.failed_login_keywords = [
            "failed password",
            "authentication failure",
            "invalid user"
        ]

        self.service_patterns = {
            "ssh": re.compile(r"sshd", re.IGNORECASE),
            "ftp": re.compile(r"ftp", re.IGNORECASE),
            "http": re.compile(r"http|apache|nginx", re.IGNORECASE)
        }

    def sanitize_log(self, log_line: str) -> str:
        """
        Basic input sanitization to prevent injection-style attacks
        and malformed input.
        """
        # Remove excessive whitespace
        log_line = log_line.strip()

        # Limit maximum length (security best practice)
        MAX_LENGTH = 1000
        if len(log_line) > MAX_LENGTH:
            log_line = log_line[:MAX_LENGTH]

        return log_line

    def extract_ip(self, log_line: str) -> Optional[str]:
        """Extract IP address from log entry."""
        match = self.ip_pattern.search(log_line)
        return match.group() if match else None

    def detect_service(self, log_line: str) -> Optional[str]:
        """Detect service involved in the log entry."""
        for service, pattern in self.service_patterns.items():
            if pattern.search(log_line):
                return service
        return None

    def detect_event_type(self, log_line: str) -> str:
        """
        Determine the type of security event.
        """
        lowered = log_line.lower()

        for keyword in self.failed_login_keywords:
            if keyword in lowered:
                return "failed_login"

        return "unknown_event"

    def process_log(self, log_line: str) -> Dict:
        """
        Main entry point for the Log Monitoring Agent.
        """
        sanitized_log = self.sanitize_log(log_line)

        structured_log = {
            "raw_log": sanitized_log,
            "ip_address": self.extract_ip(sanitized_log),
            "service": self.detect_service(sanitized_log),
            "event_type": self.detect_event_type(sanitized_log)
        }

        return structured_log
