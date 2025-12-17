from typing import Tuple
from enum import Enum


class SeverityLevel(Enum):
    """Severity levels for security events."""
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class SeverityClassifier:
    """Classify security logs by severity level."""
    
    def __init__(self):
        """Initialize severity patterns."""
        self.critical_keywords = [
            "ransomware",
            "data exfiltration",
            "privilege escalation",
            "remote code execution",
            "zero day",
            "exploitation successful",
            "system compromised"
        ]
        
        self.high_keywords = [
            "brute force",
            "authentication failure",
            "sql injection",
            "buffer overflow",
            "unauthorized access",
            "exploit attempt",
            "malware detected"
        ]
        
        self.medium_keywords = [
            "port scanning",
            "network reconnaissance",
            "suspicious download",
            "unusual login",
            "configuration change",
            "firewall block"
        ]
        
        self.low_keywords = [
            "connection attempt",
            "informational",
            "warning"
        ]
    
    def classify(self, log_entry: str) -> Tuple[SeverityLevel, float]:
        """
        Classify log entry by severity.
        
        Args:
            log_entry: Log entry text
        
        Returns:
            Tuple of (severity_level, confidence_score)
        """
        lowered = log_entry.lower()
        
        # Check critical keywords
        if any(keyword in lowered for keyword in self.critical_keywords):
            return (SeverityLevel.CRITICAL, 0.95)
        
        # Check high keywords
        if any(keyword in lowered for keyword in self.high_keywords):
            return (SeverityLevel.HIGH, 0.85)
        
        # Check medium keywords
        if any(keyword in lowered for keyword in self.medium_keywords):
            return (SeverityLevel.MEDIUM, 0.70)
        
        # Check low keywords
        if any(keyword in lowered for keyword in self.low_keywords):
            return (SeverityLevel.LOW, 0.50)
        
        # Default to info
        return (SeverityLevel.INFO, 0.30)
    
    def classify_numeric(self, log_entry: str) -> Tuple[int, float]:
        """
        Classify log entry as numeric severity (1-5).
        
        Args:
            log_entry: Log entry text
        
        Returns:
            Tuple of (severity_score, confidence)
        """
        severity, confidence = self.classify(log_entry)
        
        severity_map = {
            SeverityLevel.CRITICAL: 5,
            SeverityLevel.HIGH: 4,
            SeverityLevel.MEDIUM: 3,
            SeverityLevel.LOW: 2,
            SeverityLevel.INFO: 1
        }
        
        return (severity_map[severity], confidence)


# Convenience function for backward compatibility
def classify_log(log_entry: str) -> str:
    """
    Classify log entry and return simplified result.
    
    Args:
        log_entry: Log entry text
    
    Returns:
        Classification string
    """
    classifier = SeverityClassifier()
    
    if "failed login" in log_entry.lower():
        return "auth_failure"
    elif "port scan" in log_entry.lower():
        return "reconnaissance"
    elif "unauthorized" in log_entry.lower():
        return "unauthorized_access"
    elif "malware" in log_entry.lower() or "exploit" in log_entry.lower():
        return "malicious_activity"
    else:
        return "normal"
