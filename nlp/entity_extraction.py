import re
from typing import List, Dict, Set


class EntityExtractor:
    """Extract security-relevant entities from log entries."""
    
    def __init__(self):
        """Initialize entity patterns."""
        self.ip_pattern = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
        self.port_pattern = r"(?:port\s+|:)(\d{1,5})\b"
        self.user_pattern = r"(?:user\s+|for\s+)([a-zA-Z0-9_]+)"
        self.protocol_pattern = r"\b(ssh|ftp|http|https|smtp|dns|rdp|sql)\b"
        self.hostname_pattern = r"(?:from\s+|on\s+)([a-zA-Z0-9\-\.]+)"
        self.hash_pattern = r"\b([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\b"
        
    def extract_ips(self, text: str) -> List[str]:
        """Extract IP addresses from text."""
        return list(set(re.findall(self.ip_pattern, text)))
    
    def extract_ports(self, text: str) -> List[int]:
        """Extract port numbers from text."""
        matches = re.findall(self.port_pattern, text, re.IGNORECASE)
        ports = []
        for port_str in matches:
            try:
                port = int(port_str)
                if 0 < port <= 65535:
                    ports.append(port)
            except ValueError:
                continue
        return list(set(ports))
    
    def extract_users(self, text: str) -> List[str]:
        """Extract usernames from text."""
        return list(set(re.findall(self.user_pattern, text, re.IGNORECASE)))
    
    def extract_protocols(self, text: str) -> List[str]:
        """Extract protocol mentions from text."""
        return list(set(re.findall(self.protocol_pattern, text, re.IGNORECASE)))
    
    def extract_hostnames(self, text: str) -> List[str]:
        """Extract hostnames from text."""
        return list(set(re.findall(self.hostname_pattern, text, re.IGNORECASE)))
    
    def extract_hashes(self, text: str) -> List[str]:
        """Extract potential file hashes from text."""
        return list(set(re.findall(self.hash_pattern, text, re.IGNORECASE)))
    
    def extract_all(self, text: str) -> Dict[str, any]:
        """Extract all entities from text."""
        return {
            "ip_addresses": self.extract_ips(text),
            "ports": self.extract_ports(text),
            "users": self.extract_users(text),
            "protocols": self.extract_protocols(text),
            "hostnames": self.extract_hostnames(text),
            "hashes": self.extract_hashes(text)
        }


# Convenience functions for backward compatibility
def extract_ip_addresses(text: str) -> List[str]:
    """Extract IP addresses from text."""
    extractor = EntityExtractor()
    return extractor.extract_ips(text)
