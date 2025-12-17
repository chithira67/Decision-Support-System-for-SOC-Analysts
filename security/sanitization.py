import re
from typing import Any, List


def sanitize_input(text: str, max_length: int = 1000) -> str:
    """
    Sanitize user input to prevent injection attacks.
    
    Args:
        text: Input text to sanitize
        max_length: Maximum allowed length
    
    Returns:
        Sanitized string
    """
    if not isinstance(text, str):
        text = str(text)
    
    # Remove null bytes
    text = text.replace("\x00", "")
    
    # Remove excessive whitespace
    text = " ".join(text.split())
    
    # Enforce maximum length
    if len(text) > max_length:
        text = text[:max_length]
    
    return text


def validate_ip_address(ip: str) -> bool:
    """
    Validate IPv4 address format.
    
    Args:
        ip: IP address string
    
    Returns:
        True if valid IPv4 format
    """
    ip_pattern = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
    if not re.match(ip_pattern, ip):
        return False
    
    # Validate octets
    octets = ip.split(".")
    return all(0 <= int(octet) <= 255 for octet in octets)


def validate_api_key(api_key: str) -> bool:
    """
    Validate API key format (basic validation).
    
    Args:
        api_key: API key string
    
    Returns:
        True if valid format
    """
    if not api_key or not isinstance(api_key, str):
        return False
    
    # API keys should be alphanumeric (and common special chars)
    return bool(re.match(r"^[a-zA-Z0-9_\-]+$", api_key))


def sanitize_log_entries(logs: List[str]) -> List[str]:
    """
    Sanitize multiple log entries.
    
    Args:
        logs: List of log entries
    
    Returns:
        List of sanitized logs
    """
    return [sanitize_input(log) for log in logs if log.strip()]


def detect_malicious_patterns(text: str) -> List[str]:
    """
    Detect potentially malicious patterns in text.
    
    Args:
        text: Text to analyze
    
    Returns:
        List of detected suspicious patterns
    """
    suspicious = []
    
    # SQL injection patterns
    sql_patterns = [
        r"('|(\")?)\s*(;|(\*)|union|select|insert|update|delete|drop)",
        r"(xp_|sp_)",  # SQL server procedures
    ]
    
    # Script/command injection patterns
    script_patterns = [
        r"(<script|javascript:|onerror=|onload=)",
        r"(\$\(|\`)",  # Command substitution
    ]
    
    patterns_to_check = [
        ("SQL Injection", sql_patterns),
        ("Script Injection", script_patterns),
    ]
    
    for pattern_name, patterns in patterns_to_check:
        for pattern in patterns:
            if re.search(pattern, text, re.IGNORECASE):
                suspicious.append(pattern_name)
                break
    
    return suspicious
