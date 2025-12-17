import os
import hmac
import hashlib
from typing import Optional


# Default API key (change in production)
DEFAULT_API_KEY = os.getenv("API_KEY", "SECRET_API_KEY")


def authenticate(api_key: Optional[str]) -> bool:
    """
    Authenticate API request using provided API key.
    
    Args:
        api_key: API key from request header
    
    Returns:
        True if authentication successful
    """
    if not api_key:
        return False
    
    # Secure comparison to prevent timing attacks
    valid_key = DEFAULT_API_KEY.encode() if isinstance(DEFAULT_API_KEY, str) else DEFAULT_API_KEY
    provided_key = api_key.encode() if isinstance(api_key, str) else api_key
    
    return hmac.compare_digest(provided_key, valid_key)


def generate_api_key(username: str = "soc_analyst") -> str:
    """
    Generate a new API key (for future use).
    
    Args:
        username: Username for key generation
    
    Returns:
        Generated API key
    """
    import secrets
    return secrets.token_urlsafe(32)


def hash_api_key(api_key: str) -> str:
    """
    Hash an API key for secure storage.
    
    Args:
        api_key: API key to hash
    
    Returns:
        SHA-256 hash of the key
    """
    return hashlib.sha256(api_key.encode()).hexdigest()


def verify_api_key_hash(api_key: str, key_hash: str) -> bool:
    """
    Verify an API key against its hash.
    
    Args:
        api_key: API key to verify
        key_hash: Hash to compare against
    
    Returns:
        True if hashes match
    """
    return hmac.compare_digest(hash_api_key(api_key), key_hash)
