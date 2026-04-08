"""
SHA-256 hashing utilities for Mini VPN.
Provides integrity verification as an additional layer on top of AES-GCM.
"""

import hashlib


def compute_sha256(data):
    """
    Compute SHA-256 hash of data.
    
    Args:
        data: bytes or str to hash
    
    Returns:
        str: hex-encoded SHA-256 hash
    """
    if isinstance(data, str):
        data = data.encode('utf-8')
    return hashlib.sha256(data).hexdigest()


def verify_sha256(data, expected_hash):
    """
    Verify SHA-256 hash of data matches expected hash.
    
    Args:
        data: bytes or str to verify
        expected_hash: expected hex-encoded SHA-256 hash
    
    Returns:
        bool: True if hash matches, False otherwise
    """
    computed = compute_sha256(data)
    return computed == expected_hash
