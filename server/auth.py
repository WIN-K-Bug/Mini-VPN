"""
Authentication module for Mini VPN Server.

Handles user credential verification against the users.json database.
Passwords are stored as SHA-256 hashes — never in plaintext.
"""

import json
import os
import uuid
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.hash_utils import compute_sha256
from config.config import USERS_FILE


def load_users():
    """
    Load user database from JSON file.
    
    Returns:
        dict: username -> {password_hash, role}
    """
    try:
        with open(USERS_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError:
        return {}


def authenticate(username, password):
    """
    Authenticate a user by verifying their password hash.
    
    Args:
        username: str
        password: str (plaintext — will be hashed for comparison)
    
    Returns:
        tuple: (success: bool, session_id: str or None, role: str or None)
    """
    users = load_users()
    
    if username not in users:
        return False, None, None
    
    user = users[username]
    password_hash = compute_sha256(password)
    
    if password_hash == user['password_hash']:
        session_id = str(uuid.uuid4())
        return True, session_id, user.get('role', 'user')
    
    return False, None, None
