"""
Central configuration for Mini VPN.
"""

import os

# ──────────────────────────────────────────────
# Network
# ──────────────────────────────────────────────
VPN_HOST = '127.0.0.1'
VPN_PORT = 5000
DASHBOARD_HOST = '127.0.0.1'
DASHBOARD_PORT = 8080

# ──────────────────────────────────────────────
# Cryptography
# ──────────────────────────────────────────────
RSA_KEY_SIZE = 2048          # bits
AES_KEY_SIZE = 32            # bytes (256-bit)

# ──────────────────────────────────────────────
# Session
# ──────────────────────────────────────────────
SESSION_TIMEOUT = 300        # seconds (5 minutes)
MAX_CLIENTS = 5

# ──────────────────────────────────────────────
# Paths
# ──────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
USERS_FILE = os.path.join(BASE_DIR, 'config', 'users.json')
LOG_DIR = os.path.join(BASE_DIR, 'logs')
