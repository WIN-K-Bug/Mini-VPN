"""
Mini VPN — Client Entry Point

Connects to the VPN server, performs handshake, and opens interactive CLI.

Usage:
    python run_client.py
    python run_client.py --host 192.168.1.10 --port 5001
    python run_client.py --user admin --pass admin
"""

import sys
import os
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from client.client import VPNClient
from config.config import VPN_HOST, VPN_PORT


def main():
    parser = argparse.ArgumentParser(description='Mini VPN Client')
    parser.add_argument('--host', default=VPN_HOST, help='VPN server host')
    parser.add_argument('--port', type=int, default=VPN_PORT, help='VPN server port')
    parser.add_argument('--user', default=None, help='Username (will prompt if not provided)')
    parser.add_argument('--pass', dest='password', default=None, help='Password (will prompt if not provided)')
    args = parser.parse_args()
    
    print()
    print("  ╔═══════════════════════════════════════════════════════╗")
    print("  ║              🌐  MINI VPN CLIENT  🌐                  ║")
    print("  ╠═══════════════════════════════════════════════════════╣")
    print(f"  ║  Connecting to: {args.host}:{args.port}                    ║")
    print("  ║  Protocol:      RSA-2048 + AES-256-GCM              ║")
    print("  ╚═══════════════════════════════════════════════════════╝")
    print()
    
    # Get credentials
    username = args.user
    password = args.password
    
    try:
        if not username:
            username = input("  Username: ").strip()
        if not password:
            password = input("  Password: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\n  Cancelled.")
        return
    
    if not username or not password:
        print("  ✖ Username and password are required")
        return
    
    print()
    
    client = VPNClient(args.host, args.port)
    
    if client.connect(username, password):
        client.interactive()
    else:
        print("\n  ✖ Failed to establish VPN connection")
        print("  Make sure the server is running: python run_server.py")


if __name__ == '__main__':
    main()
