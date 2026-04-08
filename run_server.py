"""
Mini VPN — Server Entry Point

Starts the VPN server and the dashboard web server concurrently.

Usage:
    python run_server.py
    python run_server.py --no-dashboard      (server only, no web UI)
    python run_server.py --port 5001         (custom VPN port)
    python run_server.py --dashboard-port 9090
"""

import sys
import os
import threading
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from server.server import VPNServer
from config.config import VPN_HOST, VPN_PORT, DASHBOARD_HOST, DASHBOARD_PORT


def main():
    parser = argparse.ArgumentParser(description='Mini VPN Server')
    parser.add_argument('--host', default=VPN_HOST, help='VPN server host')
    parser.add_argument('--port', type=int, default=VPN_PORT, help='VPN server port')
    parser.add_argument('--dashboard-port', type=int, default=DASHBOARD_PORT, help='Dashboard port')
    parser.add_argument('--no-dashboard', action='store_true', help='Disable dashboard')
    args = parser.parse_args()
    
    print()
    print("  ╔═══════════════════════════════════════════════════════╗")
    print("  ║              🛡️  MINI VPN SERVER  🛡️                  ║")
    print("  ╠═══════════════════════════════════════════════════════╣")
    print(f"  ║  VPN Server:   {args.host}:{args.port}                    ║")
    
    if not args.no_dashboard:
        print(f"  ║  Dashboard:    http://{DASHBOARD_HOST}:{args.dashboard_port}          ║")
    
    print("  ║  Encryption:   AES-256-GCM + RSA-2048               ║")
    print("  ║  Integrity:    SHA-256 + GCM Authentication Tag      ║")
    print("  ╚═══════════════════════════════════════════════════════╝")
    print()
    
    # Start dashboard in a background thread
    if not args.no_dashboard:
        from dashboard.app import run_dashboard
        dashboard_thread = threading.Thread(
            target=run_dashboard,
            args=(DASHBOARD_HOST, args.dashboard_port),
            daemon=True
        )
        dashboard_thread.start()
    
    # Start VPN server (blocking)
    server = VPNServer(args.host, args.port)
    try:
        server.start()
    except KeyboardInterrupt:
        print("\n  Shutting down...")
        server.stop()


if __name__ == '__main__':
    main()
