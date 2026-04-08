"""
VPN Server for Mini VPN.

Handles:
1. TCP connection acceptance
2. User authentication
3. RSA key exchange (sends public key, receives encrypted AES key)
4. Encrypted tunnel communication using AES-GCM
5. Command processing (PING, MSG, STATUS, QUIT)
6. Event logging for the dashboard
"""

import socket
import threading
import json
import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.rsa_utils import generate_rsa_keypair, export_public_key, rsa_decrypt
from crypto.aes_utils import aes_encrypt, aes_decrypt
from crypto.hash_utils import compute_sha256, verify_sha256
from protocol.packet import VPNPacket, send_packet, recv_packet, send_raw, recv_raw
from server.auth import authenticate
from shared.logger import get_logger
from config.config import VPN_HOST, VPN_PORT, RSA_KEY_SIZE


class VPNServer:
    """Mini VPN Server — accepts connections and manages encrypted tunnels."""
    
    def __init__(self, host=VPN_HOST, port=VPN_PORT):
        self.host = host
        self.port = port
        self.logger = get_logger('SERVER')
        self.running = False
        self.clients = {}       # session_id -> client info
        self.server_socket = None
        self._seq_counters = {}  # session_id -> expected next seq
    
    def start(self):
        """Start the VPN server."""
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(5)
        self.running = True
        
        self.logger.success('startup', f'VPN Server started on {self.host}:{self.port}', {
            'host': self.host,
            'port': self.port,
            'rsa_key_size': RSA_KEY_SIZE,
        })
        
        print(f"\n  {'='*55}")
        print(f"  🛡️  Mini VPN Server — Listening on {self.host}:{self.port}")
        print(f"  {'='*55}\n")
        
        try:
            while self.running:
                try:
                    self.server_socket.settimeout(1.0)
                    client_socket, address = self.server_socket.accept()
                    self.logger.network('connection', f'New connection from {address[0]}:{address[1]}', {
                        'client_ip': address[0],
                        'client_port': address[1],
                    })
                    
                    # Handle client in a new thread
                    client_thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_socket, address),
                        daemon=True
                    )
                    client_thread.start()
                    
                except socket.timeout:
                    continue
                except OSError:
                    break
        except KeyboardInterrupt:
            self.logger.info('shutdown', 'Server shutting down...')
        finally:
            self.stop()
    
    def stop(self):
        """Stop the VPN server."""
        self.running = False
        if self.server_socket:
            try:
                self.server_socket.close()
            except Exception:
                pass
        self.logger.info('shutdown', 'VPN Server stopped')
    
    def _handle_client(self, client_socket, address):
        """
        Handle a single client connection through the full VPN lifecycle:
        1. Authentication
        2. RSA Key Exchange
        3. Encrypted Tunnel
        """
        session_id = None
        aes_key = None
        
        try:
            # ── Step 1: Authentication ──────────────────────────
            self.logger.info('handshake', 'Starting authentication phase...', {
                'step': '1/3',
                'phase': 'Authentication',
            })
            
            auth_data = recv_raw(client_socket)
            if not auth_data:
                self.logger.error('auth', 'No authentication data received')
                client_socket.close()
                return
            
            creds = json.loads(auth_data.decode('utf-8'))
            username = creds.get('username', '')
            password = creds.get('password', '')
            
            self.logger.auth('auth', f'Authentication attempt from user: {username}', {
                'username': username,
                'password_hash': compute_sha256(password)[:16] + '...',
            })
            
            success, session_id, role = authenticate(username, password)
            
            if not success:
                self.logger.error('auth', f'Authentication FAILED for user: {username}')
                send_raw(client_socket, json.dumps({
                    'status': 'FAILED',
                    'message': 'Invalid credentials'
                }).encode('utf-8'))
                client_socket.close()
                return
            
            self.logger.success('auth', f'Authentication SUCCESS for user: {username}', {
                'session_id': session_id,
                'role': role,
            })
            
            send_raw(client_socket, json.dumps({
                'status': 'OK',
                'session_id': session_id,
                'role': role,
            }).encode('utf-8'))
            
            # ── Step 2: RSA Key Exchange ────────────────────────
            self.logger.info('handshake', 'Starting RSA key exchange...', {
                'step': '2/3',
                'phase': 'Key Exchange',
            })
            
            self.logger.crypto('key_gen', f'Generating {RSA_KEY_SIZE}-bit RSA key pair...', {
                'algorithm': 'RSA',
                'key_size': RSA_KEY_SIZE,
            })
            
            private_key, public_key = generate_rsa_keypair(RSA_KEY_SIZE)
            pub_key_pem = export_public_key(public_key)
            
            self.logger.crypto('key_gen', 'RSA key pair generated successfully', {
                'public_key_preview': pub_key_pem.decode()[:80] + '...',
                'key_size': RSA_KEY_SIZE,
            })
            
            # Send public key to client
            send_raw(client_socket, pub_key_pem)
            self.logger.network('key_exchange', 'Public key sent to client', {
                'key_bytes': len(pub_key_pem),
            })
            
            # Receive encrypted AES key from client
            encrypted_aes_key = recv_raw(client_socket)
            if not encrypted_aes_key:
                self.logger.error('key_exchange', 'Failed to receive AES key from client')
                client_socket.close()
                return
            
            self.logger.crypto('key_exchange', 'Received encrypted AES key from client', {
                'encrypted_key_size': len(encrypted_aes_key),
            })
            
            # Decrypt AES key using RSA private key
            aes_key = rsa_decrypt(private_key, encrypted_aes_key)
            
            self.logger.success('key_exchange', 'AES session key decrypted successfully', {
                'aes_key_fingerprint': compute_sha256(aes_key)[:16] + '...',
                'aes_key_size': f'{len(aes_key) * 8}-bit',
            })
            
            # Send confirmation
            confirm_data = aes_encrypt(aes_key, 'TUNNEL_READY')
            send_raw(client_socket, json.dumps(confirm_data).encode('utf-8'))
            
            self.logger.success('handshake', '🔒 Secure tunnel established!', {
                'step': '3/3',
                'phase': 'Tunnel Active',
                'encryption': 'AES-256-GCM',
                'key_exchange': 'RSA-2048',
                'integrity': 'SHA-256 + GCM-TAG',
            })
            
            # Track the client
            self.clients[session_id] = {
                'address': address,
                'username': username,
                'role': role,
                'connected_at': time.time(),
            }
            self._seq_counters[session_id] = 0
            
            # ── Step 3: Encrypted Tunnel Loop ───────────────────
            self._tunnel_loop(client_socket, session_id, aes_key, username)
            
        except Exception as e:
            self.logger.error('error', f'Client handler error: {str(e)}', {
                'exception': type(e).__name__,
            })
        finally:
            if session_id and session_id in self.clients:
                del self.clients[session_id]
            if session_id and session_id in self._seq_counters:
                del self._seq_counters[session_id]
            try:
                client_socket.close()
            except Exception:
                pass
            self.logger.network('disconnect', f'Client disconnected', {
                'session_id': session_id,
            })
    
    def _tunnel_loop(self, client_socket, session_id, aes_key, username):
        """
        Main encrypted communication loop.
        Receives encrypted packets, decrypts, processes, and sends encrypted responses.
        """
        seq_counter = 0
        
        while self.running:
            try:
                packet = recv_packet(client_socket)
                if not packet:
                    self.logger.info('tunnel', 'Client closed connection')
                    break
                
                self.logger.network('packet_recv', f'Received packet #{packet.sequence_number}', {
                    'session_id': packet.session_id[:8] + '...',
                    'msg_type': packet.msg_type,
                    'payload_size': len(packet.encrypted_payload),
                    'has_hash': bool(packet.hash_value),
                })
                
                # Decrypt payload
                encrypted_data = {
                    'ciphertext': packet.encrypted_payload,
                    'nonce': packet.nonce,
                    'tag': packet.tag,
                }
                
                try:
                    plaintext = aes_decrypt(aes_key, encrypted_data)
                    plaintext_str = plaintext.decode('utf-8')
                except Exception as e:
                    self.logger.error('decryption', f'Decryption failed: {str(e)}', {
                        'reason': 'AES-GCM authentication tag mismatch — data may be tampered',
                    })
                    # Send error response
                    self._send_encrypted_response(client_socket, session_id, aes_key,
                                                  seq_counter, 'ERROR: Decryption failed — integrity check failed')
                    seq_counter += 1
                    continue
                
                self.logger.crypto('decryption', f'Payload decrypted successfully', {
                    'plaintext_preview': plaintext_str[:50] + ('...' if len(plaintext_str) > 50 else ''),
                    'plaintext_size': len(plaintext_str),
                })
                
                # Verify SHA-256 hash (additional integrity check)
                if packet.hash_value:
                    hash_valid = verify_sha256(plaintext, packet.hash_value)
                    if hash_valid:
                        self.logger.success('integrity', 'SHA-256 hash verified ✓', {
                            'expected': packet.hash_value[:16] + '...',
                            'computed': compute_sha256(plaintext)[:16] + '...',
                        })
                    else:
                        self.logger.warning('integrity', 'SHA-256 hash mismatch!', {
                            'expected': packet.hash_value[:16] + '...',
                            'computed': compute_sha256(plaintext)[:16] + '...',
                        })
                
                # Process command
                response_text = self._process_command(plaintext_str, username, session_id)
                
                if response_text is None:
                    # QUIT command
                    self._send_encrypted_response(client_socket, session_id, aes_key,
                                                  seq_counter, 'GOODBYE')
                    break
                
                # Send encrypted response
                self._send_encrypted_response(client_socket, session_id, aes_key,
                                              seq_counter, response_text)
                seq_counter += 1
                
            except ConnectionResetError:
                self.logger.warning('tunnel', 'Connection reset by client')
                break
            except Exception as e:
                self.logger.error('tunnel', f'Tunnel error: {str(e)}')
                break
    
    def _process_command(self, command, username, session_id):
        """
        Process a client command.
        
        Supported commands:
            PING            - Connectivity check
            MSG <text>      - Echo message
            STATUS          - Session status
            QUIT            - Close connection
            
        Returns:
            str: response text, or None for QUIT
        """
        command = command.strip()
        
        self.logger.info('command', f'Processing command from {username}', {
            'command': command[:50],
        })
        
        if command.upper() == 'PING':
            response = 'PONG — Server is alive'
            
        elif command.upper().startswith('MSG '):
            msg = command[4:]
            response = f'[SERVER ECHO] Message received ({len(msg)} chars): "{msg}"'
            self.logger.info('message', f'Message from {username}: {msg[:80]}')
            
        elif command.upper() == 'STATUS':
            client_info = self.clients.get(session_id, {})
            uptime = time.time() - client_info.get('connected_at', time.time())
            response = (
                f'=== Session Status ===\n'
                f'Session ID: {session_id}\n'
                f'User: {username}\n'
                f'Role: {client_info.get("role", "unknown")}\n'
                f'Uptime: {uptime:.1f}s\n'
                f'Encryption: AES-256-GCM\n'
                f'Key Exchange: RSA-2048\n'
                f'Integrity: SHA-256 + GCM Tag\n'
                f'Active Sessions: {len(self.clients)}'
            )
            
        elif command.upper() == 'QUIT':
            self.logger.info('session', f'User {username} requested disconnect')
            return None
            
        else:
            response = f'Unknown command: "{command}". Available: PING, MSG <text>, STATUS, QUIT'
        
        self.logger.success('response', f'Response prepared ({len(response)} chars)')
        return response
    
    def _send_encrypted_response(self, sock, session_id, aes_key, seq, text):
        """Encrypt and send a response packet."""
        # Encrypt response
        encrypted = aes_encrypt(aes_key, text)
        hash_value = compute_sha256(text)
        
        packet = VPNPacket(
            session_id=session_id,
            msg_type='RESPONSE',
            sequence_number=seq,
            encrypted_payload=encrypted['ciphertext'],
            nonce=encrypted['nonce'],
            tag=encrypted['tag'],
            hash_value=hash_value,
        )
        
        send_packet(sock, packet)
        
        self.logger.network('packet_send', f'Sent encrypted response #{seq}', {
            'payload_size': len(encrypted['ciphertext']),
            'hash': hash_value[:16] + '...',
        })
    
    def get_active_sessions(self):
        """Return info about active sessions (for dashboard)."""
        sessions = []
        for sid, info in self.clients.items():
            sessions.append({
                'session_id': sid,
                'username': info['username'],
                'role': info['role'],
                'address': f"{info['address'][0]}:{info['address'][1]}",
                'uptime': time.time() - info['connected_at'],
            })
        return sessions


def run_server(host=VPN_HOST, port=VPN_PORT):
    """Start the VPN server."""
    server = VPNServer(host, port)
    server.start()
    return server


if __name__ == '__main__':
    run_server()
