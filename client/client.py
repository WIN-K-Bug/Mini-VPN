"""
VPN Client for Mini VPN.

Handles:
1. TCP connection to server
2. User authentication
3. RSA key exchange (receives public key, sends encrypted AES key)
4. Encrypted tunnel communication using AES-GCM
5. Interactive CLI for sending commands
6. Event logging for the dashboard
"""

import socket
import json
import sys
import os
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from client.encryption import SessionEncryptor
from crypto.hash_utils import compute_sha256, verify_sha256
from crypto.aes_utils import aes_decrypt
from protocol.packet import VPNPacket, send_packet, recv_packet, send_raw, recv_raw
from shared.logger import get_logger
from config.config import VPN_HOST, VPN_PORT


class VPNClient:
    """Mini VPN Client — connects to server and communicates through encrypted tunnel."""
    
    def __init__(self, host=VPN_HOST, port=VPN_PORT):
        self.host = host
        self.port = port
        self.logger = get_logger('CLIENT')
        self.encryptor = SessionEncryptor()
        self.socket = None
        self.session_id = None
        self.connected = False
        self._seq_counter = 0
    
    def connect(self, username, password):
        """
        Connect to VPN server and perform full handshake.
        
        Args:
            username: str
            password: str
        
        Returns:
            bool: True if connection and handshake succeeded
        """
        try:
            # ── TCP Connection ───────────────────────────────────
            self.logger.network('connection', f'Connecting to {self.host}:{self.port}...', {
                'server': f'{self.host}:{self.port}',
            })
            
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.connect((self.host, self.port))
            
            self.logger.success('connection', 'TCP connection established', {
                'server': f'{self.host}:{self.port}',
                'protocol': 'TCP',
            })
            
            # ── Step 1: Authentication ──────────────────────────
            self.logger.info('handshake', 'Starting authentication...', {
                'step': '1/3',
                'phase': 'Authentication',
            })
            
            creds = json.dumps({
                'username': username,
                'password': password,
            }).encode('utf-8')
            
            send_raw(self.socket, creds)
            self.logger.auth('auth', f'Credentials sent for user: {username}', {
                'username': username,
                'password_hash': compute_sha256(password)[:16] + '...',
            })
            
            # Receive auth response
            auth_response = recv_raw(self.socket)
            if not auth_response:
                self.logger.error('auth', 'No response from server')
                return False
            
            auth_result = json.loads(auth_response.decode('utf-8'))
            
            if auth_result.get('status') != 'OK':
                self.logger.error('auth', f'Authentication failed: {auth_result.get("message", "Unknown error")}')
                return False
            
            self.session_id = auth_result['session_id']
            self.encryptor.session_id = self.session_id
            
            self.logger.success('auth', 'Authentication successful!', {
                'session_id': self.session_id,
                'role': auth_result.get('role', 'user'),
            })
            
            # ── Step 2: RSA Key Exchange ────────────────────────
            self.logger.info('handshake', 'Starting RSA key exchange...', {
                'step': '2/3',
                'phase': 'Key Exchange',
            })
            
            # Receive server's RSA public key
            pub_key_pem = recv_raw(self.socket)
            if not pub_key_pem:
                self.logger.error('key_exchange', 'Failed to receive server public key')
                return False
            
            self.logger.crypto('key_exchange', 'Received server RSA public key', {
                'key_preview': pub_key_pem.decode()[:80] + '...',
                'key_bytes': len(pub_key_pem),
            })
            
            # Generate AES session key
            aes_key = self.encryptor.generate_session_key()
            self.logger.crypto('key_gen', 'Generated AES-256 session key', {
                'algorithm': 'AES-256-GCM',
                'key_fingerprint': compute_sha256(aes_key)[:16] + '...',
            })
            
            # Encrypt AES key with RSA public key and send
            encrypted_aes_key = self.encryptor.encrypt_session_key(pub_key_pem)
            send_raw(self.socket, encrypted_aes_key)
            
            self.logger.crypto('key_exchange', 'Encrypted AES key sent to server (RSA-encrypted)', {
                'encrypted_size': len(encrypted_aes_key),
            })
            
            # Receive tunnel confirmation
            confirm_raw = recv_raw(self.socket)
            if not confirm_raw:
                self.logger.error('handshake', 'Failed to receive tunnel confirmation')
                return False
            
            confirm_data = json.loads(confirm_raw.decode('utf-8'))
            confirm_text = aes_decrypt(aes_key, confirm_data).decode('utf-8')
            
            if confirm_text == 'TUNNEL_READY':
                self.connected = True
                self.logger.success('handshake', '🔒 Secure tunnel established!', {
                    'step': '3/3',
                    'phase': 'Tunnel Active',
                    'encryption': 'AES-256-GCM',
                    'key_exchange': 'RSA-2048',
                    'integrity': 'SHA-256 + GCM-TAG',
                    'session_id': self.session_id,
                })
                
                print(f"\n  {'='*55}")
                print(f"  🔒  Secure VPN Tunnel Established")
                print(f"  {'='*55}")
                print(f"  Session:    {self.session_id[:16]}...")
                print(f"  Encryption: AES-256-GCM")
                print(f"  Exchange:   RSA-2048")
                print(f"  Integrity:  SHA-256")
                print(f"  {'='*55}")
                print(f"  Commands: PING | MSG <text> | STATUS | QUIT")
                print(f"  {'='*55}\n")
                
                return True
            else:
                self.logger.error('handshake', 'Tunnel confirmation failed')
                return False
                
        except ConnectionRefusedError:
            self.logger.error('connection', f'Connection refused — is the server running on {self.host}:{self.port}?')
            return False
        except Exception as e:
            self.logger.error('connection', f'Connection failed: {str(e)}', {
                'exception': type(e).__name__,
            })
            return False
    
    def send_command(self, command):
        """
        Send an encrypted command through the VPN tunnel.
        
        Args:
            command: str — the command to send
        
        Returns:
            str: decrypted server response, or None on error
        """
        if not self.connected:
            self.logger.error('tunnel', 'Not connected to VPN server')
            return None
        
        try:
            # Encrypt the command
            encrypted, hash_value = self.encryptor.encrypt_message(command)
            
            self.logger.crypto('encryption', f'Message encrypted', {
                'plaintext_size': len(command),
                'ciphertext_size': len(encrypted['ciphertext']),
                'hash': hash_value[:16] + '...',
            })
            
            # Build and send packet
            packet = VPNPacket(
                session_id=self.session_id,
                msg_type='COMMAND',
                sequence_number=self._seq_counter,
                encrypted_payload=encrypted['ciphertext'],
                nonce=encrypted['nonce'],
                tag=encrypted['tag'],
                hash_value=hash_value,
            )
            
            send_packet(self.socket, packet)
            self.logger.network('packet_send', f'Sent packet #{self._seq_counter}', {
                'msg_type': 'COMMAND',
                'payload_size': len(encrypted['ciphertext']),
            })
            
            self._seq_counter += 1
            
            # Receive response
            response_packet = recv_packet(self.socket)
            if not response_packet:
                self.logger.error('tunnel', 'No response from server')
                return None
            
            self.logger.network('packet_recv', f'Received response packet #{response_packet.sequence_number}', {
                'msg_type': response_packet.msg_type,
                'payload_size': len(response_packet.encrypted_payload),
            })
            
            # Decrypt response
            response_encrypted = {
                'ciphertext': response_packet.encrypted_payload,
                'nonce': response_packet.nonce,
                'tag': response_packet.tag,
            }
            
            response_text = self.encryptor.decrypt_message(response_encrypted)
            
            self.logger.crypto('decryption', 'Response decrypted successfully', {
                'plaintext_size': len(response_text),
            })
            
            # Verify integrity
            if response_packet.hash_value:
                if verify_sha256(response_text, response_packet.hash_value):
                    self.logger.success('integrity', 'Response integrity verified (SHA-256) ✓')
                else:
                    self.logger.warning('integrity', 'Response SHA-256 hash mismatch!')
            
            return response_text
            
        except Exception as e:
            self.logger.error('tunnel', f'Send failed: {str(e)}')
            return None
    
    def disconnect(self):
        """Disconnect from the VPN server."""
        if self.connected:
            try:
                self.send_command('QUIT')
            except Exception:
                pass
        
        self.connected = False
        if self.socket:
            try:
                self.socket.close()
            except Exception:
                pass
        
        self.logger.info('disconnect', 'Disconnected from VPN server')
    
    def interactive(self):
        """Run interactive CLI loop."""
        if not self.connected:
            print("  ✖ Not connected to VPN server")
            return
        
        try:
            while self.connected:
                try:
                    command = input("\n  🔒 vpn> ").strip()
                except EOFError:
                    break
                
                if not command:
                    continue
                
                response = self.send_command(command)
                
                if response:
                    if response == 'GOODBYE':
                        print("\n  👋 Server said goodbye. Disconnecting...")
                        break
                    
                    print(f"\n  ┌─── Server Response ───────────────────────")
                    for line in response.split('\n'):
                        print(f"  │ {line}")
                    print(f"  └─────────────────────────────────────────────")
                else:
                    print("  ✖ No response from server")
                    break
                    
        except KeyboardInterrupt:
            print("\n  Disconnecting...")
        finally:
            self.disconnect()


def run_client(host=VPN_HOST, port=VPN_PORT):
    """Start the VPN client with interactive CLI."""
    client = VPNClient(host, port)
    
    print(f"\n  {'='*55}")
    print(f"  🌐  Mini VPN Client")
    print(f"  {'='*55}\n")
    
    # Get credentials
    try:
        username = input("  Username: ").strip()
        password = input("  Password: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\n  Cancelled.")
        return
    
    if not username or not password:
        print("  ✖ Username and password are required")
        return
    
    print()
    
    if client.connect(username, password):
        client.interactive()
    else:
        print("\n  ✖ Failed to establish VPN connection")


if __name__ == '__main__':
    run_client()
