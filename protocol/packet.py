"""
VPN Packet Protocol for Mini VPN.

Defines the structured packet format and TCP framing helpers.
Each packet is length-prefixed for reliable framing over TCP streams.

Packet Structure:
    - session_id:        UUID identifying the session
    - timestamp:         ISO 8601 timestamp
    - sequence_number:   Monotonically increasing (anti-replay)
    - encrypted_payload: Base64-encoded AES-GCM ciphertext
    - nonce:             Base64-encoded AES-GCM nonce
    - tag:               Base64-encoded AES-GCM authentication tag
    - hash_value:        SHA-256 hash of the original plaintext
    - msg_type:          Type of message (HANDSHAKE, DATA, COMMAND, RESPONSE, ERROR)
"""

import json
import struct
import uuid
from datetime import datetime, timezone


class VPNPacket:
    """Structured VPN packet for secure tunnel communication."""
    
    MSG_TYPES = ['HANDSHAKE', 'DATA', 'COMMAND', 'RESPONSE', 'ERROR', 'AUTH']
    
    def __init__(self, session_id=None, msg_type='DATA', sequence_number=0,
                 encrypted_payload=None, nonce=None, tag=None, hash_value=None,
                 plaintext_preview=None):
        self.session_id = session_id or str(uuid.uuid4())
        self.timestamp = datetime.now(timezone.utc).isoformat()
        self.msg_type = msg_type
        self.sequence_number = sequence_number
        self.encrypted_payload = encrypted_payload or ''
        self.nonce = nonce or ''
        self.tag = tag or ''
        self.hash_value = hash_value or ''
        self.plaintext_preview = plaintext_preview  # Only used for logging, never sent
    
    def to_dict(self):
        """Serialize packet to dictionary (for JSON encoding)."""
        return {
            'session_id': self.session_id,
            'timestamp': self.timestamp,
            'msg_type': self.msg_type,
            'sequence_number': self.sequence_number,
            'encrypted_payload': self.encrypted_payload,
            'nonce': self.nonce,
            'tag': self.tag,
            'hash_value': self.hash_value,
        }
    
    @classmethod
    def from_dict(cls, data):
        """Deserialize packet from dictionary."""
        pkt = cls(
            session_id=data.get('session_id'),
            msg_type=data.get('msg_type', 'DATA'),
            sequence_number=data.get('sequence_number', 0),
            encrypted_payload=data.get('encrypted_payload', ''),
            nonce=data.get('nonce', ''),
            tag=data.get('tag', ''),
            hash_value=data.get('hash_value', ''),
        )
        pkt.timestamp = data.get('timestamp', pkt.timestamp)
        return pkt
    
    def to_json(self):
        """Serialize packet to JSON bytes."""
        return json.dumps(self.to_dict()).encode('utf-8')
    
    @classmethod
    def from_json(cls, json_bytes):
        """Deserialize packet from JSON bytes."""
        data = json.loads(json_bytes.decode('utf-8'))
        return cls.from_dict(data)
    
    def __repr__(self):
        return (f"VPNPacket(type={self.msg_type}, seq={self.sequence_number}, "
                f"session={self.session_id[:8]}...)")


def send_packet(sock, packet):
    """
    Send a VPN packet over a TCP socket with length-prefix framing.
    
    Protocol:
        [4 bytes: payload length (big-endian uint32)] + [payload bytes]
    
    Args:
        sock: TCP socket
        packet: VPNPacket instance
    """
    payload = packet.to_json()
    length = struct.pack('!I', len(payload))
    sock.sendall(length + payload)


def recv_packet(sock):
    """
    Receive a VPN packet from a TCP socket with length-prefix framing.
    
    Args:
        sock: TCP socket
    
    Returns:
        VPNPacket instance, or None if connection closed
    """
    # Read 4-byte length header
    raw_length = _recv_exact(sock, 4)
    if not raw_length:
        return None
    
    length = struct.unpack('!I', raw_length)[0]
    
    # Read payload
    payload = _recv_exact(sock, length)
    if not payload:
        return None
    
    return VPNPacket.from_json(payload)


def _recv_exact(sock, num_bytes):
    """
    Receive exactly num_bytes from a socket.
    
    Args:
        sock: TCP socket
        num_bytes: exact number of bytes to receive
    
    Returns:
        bytes or None if connection closed
    """
    data = b''
    while len(data) < num_bytes:
        chunk = sock.recv(num_bytes - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def send_raw(sock, data):
    """
    Send raw bytes over TCP with length-prefix framing.
    Used during handshake before encrypted tunnel is established.
    
    Args:
        sock: TCP socket
        data: bytes to send
    """
    length = struct.pack('!I', len(data))
    sock.sendall(length + data)


def recv_raw(sock):
    """
    Receive raw bytes from TCP with length-prefix framing.
    Used during handshake before encrypted tunnel is established.
    
    Args:
        sock: TCP socket
    
    Returns:
        bytes or None if connection closed
    """
    raw_length = _recv_exact(sock, 4)
    if not raw_length:
        return None
    length = struct.unpack('!I', raw_length)[0]
    return _recv_exact(sock, length)
