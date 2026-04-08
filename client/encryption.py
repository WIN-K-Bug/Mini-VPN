"""
Client-side encryption helpers for Mini VPN.
Wraps the crypto utilities with session context for easy use.
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.aes_utils import aes_encrypt, aes_decrypt, generate_aes_key
from crypto.rsa_utils import import_public_key, rsa_encrypt
from crypto.hash_utils import compute_sha256


class SessionEncryptor:
    """
    Manages encryption/decryption for a VPN session.
    Holds the AES session key and provides high-level encrypt/decrypt methods.
    """
    
    def __init__(self):
        self.aes_key = None
        self.session_id = None
    
    def generate_session_key(self, key_size=32):
        """Generate a new AES session key."""
        self.aes_key = generate_aes_key(key_size)
        return self.aes_key
    
    def encrypt_session_key(self, server_public_key_pem):
        """
        Encrypt the AES session key using the server's RSA public key.
        
        Args:
            server_public_key_pem: PEM-encoded RSA public key bytes
        
        Returns:
            bytes: RSA-encrypted AES key (base64-encoded)
        """
        public_key = import_public_key(server_public_key_pem)
        return rsa_encrypt(public_key, self.aes_key)
    
    def encrypt_message(self, plaintext):
        """
        Encrypt a message for transmission.
        
        Args:
            plaintext: str or bytes
        
        Returns:
            tuple: (encrypted_data dict, sha256_hash str)
        """
        if self.aes_key is None:
            raise RuntimeError("Session key not established")
        
        encrypted = aes_encrypt(self.aes_key, plaintext)
        hash_value = compute_sha256(plaintext)
        
        return encrypted, hash_value
    
    def decrypt_message(self, encrypted_data):
        """
        Decrypt a received message.
        
        Args:
            encrypted_data: dict with ciphertext, nonce, tag
        
        Returns:
            str: decrypted plaintext
        """
        if self.aes_key is None:
            raise RuntimeError("Session key not established")
        
        plaintext = aes_decrypt(self.aes_key, encrypted_data)
        return plaintext.decode('utf-8')
