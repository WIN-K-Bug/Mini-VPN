"""
AES utilities for Mini VPN.
Handles symmetric encryption/decryption using AES-GCM mode.
AES-GCM provides both confidentiality and integrity (authenticated encryption).
"""

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64
import json


def generate_aes_key(key_size=32):
    """
    Generate a random AES session key.
    
    Args:
        key_size: Key size in bytes (16=128bit, 24=192bit, 32=256bit)
    
    Returns:
        bytes: random AES key
    """
    return get_random_bytes(key_size)


def aes_encrypt(key, plaintext):
    """
    Encrypt data using AES-GCM mode.
    
    AES-GCM provides:
    - Confidentiality (encryption)
    - Integrity (authentication tag)
    - Unique nonce per encryption
    
    Args:
        key: AES key (bytes)
        plaintext: data to encrypt (bytes or str)
    
    Returns:
        dict: {
            'ciphertext': base64-encoded encrypted data,
            'nonce': base64-encoded nonce,
            'tag': base64-encoded authentication tag
        }
    """
    if isinstance(plaintext, str):
        plaintext = plaintext.encode('utf-8')
    
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    
    return {
        'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
        'nonce': base64.b64encode(cipher.nonce).decode('utf-8'),
        'tag': base64.b64encode(tag).decode('utf-8'),
    }


def aes_decrypt(key, encrypted_data):
    """
    Decrypt data using AES-GCM mode.
    Verifies the authentication tag to ensure integrity.
    
    Args:
        key: AES key (bytes)
        encrypted_data: dict with 'ciphertext', 'nonce', 'tag' (base64-encoded)
    
    Returns:
        bytes: decrypted plaintext
    
    Raises:
        ValueError: if authentication tag verification fails (data tampered)
    """
    ciphertext = base64.b64decode(encrypted_data['ciphertext'])
    nonce = base64.b64decode(encrypted_data['nonce'])
    tag = base64.b64decode(encrypted_data['tag'])
    
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    
    return plaintext
