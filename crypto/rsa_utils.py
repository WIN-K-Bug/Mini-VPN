"""
RSA utilities for Mini VPN.
Handles key pair generation, export/import, and asymmetric encryption/decryption.
Uses PKCS1_OAEP padding for security.
"""

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
import base64


def generate_rsa_keypair(key_size=2048):
    """
    Generate an RSA key pair.
    
    Args:
        key_size: Key size in bits (default 2048)
    
    Returns:
        tuple: (private_key, public_key) as RSA key objects
    """
    private_key = RSA.generate(key_size)
    public_key = private_key.publickey()
    return private_key, public_key


def export_public_key(public_key):
    """
    Export RSA public key to PEM format bytes.
    
    Args:
        public_key: RSA public key object
    
    Returns:
        bytes: PEM-encoded public key
    """
    return public_key.export_key(format='PEM')


def import_public_key(pem_data):
    """
    Import RSA public key from PEM format bytes.
    
    Args:
        pem_data: PEM-encoded public key bytes
    
    Returns:
        RSA public key object
    """
    return RSA.import_key(pem_data)


def rsa_encrypt(public_key, plaintext):
    """
    Encrypt data using RSA public key with PKCS1_OAEP padding.
    
    Args:
        public_key: RSA public key object
        plaintext: bytes to encrypt
    
    Returns:
        bytes: encrypted data (base64-encoded)
    """
    cipher = PKCS1_OAEP.new(public_key)
    ciphertext = cipher.encrypt(plaintext)
    return base64.b64encode(ciphertext)


def rsa_decrypt(private_key, ciphertext_b64):
    """
    Decrypt data using RSA private key with PKCS1_OAEP padding.
    
    Args:
        private_key: RSA private key object
        ciphertext_b64: base64-encoded encrypted data
    
    Returns:
        bytes: decrypted plaintext
    """
    cipher = PKCS1_OAEP.new(private_key)
    ciphertext = base64.b64decode(ciphertext_b64)
    return cipher.decrypt(ciphertext)
