"""
Encryption module implementing AES-256-GCM and XChaCha20-Poly1305.
Provides AEAD (Authenticated Encryption with Associated Data) ciphers.
"""

import os
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives import hashes
from typing import Tuple, Optional
import logging

logger = logging.getLogger(__name__)


class EncryptionManager:
    """
    Manages encryption and decryption using AEAD ciphers.
    Ensures data integrity and confidentiality.
    """
    
    # Cipher constants
    AES_GCM_KEY_SIZE = 32  # 256 bits
    AES_GCM_NONCE_SIZE = 12  # 96 bits (recommended for GCM)
    CHACHA20_KEY_SIZE = 32  # 256 bits
    CHACHA20_NONCE_SIZE = 12  # 96 bits (chacha20-poly1305 nonce)
    TAG_SIZE = 16  # 128 bits for authentication tag
    
    def __init__(self, cipher_type: str = "aes-256-gcm"):
        """
        Initialize the encryption manager.

        Args:
            cipher_type: "aes-256-gcm" or "xchacha20-poly1305"
        """
        if cipher_type not in ["aes-256-gcm", "xchacha20-poly1305"]:
            raise ValueError(f"Unsupported cipher type: {cipher_type}")

        self.cipher_type = cipher_type
        self._used_nonces: set = set()  # Track nonces to detect collisions
    
    def encrypt_aes_gcm(self, plaintext: bytes, key: bytes, 
                       associated_data: Optional[bytes] = None) -> Tuple[bytes, bytes, bytes]:
        """
        Encrypt data using AES-256-GCM.
        
        Args:
            plaintext: Data to encrypt
            key: 32-byte encryption key
            associated_data: Optional associated data for authentication
            
        Returns:
            Tuple[bytes, bytes, bytes]: (ciphertext, nonce, tag)
        """
        if len(key) != self.AES_GCM_KEY_SIZE:
            raise ValueError(f"Key must be {self.AES_GCM_KEY_SIZE} bytes")
        
        nonce = secrets.token_bytes(self.AES_GCM_NONCE_SIZE)
        # Nonce collision detection
        nonce_hex = nonce.hex()
        if nonce_hex in self._used_nonces:
            logger.warning("SECURITY: Nonce collision detected! Regenerating.")
            nonce = secrets.token_bytes(self.AES_GCM_NONCE_SIZE)
            nonce_hex = nonce.hex()
        self._used_nonces.add(nonce_hex)

        cipher = AESGCM(key)

        try:
            ciphertext = cipher.encrypt(nonce, plaintext, associated_data)
            # GCM returns ciphertext + tag concatenated
            # Last 16 bytes are the tag
            actual_ciphertext = ciphertext[:-self.TAG_SIZE]
            tag = ciphertext[-self.TAG_SIZE:]
            
            return actual_ciphertext, nonce, tag
        except Exception as e:
            logger.error(f"AES-GCM encryption failed: {e}")
            raise
    
    def decrypt_aes_gcm(self, ciphertext: bytes, key: bytes, nonce: bytes, 
                       tag: bytes, associated_data: Optional[bytes] = None) -> bytes:
        """
        Decrypt data using AES-256-GCM.
        
        Args:
            ciphertext: Data to decrypt
            key: 32-byte decryption key
            nonce: Nonce used during encryption
            tag: Authentication tag
            associated_data: Optional associated data used during encryption
            
        Returns:
            bytes: Decrypted plaintext
            
        Raises:
            InvalidTag: If authentication fails
        """
        if len(key) != self.AES_GCM_KEY_SIZE:
            raise ValueError(f"Key must be {self.AES_GCM_KEY_SIZE} bytes")
        
        cipher = AESGCM(key)
        
        try:
            # Reconstruct the data as ciphertext + tag for decryption
            plaintext = cipher.decrypt(nonce, ciphertext + tag, associated_data)
            return plaintext
        except Exception as e:
            logger.error(f"AES-GCM decryption failed: {e}")
            raise
    
    def encrypt_chacha20(self, plaintext: bytes, key: bytes, 
                        associated_data: Optional[bytes] = None) -> Tuple[bytes, bytes, bytes]:
        """
        Encrypt data using XChaCha20-Poly1305.
        
        Args:
            plaintext: Data to encrypt
            key: 32-byte encryption key
            associated_data: Optional associated data for authentication
            
        Returns:
            Tuple[bytes, bytes, bytes]: (ciphertext, nonce, tag)
        """
        if len(key) != self.CHACHA20_KEY_SIZE:
            raise ValueError(f"Key must be {self.CHACHA20_KEY_SIZE} bytes")
        
        nonce = secrets.token_bytes(self.CHACHA20_NONCE_SIZE)
        cipher = ChaCha20Poly1305(key)
        
        try:
            ciphertext = cipher.encrypt(nonce, plaintext, associated_data)
            # ChaCha20Poly1305 returns ciphertext + tag concatenated
            actual_ciphertext = ciphertext[:-self.TAG_SIZE]
            tag = ciphertext[-self.TAG_SIZE:]
            
            return actual_ciphertext, nonce, tag
        except Exception as e:
            logger.error(f"ChaCha20-Poly1305 encryption failed: {e}")
            raise
    
    def decrypt_chacha20(self, ciphertext: bytes, key: bytes, nonce: bytes, 
                        tag: bytes, associated_data: Optional[bytes] = None) -> bytes:
        """
        Decrypt data using XChaCha20-Poly1305.
        
        Args:
            ciphertext: Data to decrypt
            key: 32-byte decryption key
            nonce: Nonce used during encryption
            tag: Authentication tag
            associated_data: Optional associated data used during encryption
            
        Returns:
            bytes: Decrypted plaintext
            
        Raises:
            InvalidTag: If authentication fails
        """
        if len(key) != self.CHACHA20_KEY_SIZE:
            raise ValueError(f"Key must be {self.CHACHA20_KEY_SIZE} bytes")
        
        cipher = ChaCha20Poly1305(key)
        
        try:
            plaintext = cipher.decrypt(nonce, ciphertext + tag, associated_data)
            return plaintext
        except Exception as e:
            logger.error(f"ChaCha20-Poly1305 decryption failed: {e}")
            raise
    
    def encrypt(self, plaintext: bytes, key: bytes, 
               associated_data: Optional[bytes] = None) -> Tuple[bytes, bytes, bytes]:
        """
        Encrypt using the configured cipher type.
        
        Args:
            plaintext: Data to encrypt
            key: Encryption key
            associated_data: Optional associated data
            
        Returns:
            Tuple[bytes, bytes, bytes]: (ciphertext, nonce, tag)
        """
        if self.cipher_type == "aes-256-gcm":
            return self.encrypt_aes_gcm(plaintext, key, associated_data)
        else:
            return self.encrypt_chacha20(plaintext, key, associated_data)
    
    def decrypt(self, ciphertext: bytes, key: bytes, nonce: bytes, 
               tag: bytes, associated_data: Optional[bytes] = None) -> bytes:
        """
        Decrypt using the configured cipher type.
        
        Args:
            ciphertext: Data to decrypt
            key: Decryption key
            nonce: Nonce from encryption
            tag: Authentication tag from encryption
            associated_data: Optional associated data
            
        Returns:
            bytes: Decrypted plaintext
        """
        if self.cipher_type == "aes-256-gcm":
            return self.decrypt_aes_gcm(ciphertext, key, nonce, tag, associated_data)
        else:
            return self.decrypt_chacha20(ciphertext, key, nonce, tag, associated_data)
