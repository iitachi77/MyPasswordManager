"""
Key management module implementing decoupled architecture.
Master Password -> Master Key -> Vault Key -> Password Entries
"""

import secrets
import json
from typing import Dict, Optional, Tuple
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import logging

logger = logging.getLogger(__name__)


class KeyManager:
    """
    Manages the key hierarchy with decoupled architecture.
    Changes Master Password without re-encrypting entire database.
    """
    
    # Key sizes
    VAULT_KEY_SIZE = 32  # 256 bits
    MASTER_KEY_SIZE = 32  # 256 bits
    
    def __init__(self):
        """Initialize the key manager."""
        self.vault_key: Optional[bytes] = None
        self.master_key: Optional[bytes] = None
        self.metadata: Dict = {}
    
    def generate_vault_key(self) -> bytes:
        """
        Generate a random Vault Key for encrypting password entries.
        
        Returns:
            bytes: 32-byte random Vault Key
        """
        self.vault_key = secrets.token_bytes(self.VAULT_KEY_SIZE)
        return self.vault_key
    
    def set_master_key(self, master_key: bytes) -> None:
        """
        Set the Master Key derived from the master password.
        
        Args:
            master_key: 32-byte master key from KDF
        """
        if len(master_key) != self.MASTER_KEY_SIZE:
            raise ValueError(f"Master key must be {self.MASTER_KEY_SIZE} bytes")
        
        self.master_key = master_key
    
    def set_vault_key_direct(self, vault_key: bytes) -> None:
        """
        Set the Vault Key directly (used during recovery).
        
        Args:
            vault_key: 32-byte vault key
        """
        if len(vault_key) != self.VAULT_KEY_SIZE:
            raise ValueError(f"Vault key must be {self.VAULT_KEY_SIZE} bytes")
        
        self.vault_key = vault_key
    
    def encrypt_vault_key(self, encryption_manager) -> Tuple[bytes, bytes, bytes]:
        """
        Encrypt the Vault Key with the Master Key.
        
        Args:
            encryption_manager: EncryptionManager instance
            
        Returns:
            Tuple[bytes, bytes, bytes]: (encrypted_vault_key, nonce, tag)
        """
        if self.vault_key is None:
            raise ValueError("Vault key not generated")
        
        if self.master_key is None:
            raise ValueError("Master key not set")
        
        # Use vault key metadata as associated data
        associated_data = json.dumps({
            "key_type": "vault_key",
            "version": 1
        }).encode()
        
        return encryption_manager.encrypt(self.vault_key, self.master_key, associated_data)
    
    def decrypt_vault_key(self, encrypted_vault_key: bytes, nonce: bytes, 
                         tag: bytes, encryption_manager) -> bytes:
        """
        Decrypt the Vault Key using the Master Key.
        
        Args:
            encrypted_vault_key: Encrypted vault key
            nonce: Nonce from encryption
            tag: Authentication tag
            encryption_manager: EncryptionManager instance
            
        Returns:
            bytes: Decrypted Vault Key
        """
        if self.master_key is None:
            raise ValueError("Master key not set")
        
        associated_data = json.dumps({
            "key_type": "vault_key",
            "version": 1
        }).encode()
        
        self.vault_key = encryption_manager.decrypt(
            encrypted_vault_key, self.master_key, nonce, tag, associated_data
        )
        return self.vault_key
    
    def get_vault_key(self) -> Optional[bytes]:
        """
        Get the current Vault Key.
        
        Returns:
            bytes: Vault Key or None if not loaded
        """
        return self.vault_key
    
    def re_encrypt_vault_key(self, new_master_key: bytes, 
                            encrypted_vault_key: bytes, nonce: bytes, 
                            tag: bytes, encryption_manager) -> Tuple[bytes, bytes, bytes]:
        """
        Re-encrypt the Vault Key with a new Master Key.
        Allows Master Password changes without re-encrypting entire database.
        
        Args:
            new_master_key: New Master Key from new password
            encrypted_vault_key: Currently encrypted Vault Key
            nonce: Current nonce
            tag: Current tag
            encryption_manager: EncryptionManager instance
            
        Returns:
            Tuple[bytes, bytes, bytes]: (new_encrypted_vault_key, new_nonce, new_tag)
        """
        # Decrypt with old key
        associated_data = json.dumps({
            "key_type": "vault_key",
            "version": 1
        }).encode()
        
        vault_key = encryption_manager.decrypt(
            encrypted_vault_key, self.master_key, nonce, tag, associated_data
        )
        
        # Encrypt with new key
        temp_key = self.master_key
        self.master_key = new_master_key
        new_encrypted, new_nonce, new_tag = self.encrypt_vault_key(encryption_manager)
        self.master_key = temp_key
        
        return new_encrypted, new_nonce, new_tag
    
    def generate_fido2_keypair(self) -> Dict:
        """
        Generate an RSA keypair for FIDO2 hardware token backup.
        
        Returns:
            Dict: Contains public_key_pem and private_key_pem
        """
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
        )
        
        public_key = private_key.public_key()
        
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        return {
            "public_key_pem": public_pem.decode(),
            "private_key_pem": private_pem.decode()
        }
    
    def clear_keys(self) -> None:
        """Securely clear sensitive keys from memory."""
        self.vault_key = None
        self.master_key = None
        import gc
        gc.collect()
