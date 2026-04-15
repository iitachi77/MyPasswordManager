"""
Secure Vault - Zero-Knowledge Password Manager
Military-grade encryption with Argon2id KDF and AES-256-GCM
"""

__version__ = "2.0.0"
__author__ = "Security Team"

from secure_vault.core.vault import (
    SecureVault, setup_logging,
    VaultException, InvalidCredentialsError, VaultNotUnlockedError, ValidationError,
    SessionManager, AuditLog
)
from secure_vault.crypto.kdf import MasterKeyDerivation
from secure_vault.crypto.encryption import EncryptionManager
from secure_vault.utils.memory_safety import initialize_memory_safety

__all__ = [
    "SecureVault",
    "setup_logging",
    "MasterKeyDerivation",
    "EncryptionManager",
    "initialize_memory_safety",
    "VaultException",
    "InvalidCredentialsError",
    "VaultNotUnlockedError",
    "ValidationError",
    "SessionManager",
    "AuditLog",
]
