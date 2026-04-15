"""
Key Derivation Function (KDF) module implementing Argon2id.
Ensures that master passwords are never stored directly.
Includes application-wide pepper for defense-in-depth.
"""

import os
import hashlib
import secrets
from pathlib import Path
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from typing import Tuple
import logging

logger = logging.getLogger(__name__)


def _load_or_create_pepper(vault_dir: str = "~/.secure_vault") -> str:
    """
    Load or create a deployment-specific pepper.
    The pepper is stored in a separate file with restrictive permissions.
    """
    pepper_dir = Path(vault_dir).expanduser()
    pepper_dir.mkdir(exist_ok=True, parents=True)
    pepper_file = pepper_dir / ".pepper"

    if pepper_file.exists():
        try:
            return pepper_file.read_text(encoding="utf-8").strip()
        except Exception:
            pass

    # Generate a new random pepper
    pepper = secrets.token_hex(32)
    try:
        pepper_file.write_text(pepper, encoding="utf-8")
        try:
            os.chmod(pepper_file, 0o600)
        except OSError:
            pass
    except Exception as e:
        logger.warning(f"Could not persist pepper: {e}")
    return pepper


class MasterKeyDerivation:
    """
    Derives a cryptographic master key from a master password using Argon2id.
    Memory-hard KDF prevents brute-force attacks.
    Includes application-wide pepper for defense-in-depth.
    """

    def __init__(self, vault_dir: str = "~/.secure_vault"):
        """Initialize the Argon2id hasher with enterprise-grade security parameters."""
        self.hasher = PasswordHasher(
            time_cost=4,           # 4 iterations for maximum security
            memory_cost=131072,    # 128 MB - enterprise grade
            parallelism=4,         # 4 parallel threads
            hash_len=32,           # 32 bytes for AES-256
            salt_len=16            # 16 bytes salt
        )
        self._pepper = _load_or_create_pepper(vault_dir)

    def _peppered(self, password: str) -> str:
        """Apply pepper to a password using HMAC-like construction."""
        return hashlib.sha256((password + self._pepper).encode("utf-8")).hexdigest()

    def generate_salt(self) -> bytes:
        """
        Generate a cryptographic salt for use with Argon2id.
        Uses secrets module for cryptographically secure randomness.

        Returns:
            bytes: 16-byte cryptographic salt
        """
        return secrets.token_bytes(16)

    def derive_key(self, master_password: str, salt: bytes) -> bytes:
        """
        Derive a 32-byte master key from the master password.

        Args:
            master_password: User's master password
            salt: Cryptographic salt

        Returns:
            bytes: 32-byte master key suitable for AES-256

        Raises:
            ValueError: If password is too short or invalid
        """
        if not master_password or len(master_password) < 8:
            raise ValueError("Master password must be at least 8 characters")

        try:
            peppered = self._peppered(master_password)
            hash_result = self.hasher.hash(peppered, salt=salt)
            # Extract the raw hash from the Argon2 encoded string
            # Format: $argon2id$v=19$m=...,t=...,p=...$<salt_b64>$<hash_b64>
            import base64
            raw_hash_b64 = hash_result.split("$")[-1]
            # Argon2 uses non-padded base64; add padding
            raw_hash_b64 += "=" * (-len(raw_hash_b64) % 4)
            key = base64.b64decode(raw_hash_b64)[:32]
            return key
        except Exception as e:
            logger.error(f"Key derivation failed: {e}")
            raise

    def verify_password(self, master_password: str, stored_hash: str) -> bool:
        """
        Verify that a master password matches the stored Argon2id hash.

        Args:
            master_password: User-provided password
            stored_hash: Stored Argon2id hash

        Returns:
            bool: True if password matches, False otherwise
        """
        try:
            peppered = self._peppered(master_password)
            self.hasher.verify(stored_hash, peppered)
            return True
        except VerifyMismatchError:
            return False
        except Exception as e:
            logger.error(f"Password verification failed: {e}")
            return False

    def create_hash(self, master_password: str) -> str:
        """
        Create an Argon2id hash of the peppered master password for storage.

        Args:
            master_password: User's master password

        Returns:
            str: Argon2id hash string
        """
        if not master_password or len(master_password) < 8:
            raise ValueError("Master password must be at least 8 characters")

        peppered = self._peppered(master_password)
        return self.hasher.hash(peppered)


# Utility functions for secure password handling
def secure_wipe_password(password: str) -> None:
    """
    Attempt to securely wipe a password from memory.
    Note: Python doesn't have guaranteed memory clearing, but we use gc to help.

    Args:
        password: Password string to wipe
    """
    import gc
    password_length = len(password) if isinstance(password, str) else len(password.encode())
    del password
    gc.collect()


def constant_time_compare(a: bytes, b: bytes) -> bool:
    """
    Compare two byte strings in constant time to prevent timing attacks.

    Args:
        a: First byte string
        b: Second byte string

    Returns:
        bool: True if equal, False otherwise
    """
    if len(a) != len(b):
        return False

    result = 0
    for x, y in zip(a, b):
        result |= x ^ y

    return result == 0
