"""
Recovery mechanisms including Emergency Recovery Kit, Shamir's Secret Sharing, and hardware-backed recovery.
"""

import secrets
import json
import qrcode
import io
from typing import List, Tuple, Optional, Dict
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


# ══════════════════════════════════════════════════════════════
#  GF(256) arithmetic for proper Shamir's Secret Sharing
# ══════════════════════════════════════════════════════════════

# Irreducible polynomial x^8 + x^4 + x^3 + x + 1  (AES field)
_GF256_POLY = 0x11B
_GF256_GEN = 3  # Generator with order 255 for this polynomial

# Precompute log/exp tables for GF(256)
_EXP = [0] * 512
_LOG = [0] * 256

def _init_gf256():
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        # Multiply by generator (3) instead of 2
        x = ((x << 1) ^ x)  # x * 3 = x * 2 + x = (x<<1) ^ x
        if x & 0x100:
            x ^= _GF256_POLY
        x &= 0xFF
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]

_init_gf256()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("Cannot invert 0 in GF(256)")
    return _EXP[255 - _LOG[a]]


def _eval_poly(coeffs: List[int], x: int) -> int:
    """Evaluate polynomial at x in GF(256). coeffs[0] is the secret."""
    result = 0
    for coeff in reversed(coeffs):
        result = _gf_mul(result, x) ^ coeff
    return result


def _lagrange_interpolate(shares: List[Tuple[int, int]]) -> int:
    """Recover secret (f(0)) from shares using Lagrange interpolation in GF(256)."""
    secret = 0
    for i, (xi, yi) in enumerate(shares):
        num = 1
        den = 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                num = _gf_mul(num, xj)           # xj (since we evaluate at 0)
                den = _gf_mul(den, xi ^ xj)       # xi - xj  (subtraction = XOR in GF(256))
        lagrange = _gf_mul(num, _gf_inv(den))
        secret ^= _gf_mul(yi, lagrange)
    return secret


def shamir_split(secret: bytes, n: int, k: int) -> List[str]:
    """
    Split a secret into n shares using Shamir's Secret Sharing over GF(256).
    Any k shares can reconstruct the secret. Uses unique x-coordinates 1..n.

    Args:
        secret: Secret bytes to split
        n: Total number of shares (max 255)
        k: Minimum shares needed to reconstruct (threshold)

    Returns:
        List of share strings in format "Share-<index>-<hex_data>"
    """
    if k > n or k < 2:
        raise ValueError("k must be between 2 and n")
    if n > 255:
        raise ValueError("Maximum 255 shares supported")

    # For each byte of the secret, create a random polynomial of degree k-1
    # with the secret byte as the constant term, then evaluate at x=1..n
    share_bytes = [bytearray() for _ in range(n)]

    for byte_val in secret:
        # coeffs[0] = secret byte, coeffs[1..k-1] = random
        coeffs = [byte_val] + [secrets.randbelow(256) for _ in range(k - 1)]
        for i in range(n):
            x = i + 1  # x-coordinates: 1, 2, ..., n
            share_bytes[i].append(_eval_poly(coeffs, x))

    shares = []
    for i in range(n):
        x_coord = i + 1
        share_hex = bytes(share_bytes[i]).hex()
        shares.append(f"Share-{x_coord}-{share_hex}")

    return shares


def shamir_combine(shares: List[str], k: int) -> bytes:
    """
    Combine any k Shamir shares to recover the original secret.

    Args:
        shares: List of share strings
        k: Minimum shares needed

    Returns:
        Recovered secret bytes
    """
    if len(shares) < k:
        raise ValueError(f"Need at least {k} shares, got {len(shares)}")

    # Parse shares: extract x-coordinate and data bytes
    parsed = []
    for share in shares[:k]:
        parts = share.split("-")
        if len(parts) < 3:
            raise ValueError(f"Invalid share format: {share}")
        x = int(parts[1])
        data = bytes.fromhex(parts[2])
        parsed.append((x, data))

    # All shares must have the same length
    length = len(parsed[0][1])
    if not all(len(d) == length for _, d in parsed):
        raise ValueError("Share length mismatch")

    # Reconstruct each byte of the secret via Lagrange interpolation
    secret = bytearray()
    for byte_idx in range(length):
        points = [(x, d[byte_idx]) for x, d in parsed]
        secret.append(_lagrange_interpolate(points))

    return bytes(secret)


class EmergencyRecoveryKit:
    """
    Generates and manages emergency recovery codes.
    256-bit recovery keys that can decrypt the Vault Key if master password is forgotten.
    """
    
    RECOVERY_KEY_SIZE = 32  # 256 bits
    
    def __init__(self):
        """Initialize the recovery kit manager."""
        self.recovery_key: Optional[bytes] = None
        self.recovery_code: Optional[str] = None
        self.created_at: Optional[str] = None
    
    def generate_recovery_key(self) -> Tuple[bytes, str]:
        """
        Generate a high-entropy 256-bit recovery key and human-readable code.
        
        Returns:
            Tuple[bytes, str]: (recovery_key_bytes, readable_recovery_code)
        """
        self.recovery_key = secrets.token_bytes(self.RECOVERY_KEY_SIZE)
        self.created_at = datetime.now().isoformat()
        
        # Create a readable code format: 8 groups of 8 characters
        hex_code = self.recovery_key.hex().upper()
        readable_code = '-'.join([hex_code[i:i+8] for i in range(0, len(hex_code), 8)])
        
        self.recovery_code = readable_code
        return self.recovery_key, readable_code
    
    def generate_qr_code(self, data: str) -> io.BytesIO:
        """
        Generate a QR code for the recovery code.
        Can be printed or saved for offline storage.
        
        Args:
            data: Recovery code or key data
            
        Returns:
            io.BytesIO: QR code image bytes
        """
        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_H,
            box_size=10,
            border=4,
        )
        qr.add_data(data)
        qr.make(fit=True)
        
        img = qr.make_image(fill_color="black", back_color="white")
        img_bytes = io.BytesIO()
        img.save(img_bytes, format='PNG')
        img_bytes.seek(0)
        
        return img_bytes
    
    def export_recovery_kit(self, filename: str) -> str:
        """
        Export the recovery kit as a JSON file with metadata.
        Designed to be saved offline (USB, printed, or encrypted cloud backup).
        
        Args:
            filename: Output filename
            
        Returns:
            str: Path to exported file
        """
        if self.recovery_key is None:
            raise ValueError("Recovery key not generated")
        
        kit_data = {
            "version": "1.0",
            "type": "emergency_recovery_kit",
            "created_at": self.created_at,
            "recovery_code": self.recovery_code,
            "recovery_key_hex": self.recovery_key.hex(),
            "instructions": [
                "Store this file in a SECURE OFFLINE location",
                "USB drive, printed document, or encrypted cloud storage",
                "If you forget your master password, use this code to recover access"
            ],
            "security_warnings": [
                "NEVER email, text, or share this recovery code",
                "NEVER store this file on the same machine as the vault",
                "Consider splitting the code among trusted individuals",
                "Print and store in a safe, separate from other credentials",
                "Test recovery periodically to ensure the code works",
                "Delete this file from digital storage after printing"
            ]
        }

        with open(filename, 'w') as f:
            json.dump(kit_data, f, indent=2)
        try:
            import os
            os.chmod(filename, 0o600)
        except OSError:
            pass

        logger.info(f"Recovery kit exported to {filename}")
        return filename
    
    def recover_from_code(self, recovery_code: str) -> bytes:
        """
        Recover the recovery key from the readable recovery code.
        
        Args:
            recovery_code: Recovery code in format XXXXXXXX-XXXXXXXX-...
            
        Returns:
            bytes: Recovered recovery key
            
        Raises:
            ValueError: If recovery code format is invalid
        """
        # Remove hyphens and validate
        cleaned_code = recovery_code.replace('-', '').strip()
        
        if len(cleaned_code) != 64:  # 256 bits = 64 hex chars
            raise ValueError("Invalid recovery code length")
        
        try:
            recovery_key = bytes.fromhex(cleaned_code)
            self.recovery_key = recovery_key
            return recovery_key
        except ValueError as e:
            logger.error(f"Invalid recovery code format: {e}")
            raise


class ShamirSecretSharing:
    """
    Implements Shamir's Secret Sharing (SSS) for distributed recovery.
    Split secrets into n shares, requiring k shares to reconstruct.
    """
    
    def __init__(self, total_shares: int = 3, threshold_shares: int = 2):
        """
        Initialize SSS with parameters.
        
        Args:
            total_shares: Total number of shares to generate (n)
            threshold_shares: Number of shares needed to recover (k)
        """
        if threshold_shares > total_shares:
            raise ValueError("Threshold cannot exceed total shares")
        
        if threshold_shares < 2:
            raise ValueError("Threshold must be at least 2")
        
        self.total_shares = total_shares
        self.threshold_shares = threshold_shares
        self.shares: List[str] = []
    
    def split_secret(self, secret: bytes) -> List[str]:
        """
        Split a secret into n shares using Shamir's Secret Sharing over GF(256).
        Any k shares can reconstruct the secret.

        Args:
            secret: Secret data to split (typically Vault Key)

        Returns:
            List[str]: List of shares (n shares total)
        """
        self.shares = shamir_split(secret, self.total_shares, self.threshold_shares)
        return self.shares

    def combine_shares(self, shares: List[str]) -> bytes:
        """
        Combine any k shares to recover the original secret.

        Args:
            shares: List of shares (at least threshold_shares)

        Returns:
            bytes: Recovered secret

        Raises:
            ValueError: If not enough shares or invalid shares
        """
        if len(shares) < self.threshold_shares:
            raise ValueError(
                f"Need at least {self.threshold_shares} shares, got {len(shares)}"
            )

        try:
            return shamir_combine(shares, self.threshold_shares)
        except Exception as e:
            logger.error(f"Failed to combine shares: {e}")
            raise ValueError(f"Invalid shares: {e}")
    
    def create_share_metadata(self, share: str, index: int) -> Dict:
        """
        Create metadata for a share with location info.
        
        Args:
            share: The share data
            index: Share index (1-based for user display)
            
        Returns:
            Dict: Share metadata including location info
        """
        locations = [
            "Local machine (encrypted)",
            "Secure cloud backup (Wasabi S3 or similar)",
            "Physical USB drive (air-gapped)"
        ]
        
        return {
            "share_index": index,
            "total_shares": self.total_shares,
            "threshold": self.threshold_shares,
            "recommended_location": locations[min(index - 1, len(locations) - 1)],
            "share_data": share,
            "created_at": datetime.now().isoformat()
        }


class HardwareBackedRecovery:
    """
    Hardware-backed recovery using FIDO2 hardware tokens (YubiKey, etc.).
    Encrypts Vault Key with hardware public key for secure recovery.
    """
    
    def __init__(self):
        """Initialize hardware-backed recovery module."""
        self.hardware_backup_enabled = False
        self.hardware_public_key: Optional[str] = None
        self.encrypted_vault_key_for_hw: Optional[bytes] = None
    
    def enable_hardware_backup(self, public_key_pem: str) -> None:
        """
        Enable hardware-backed recovery with a FIDO2 public key.
        
        Args:
            public_key_pem: FIDO2 hardware token public key in PEM format
        """
        self.hardware_public_key = public_key_pem
        self.hardware_backup_enabled = True
        logger.info("Hardware-backed recovery enabled")
    
    def backup_vault_key_with_hardware(self, vault_key: bytes, public_key_pem: str) -> bytes:
        """
        Encrypt Vault Key with hardware public key for recovery.
        Requires physical hardware token to decrypt.
        
        Args:
            vault_key: Vault key to backup
            public_key_pem: FIDO2 hardware public key
            
        Returns:
            bytes: Encrypted vault key for hardware recovery
        """
        from cryptography.hazmat.primitives import serialization, hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.backends import default_backend
        
        try:
            # Load public key
            public_key = serialization.load_pem_public_key(
                public_key_pem.encode(),
                backend=default_backend()
            )
            
            # Encrypt with RSA-OAEP (secure recovery encryption)
            encrypted = public_key.encrypt(
                vault_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=b"secure_vault_recovery"
                )
            )
            
            self.encrypted_vault_key_for_hw = encrypted
            return encrypted
        except Exception as e:
            logger.error(f"Hardware backup failed: {e}")
            raise
    
    def get_recovery_info(self) -> Dict:
        """
        Get information about hardware-backed recovery setup.
        
        Returns:
            Dict: Recovery information
        """
        return {
            "hardware_backup_enabled": self.hardware_backup_enabled,
            "hardware_type": "FIDO2 (YubiKey, Titan, etc.)",
            "recovery_method": "Physical hardware token required",
            "encrypted_backup_available": self.encrypted_vault_key_for_hw is not None
        }


# Recovery manager that coordinates all recovery mechanisms
class RecoveryManager:
    """
    Coordinates all recovery mechanisms for the vault.
    """
    
    def __init__(self):
        """Initialize recovery manager."""
        self.emergency_kit = EmergencyRecoveryKit()
        self.shamir_sss: Optional[ShamirSecretSharing] = None
        self.hardware_recovery = HardwareBackedRecovery()
    
    def setup_all_recovery_mechanisms(self, vault_key: bytes) -> Dict:
        """
        Set up all recovery mechanisms for the vault.
        
        Args:
            vault_key: The vault key to protect with recovery mechanisms
            
        Returns:
            Dict: Recovery setup information
        """
        # Generate emergency recovery key
        recovery_key, recovery_code = self.emergency_kit.generate_recovery_key()
        
        # Set up Shamir's Secret Sharing
        self.shamir_sss = ShamirSecretSharing(total_shares=3, threshold_shares=2)
        sss_shares = self.shamir_sss.split_secret(vault_key)
        
        return {
            "emergency_recovery_code": recovery_code,
            "emergency_recovery_instructions": [
                "Save this code in a secure location",
                "Required if master password is forgotten"
            ],
            "shamir_shares": sss_shares,
            "shamir_configuration": {
                "total_shares": 3,
                "threshold": 2,
                "locations": [
                    "Share 1: Local machine (encrypted)",
                    "Share 2: Secure cloud backup",
                    "Share 3: Physical USB drive"
                ]
            }
        }
