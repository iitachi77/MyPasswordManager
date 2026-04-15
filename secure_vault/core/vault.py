"""
Main secure vault application.
Coordinates all cryptographic and storage operations.
"""

import os
import json
import logging
import time
import socket
from pathlib import Path
from typing import Optional, Tuple, Dict, List
from datetime import datetime, timedelta

from secure_vault.crypto.kdf import MasterKeyDerivation, secure_wipe_password
from secure_vault.crypto.encryption import EncryptionManager
from secure_vault.crypto.key_management import KeyManager
from secure_vault.core.vault_storage import VaultStorage, PasswordEntry
from secure_vault.recovery.recovery import RecoveryManager, EmergencyRecoveryKit
from secure_vault.utils.memory_safety import MemorySafeContext, SecureClipboard, initialize_memory_safety
from secure_vault.utils.password_generator import PasswordGenerator
from secure_vault.backup.backup_manager import BackupManager
from secure_vault.email_sender import EmailConfig, CredentialEmailSender
from secure_vault.email_contacts import EmailContactManager

logger = logging.getLogger(__name__)


# ══════════════════════════════════════════════════════════════
#  CUSTOM EXCEPTION HIERARCHY (Issue #6)
# ══════════════════════════════════════════════════════════════

class VaultException(Exception):
    """Base exception for vault operations."""
    def __init__(self, message: str, log_message: str = None, error_code: str = None):
        self.message = message
        self.log_message = log_message or message
        self.error_code = error_code or "VAULT_ERROR"
        super().__init__(self.log_message)


class InvalidCredentialsError(VaultException):
    def __init__(self):
        super().__init__(
            "Invalid username or password",
            log_message="Authentication failed",
            error_code="AUTH_FAILED"
        )


class VaultNotUnlockedError(VaultException):
    def __init__(self):
        super().__init__(
            "Vault is locked. Please unlock first.",
            log_message="Operation attempted on locked vault",
            error_code="VAULT_LOCKED"
        )


class ValidationError(VaultException):
    def __init__(self, field: str, reason: str):
        super().__init__(
            f"Invalid {field}: {reason}",
            log_message=f"Validation failed for {field}",
            error_code="VALIDATION_ERROR"
        )


# ══════════════════════════════════════════════════════════════
#  SECURE FILE PERMISSIONS (Issue #3)
# ══════════════════════════════════════════════════════════════

def _create_secure_directory(path: Path) -> Path:
    """Create a directory with restricted permissions (rwx------)."""
    path.mkdir(exist_ok=True, parents=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass  # Best effort on Windows
    return path


def _save_json_securely(filepath, data):
    """Save JSON with restrictive file permissions (rw-------)."""
    with open(filepath, 'w') as f:
        json.dump(data, f, indent=2)
    try:
        os.chmod(filepath, 0o600)
    except OSError:
        pass  # Best effort on Windows


# ══════════════════════════════════════════════════════════════
#  SESSION MANAGER (Issue #4)
# ══════════════════════════════════════════════════════════════

class SessionManager:
    """Manages session timeout for vault auto-locking."""

    def __init__(self, timeout_seconds: int = 300):
        self.timeout = timeout_seconds
        self.last_activity = time.time()
        self.locked = False

    def check_activity(self) -> bool:
        """Return True if session has expired."""
        elapsed = time.time() - self.last_activity
        if elapsed > self.timeout and not self.locked:
            self.locked = True
            return True
        return False

    def reset_timer(self):
        """Reset on user activity."""
        self.last_activity = time.time()
        self.locked = False

    @property
    def seconds_remaining(self) -> int:
        elapsed = time.time() - self.last_activity
        return max(0, int(self.timeout - elapsed))


# ══════════════════════════════════════════════════════════════
#  AUDIT LOG (Issue #7)
# ══════════════════════════════════════════════════════════════

class AuditLog:
    """Comprehensive audit trail for all security-relevant operations."""

    def __init__(self, vault_dir):
        self.log_file = Path(vault_dir) / "audit.log"
        self.log_file.touch(exist_ok=True)
        try:
            os.chmod(self.log_file, 0o600)
        except OSError:
            pass

    def log_event(self, event_type: str, username: str, action: str,
                  details: dict = None, success: bool = True):
        """Log security-relevant event."""
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "event_type": event_type,
            "username": username,
            "action": action,
            "details": details or {},
            "success": success,
            "hostname": socket.gethostname()
        }
        try:
            with open(self.log_file, 'a', encoding='utf-8') as f:
                json.dump(log_entry, f)
                f.write('\n')
        except Exception as e:
            logger.warning(f"Could not write audit log: {e}")
        logger.info(f"[AUDIT] {event_type}: {username} - {action} - {'OK' if success else 'FAIL'}")

    def get_logs(self, days: int = 30) -> list:
        """Retrieve recent audit logs."""
        cutoff = datetime.now() - timedelta(days=days)
        logs = []
        try:
            with open(self.log_file, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                        if datetime.fromisoformat(entry["timestamp"]) > cutoff:
                            logs.append(entry)
                    except (json.JSONDecodeError, KeyError, ValueError):
                        pass
        except FileNotFoundError:
            pass
        return logs


# ══════════════════════════════════════════════════════════════
#  BRUTE-FORCE PROTECTION
# ══════════════════════════════════════════════════════════════

class BruteForceProtection:
    """
    Progressive lockout after failed login attempts.
    State is persisted to disk so restarting the app doesn't reset it.

    Schedule:  3 failures → 30s,  5 → 60s,  7 → 300s,  10+ → 900s
    Resets after a successful login.
    """

    LOCKOUT_TIERS = [
        (3,  30),    # after 3 failures: 30 second wait
        (5,  60),    # after 5: 1 minute
        (7,  300),   # after 7: 5 minutes
        (10, 900),   # after 10: 15 minutes
    ]

    def __init__(self, vault_dir):
        self._state_file = Path(vault_dir) / ".lockout_state.json"
        self._state = self._load()

    def _load(self) -> dict:
        try:
            if self._state_file.exists():
                with open(self._state_file, 'r') as f:
                    return json.load(f)
        except Exception:
            pass
        return {}

    def _save(self):
        try:
            with open(self._state_file, 'w') as f:
                json.dump(self._state, f)
            try:
                os.chmod(self._state_file, 0o600)
            except OSError:
                pass
        except Exception:
            pass

    def _user_state(self, username: str) -> dict:
        key = username.strip().lower()
        if key not in self._state:
            self._state[key] = {"failures": 0, "locked_until": 0}
        return self._state[key]

    def check_locked(self, username: str) -> tuple:
        """
        Check if a user is locked out.

        Returns:
            (is_locked: bool, seconds_remaining: int)
        """
        state = self._user_state(username)
        locked_until = state.get("locked_until", 0)
        now = time.time()
        if locked_until > now:
            return True, int(locked_until - now)
        return False, 0

    def record_failure(self, username: str):
        """Record a failed login attempt and apply lockout if needed."""
        state = self._user_state(username)
        state["failures"] = state.get("failures", 0) + 1
        failures = state["failures"]

        lockout_secs = 0
        for threshold, secs in self.LOCKOUT_TIERS:
            if failures >= threshold:
                lockout_secs = secs

        if lockout_secs > 0:
            state["locked_until"] = time.time() + lockout_secs
            logger.warning(f"Brute-force lockout: {username} locked for {lockout_secs}s "
                           f"after {failures} failures")

        self._save()
        return lockout_secs

    def record_success(self, username: str):
        """Reset failure counter on successful login."""
        key = username.strip().lower()
        self._state[key] = {"failures": 0, "locked_until": 0}
        self._save()

    def get_failure_count(self, username: str) -> int:
        return self._user_state(username).get("failures", 0)


# ══════════════════════════════════════════════════════════════
#  INPUT VALIDATION (Issue #5)
# ══════════════════════════════════════════════════════════════

def validate_entry_input(label: str, username: str, password: str,
                         url: str = "", notes: str = "", category: str = "Other"):
    """Validate password entry fields before saving."""
    if not label or not label.strip():
        raise ValidationError("label", "cannot be empty")
    if len(label) > 255:
        raise ValidationError("label", "must be 255 characters or less")
    if not username or not username.strip():
        raise ValidationError("username", "cannot be empty")
    if len(username) > 255:
        raise ValidationError("username", "must be 255 characters or less")
    if not password:
        raise ValidationError("password", "cannot be empty")
    if len(password) > 10000:
        raise ValidationError("password", "exceeds maximum length")
    if url and len(url) > 2048:
        raise ValidationError("url", "must be 2048 characters or less")
    if notes and len(notes) > 10000:
        raise ValidationError("notes", "must be 10000 characters or less")
    if len(category) > 50:
        raise ValidationError("category", "must be 50 characters or less")


class SecureVault:
    """
    Main secure vault application.
    Implements complete password management with security best practices.
    """

    def __init__(self, vault_dir: str = "~/.secure_vault", username: Optional[str] = None):
        """
        Initialize the secure vault.

        Args:
            vault_dir: Directory to store vault files
            username: Specific user vault to load (optional)
        """
        initialize_memory_safety()

        self.vault_dir = Path(vault_dir).expanduser()
        _create_secure_directory(self.vault_dir)

        # Per-user vault files (support multiple users)
        self.selected_username: Optional[str] = username
        self._update_vault_paths(username)

        # Initialize components — pass vault_dir so KDF can load/create pepper
        self.kdf = MasterKeyDerivation(vault_dir=str(self.vault_dir))
        self.encryption = EncryptionManager(cipher_type="aes-256-gcm")
        self.key_manager = KeyManager()
        self.vault_storage: Optional[VaultStorage] = None
        self.recovery_manager = RecoveryManager()
        self.clipboard = SecureClipboard(timeout_seconds=15)  # Reduced from 30s

        # New features
        self.password_generator = PasswordGenerator()
        self.backup_manager = BackupManager(str(self.vault_dir))
        self.email_contacts = EmailContactManager(str(self.vault_dir), username="default")
        self.current_username: Optional[str] = None

        # Email config
        self.email_config_file = self.vault_dir / "email_config.json"
        self.email_config = self._load_email_config()
        self.email_sender = CredentialEmailSender(self.email_config)

        # Session management (5-minute default)
        self.session = SessionManager(timeout_seconds=300)

        # Audit logging
        self.audit = AuditLog(self.vault_dir)

        # Brute-force protection
        self.brute_force = BruteForceProtection(self.vault_dir)

        # Session data
        self.is_unlocked = False
        self.master_key: Optional[bytes] = None

        logger.info(f"Vault initialized at {self.vault_dir}")

    def _update_vault_paths(self, username: Optional[str] = None) -> None:
        """Update vault file paths based on username.
        
        Args:
            username: Username to set paths for (if None, uses generic paths)
        """
        if username:
            clean_username = username.strip().lower()
            self.vault_file = self.vault_dir / f"vault_{clean_username}.json"
            self.entries_file = self.vault_dir / f"entries_{clean_username}.dat"
        else:
            # Fallback to generic names (for backward compatibility)
            self.vault_file = self.vault_dir / "vault.json"
            self.entries_file = self.vault_dir / "entries.dat"
    
    def list_available_vaults(self) -> List[str]:
        """List all available user vaults.
        
        Returns:
            List of usernames for available vaults
        """
        vaults = []
        # Look for vault_*.json files
        for vf in self.vault_dir.glob("vault_*.json"):
            # Extract username from vault_[username].json
            username = vf.stem.replace("vault_", "")
            vaults.append(username)
        # Also check for old-style vault.json (if it exists)
        if (self.vault_dir / "vault.json").exists():
            try:
                with open(self.vault_dir / "vault.json", 'r') as f:
                    data = json.load(f)
                    if "username" in data:
                        vaults.append(data["username"])
            except:
                pass
        return sorted(list(set(vaults)))
    
    def get_vault_username(self) -> Optional[str]:
        """Get the username of currently selected vault.
        
        Returns:
            Username of selected vault, or None
        """
        return self.selected_username

    def create_new_vault(self, username: str, master_password: str) -> Dict:
        """Create a new secure vault with username and password.
        
        Args:
            username: Username for vault access
            master_password: Master password for vault encryption (10+ chars, 1 upper, 1 special)
            
        Returns:
            Dict with vault creation status
        """
        with MemorySafeContext("create_vault"):
            if not username or len(username.strip()) < 3:
                raise ValueError("Username must be at least 3 characters")
            
            if len(master_password) < 10:
                raise ValueError("Master password must be at least 10 characters")
            
            is_valid, msg = self.validate_master_password(master_password)
            if not is_valid:
                raise ValueError(msg)
            
            # Set username and update vault paths for this user
            self.selected_username = username.strip()
            self._update_vault_paths(self.selected_username)

            salt = self.kdf.generate_salt()
            master_password_hash = self.kdf.create_hash(master_password)
            master_key = self.kdf.derive_key(master_password, salt)
            self.master_key = master_key

            vault_key = self.key_manager.generate_vault_key()
            self.key_manager.set_master_key(master_key)

            encrypted_vault_key, nonce, tag = self.key_manager.encrypt_vault_key(self.encryption)

            self.vault_storage = VaultStorage(str(self.vault_file))

            encrypted_vault_key_blob = {
                "ciphertext": encrypted_vault_key.hex(),
                "nonce": nonce.hex(),
                "tag": tag.hex()
            }

            self.vault_storage.create_vault(
                username, master_password_hash, salt, encrypted_vault_key_blob
            )

            recovery_info = self.recovery_manager.setup_all_recovery_mechanisms(vault_key)

            recovery_key = self.recovery_manager.emergency_kit.recovery_key
            encrypted_vault_key_with_recovery, nonce_recovery, tag_recovery = \
                self.encryption.encrypt_aes_gcm(vault_key, recovery_key)

            vault_metadata = self.vault_storage.metadata
            vault_metadata["encrypted_vault_key_for_recovery"] = {
                "ciphertext": encrypted_vault_key_with_recovery.hex(),
                "nonce": nonce_recovery.hex(),
                "tag": tag_recovery.hex()
            }

            _save_json_securely(self.vault_file, vault_metadata)

            kit_file = self.vault_dir / "emergency_recovery.json"
            self.recovery_manager.emergency_kit.export_recovery_kit(str(kit_file))
            try:
                os.chmod(kit_file, 0o600)
            except OSError:
                pass

            # Initialize email contacts for this user (user-specific isolation)
            self.current_username = username.strip()
            self.email_contacts = EmailContactManager(str(self.vault_dir), username=self.current_username)

            # Create empty encrypted entries file for this vault
            vault_key = self.key_manager.get_vault_key()
            entries_blob = self.vault_storage.to_encrypted_blob(self.encryption, vault_key)
            _save_json_securely(self.entries_file, entries_blob)

            self.is_unlocked = True
            self.session.reset_timer()
            self.audit.log_event("VAULT_CREATE", username, "create_vault", success=True)

            return {
                "status": "success",
                "vault_created": True,
                "vault_path": str(self.vault_file),
                "emergency_recovery_code": recovery_info["emergency_recovery_code"],
                "shamir_shares": recovery_info["shamir_shares"],
                "important": "Store emergency recovery code and Shamir shares in secure locations!"
            }

    def unlock_vault(self, username: str, master_password: str) -> bool:
        """Unlock the vault with username and master password.
        
        Args:
            username: Username for vault access
            master_password: Master password for vault decryption
            
        Returns:
            bool: True if vault unlocked successfully
        """
        with MemorySafeContext("unlock_vault"):
            try:
                if not username or not master_password:
                    logger.warning("Username and password required")
                    return False

                # Check brute-force lockout BEFORE any crypto work
                is_locked, wait_secs = self.brute_force.check_locked(username)
                if is_locked:
                    logger.warning(f"User {username} is locked out for {wait_secs}s")
                    raise VaultException(
                        f"Too many failed attempts. Try again in {wait_secs} seconds.",
                        log_message=f"Brute-force lockout active for {username}",
                        error_code="LOCKOUT"
                    )

                # Set username and update vault paths for this user
                self.selected_username = username.strip()
                self._update_vault_paths(self.selected_username)

                self.vault_storage = VaultStorage(str(self.vault_file))
                vault_metadata = self.vault_storage.load_vault()

                # Verify username matches
                stored_username = vault_metadata.get("username")
                if stored_username != username.strip():
                    logger.warning(f"Invalid username: expected {stored_username}, got {username}")
                    self.vault_storage.add_login_event("password", False)
                    self.brute_force.record_failure(username)
                    return False

                stored_hash = vault_metadata.get("master_password_hash")
                if not self.kdf.verify_password(master_password, stored_hash):
                    logger.warning("Invalid master password")
                    self.vault_storage.add_login_event("password", False)
                    lockout = self.brute_force.record_failure(username)
                    self.audit.log_event("LOGIN", username, "unlock_vault",
                                         details={"lockout_secs": lockout}, success=False)
                    return False

                salt = bytes.fromhex(vault_metadata.get("salt"))
                master_key = self.kdf.derive_key(master_password, salt)
                self.master_key = master_key

                encrypted_vault_blob = vault_metadata.get("encrypted_vault_key")
                encrypted_vault_key = bytes.fromhex(encrypted_vault_blob["ciphertext"])
                nonce = bytes.fromhex(encrypted_vault_blob["nonce"])
                tag = bytes.fromhex(encrypted_vault_blob["tag"])

                self.key_manager.set_master_key(master_key)
                vault_key = self.key_manager.decrypt_vault_key(
                    encrypted_vault_key, nonce, tag, self.encryption
                )

                if os.path.exists(self.entries_file):
                    with open(self.entries_file, 'r') as f:
                        entries_blob = json.load(f)
                    self.vault_storage.from_encrypted_blob(entries_blob, self.encryption, vault_key)

                # Initialize email contacts for this user (user-specific isolation)
                self.current_username = username.strip()
                self.email_contacts = EmailContactManager(str(self.vault_dir), username=self.current_username)

                self.is_unlocked = True
                self.session.reset_timer()
                self.brute_force.record_success(username)  # Reset lockout on success
                self.reload_email_config()  # Decrypt SMTP password now that vault is unlocked
                self.vault_storage.add_login_event("password", True)
                self.audit.log_event("LOGIN", username, "unlock_vault", success=True)
                logger.info("Vault unlocked successfully")
                return True

            except VaultException:
                raise  # Re-raise lockout and other vault exceptions to the caller
            except Exception as e:
                logger.error(f"Vault unlock failed: {e}")
                self.audit.log_event("LOGIN", username or "unknown", "unlock_vault",
                                     details={"error": str(type(e).__name__)}, success=False)
                return False

    def unlock_vault_with_recovery(self, recovery_code: str) -> bool:
        """Unlock the vault using emergency recovery code by scanning all available vaults."""
        with MemorySafeContext("unlock_with_recovery"):
            try:
                emergency_kit = EmergencyRecoveryKit()
                recovery_key = emergency_kit.recover_from_code(recovery_code)
                
                # Try all available vault files
                available_vaults = self.list_available_vaults()
                logger.info(f"Attempting recovery with {len(available_vaults)} available vaults")
                
                for username in available_vaults:
                    try:
                        # Set vault paths to this user's vault file
                        self._update_vault_paths(username)
                        
                        # Try to load this vault
                        self.vault_storage = VaultStorage(str(self.vault_file))
                        vault_metadata = self.vault_storage.load_vault()
                        
                        recovery_vault_blob = vault_metadata.get("encrypted_vault_key_for_recovery")
                        if not recovery_vault_blob:
                            logger.debug(f"Vault {username}: No recovery key found, skipping...")
                            continue
                        
                        encrypted_vault_key = bytes.fromhex(recovery_vault_blob["ciphertext"])
                        nonce = bytes.fromhex(recovery_vault_blob["nonce"])
                        tag = bytes.fromhex(recovery_vault_blob["tag"])
                        
                        # Try to decrypt with this recovery key
                        vault_key = self.encryption.decrypt_aes_gcm(
                            encrypted_vault_key, recovery_key, nonce, tag
                        )
                        
                        # Success! This is the correct vault
                        logger.info(f"Recovery code matched vault for user: {username}")
                        self.key_manager.set_vault_key_direct(vault_key)
                        
                        if os.path.exists(self.entries_file):
                            with open(self.entries_file, 'r') as f:
                                entries_blob = json.load(f)
                            self.vault_storage.from_encrypted_blob(entries_blob, self.encryption, vault_key)
                        
                        # Initialize email contacts with recovered username
                        self.selected_username = username
                        self.current_username = username.strip()
                        self.email_contacts = EmailContactManager(str(self.vault_dir), username=self.current_username)
                        
                        self.is_unlocked = True
                        self.reload_email_config()
                        self.vault_storage.add_login_event("recovery_code", True)
                        logger.info("Vault unlocked successfully with recovery code")
                        return True
                        
                    except Exception as e:
                        logger.debug(f"Recovery failed for vault {username}: {e}")
                        continue
                
                # No vault matched the recovery code
                logger.error("Recovery code did not match any available vault")
                return False
                
            except Exception as e:
                logger.error(f"Vault recovery unlock failed: {e}")
                return False

    def force_reset_master_password(self, new_password: str) -> bool:
        """
        Reset the master password when unlocked via recovery code
        (where the old password is unknown).
        """
        if not self.is_unlocked or self.vault_storage is None:
            logger.error("Vault not unlocked")
            return False

        with MemorySafeContext("force_reset_master_password"):
            try:
                new_salt = self.kdf.generate_salt()
                new_master_key = self.kdf.derive_key(new_password, new_salt)
                new_hash = self.kdf.create_hash(new_password)

                vault_key = self.key_manager.get_vault_key()
                if not vault_key:
                    return False

                # Use key_manager to encrypt with proper associated data
                # (must match what decrypt_vault_key expects on next login)
                self.key_manager.set_master_key(new_master_key)
                new_encrypted_vault_key, new_nonce, new_tag = \
                    self.key_manager.encrypt_vault_key(self.encryption)

                vault_metadata = self.vault_storage.metadata
                vault_metadata["master_password_hash"] = new_hash
                vault_metadata["salt"] = new_salt.hex()
                vault_metadata["encrypted_vault_key"] = {
                    "ciphertext": new_encrypted_vault_key.hex(),
                    "nonce": new_nonce.hex(),
                    "tag": new_tag.hex()
                }

                self.vault_storage._save_vault(vault_metadata)
                self.master_key = new_master_key

                logger.info("Master password forcefully reset via recovery")
                return True
            except Exception as e:
                logger.error(f"Failed to reset master password: {e}")
                return False

    def lock_vault(self) -> None:
        """Lock the vault and clear sensitive data."""
        username = self.current_username or "unknown"
        self.is_unlocked = False
        self.key_manager.clear_keys()
        self.master_key = None
        self.session.locked = True
        self.clipboard.clear_clipboard()
        self.audit.log_event("LOCK", username, "lock_vault")
        logger.info("Vault locked")

    def save_vault(self) -> bool:
        """Save vault entries to encrypted storage."""
        if not self.is_unlocked or self.vault_storage is None:
            logger.error("Vault not unlocked")
            return False

        try:
            vault_key = self.key_manager.get_vault_key()
            if vault_key is None:
                logger.error("Vault key not available")
                return False

            entries_blob = self.vault_storage.to_encrypted_blob(self.encryption, vault_key)

            _save_json_securely(self.entries_file, entries_blob)

            logger.info("Vault saved successfully")
            return True
        except Exception as e:
            logger.error(f"Vault save failed: {e}")
            return False

    def add_password(self, label: str, username: str, password: str,
                    url: Optional[str] = None, notes: Optional[str] = None,
                    category: str = "Other",
                    custom_attributes: Optional[Dict] = None) -> Optional[str]:
        """Add a new password entry."""
        if not self.is_unlocked or self.vault_storage is None:
            logger.error("Vault not unlocked")
            return None

        try:
            validate_entry_input(label, username, password, url or "", notes or "", category)
            entry = PasswordEntry(label, username, password, url, notes, category,
                                  custom_attributes=custom_attributes or {})
            self.vault_storage.add_entry(entry)
            self.save_vault()
            self.session.reset_timer()
            self.audit.log_event("ENTRY_ADD", self.current_username or "unknown",
                                 "add_password", {"label": label})
            logger.info(f"Added password entry: {label}")
            return entry.id
        except ValidationError:
            raise
        except Exception as e:
            logger.error(f"Failed to add password: {e}")
            return None

    def get_password(self, entry_id: str, copy_to_clipboard: bool = True) -> Optional[str]:
        """Retrieve a password entry."""
        if not self.is_unlocked or self.vault_storage is None:
            logger.error("Vault not unlocked")
            return None

        try:
            entry = self.vault_storage.get_entry(entry_id)
            if entry is None:
                logger.warning(f"Entry {entry_id} not found")
                return None

            password = entry.password

            if copy_to_clipboard:
                self.clipboard.copy_to_clipboard(password)

            self.session.reset_timer()
            self.audit.log_event("ENTRY_VIEW", self.current_username or "unknown",
                                 "view_password", {"entry_id": entry_id})
            return password
        except Exception as e:
            logger.error(f"Failed to retrieve password: {e}")
            return None

    def list_entries(self) -> list:
        """List all password entries (basic info only)."""
        if not self.is_unlocked or self.vault_storage is None:
            logger.error("Vault not unlocked")
            return []

        try:
            entries = self.vault_storage.get_all_entries()
            return [
                {
                    "id": entry.id,
                    "label": entry.label,
                    "username": entry.username,
                    "url": entry.url,
                    "category": entry.category,
                    "notes": entry.notes,
                    "created_at": entry.created_at
                }
                for entry in entries
            ]
        except Exception as e:
            logger.error(f"Failed to list entries: {e}")
            return []

    def search_entries(self, query: str) -> list:
        """Search password entries."""
        if not self.is_unlocked or self.vault_storage is None:
            logger.error("Vault not unlocked")
            return []

        try:
            entries = self.vault_storage.search_entries(query)
            return [
                {
                    "id": entry.id,
                    "label": entry.label,
                    "username": entry.username,
                    "url": entry.url,
                    "category": entry.category,
                    "notes": entry.notes,
                }
                for entry in entries
            ]
        except Exception as e:
            logger.error(f"Search failed: {e}")
            return []

    def delete_entry(self, entry_id: str) -> bool:
        """Delete a password entry."""
        if not self.is_unlocked or self.vault_storage is None:
            logger.error("Vault not unlocked")
            return False

        try:
            self.vault_storage.delete_entry(entry_id)
            self.save_vault()
            self.session.reset_timer()
            self.audit.log_event("ENTRY_DELETE", self.current_username or "unknown",
                                 "delete_entry", {"entry_id": entry_id})
            logger.info(f"Deleted entry {entry_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to delete entry: {e}")
            return False

    def get_entry_details(self, entry_id: str) -> Optional[Dict]:
        """Get full entry details including password."""
        if not self.is_unlocked or self.vault_storage is None:
            return None
        entry = self.vault_storage.get_entry(entry_id)
        if entry is None:
            return None
        return entry.to_dict()

    def update_entry(self, entry_id: str, updates: Dict) -> bool:
        """Update an existing password entry."""
        if not self.is_unlocked or self.vault_storage is None:
            return False
        try:
            if "label" in updates and "username" in updates and "password" in updates:
                validate_entry_input(
                    updates["label"], updates["username"], updates["password"],
                    updates.get("url", ""), updates.get("notes", ""),
                    updates.get("category", "Other")
                )
            self.vault_storage.update_entry(entry_id, updates)
            self.save_vault()
            self.session.reset_timer()
            self.audit.log_event("ENTRY_UPDATE", self.current_username or "unknown",
                                 "update_entry", {"entry_id": entry_id})
            return True
        except ValidationError:
            raise
        except Exception as e:
            logger.error(f"Failed to update entry: {e}")
            return False

    def list_entries_by_category(self, category: str) -> list:
        """List entries filtered by category."""
        if not self.is_unlocked or self.vault_storage is None:
            return []
        entries = self.vault_storage.get_entries_by_category(category)
        return [
            {
                "id": e.id, "label": e.label, "username": e.username,
                "url": e.url, "category": e.category, "notes": e.notes,
                "created_at": e.created_at
            }
            for e in entries
        ]

    def _encrypt_smtp_password(self, password: str) -> Dict:
        """Encrypt SMTP password with vault key for safe storage."""
        vault_key = self.key_manager.get_vault_key()
        if not vault_key or not password:
            return {}
        ct, nonce, tag = self.encryption.encrypt(password.encode("utf-8"), vault_key)
        return {"ciphertext": ct.hex(), "nonce": nonce.hex(), "tag": tag.hex()}

    def _decrypt_smtp_password(self, blob: Dict) -> str:
        """Decrypt SMTP password from encrypted blob."""
        vault_key = self.key_manager.get_vault_key()
        if not vault_key or not blob:
            return ""
        try:
            ct = bytes.fromhex(blob["ciphertext"])
            nonce = bytes.fromhex(blob["nonce"])
            tag = bytes.fromhex(blob["tag"])
            return self.encryption.decrypt(ct, vault_key, nonce, tag).decode("utf-8")
        except Exception as e:
            logger.error(f"Failed to decrypt SMTP password: {e}")
            return ""

    def _load_email_config(self) -> EmailConfig:
        """Load email config from disk. SMTP password stays empty until vault is unlocked."""
        if self.email_config_file.exists():
            try:
                with open(self.email_config_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)

                # Decrypt SMTP password if vault is unlocked and blob exists
                password = ""
                enc_blob = data.get("encrypted_sender_password")
                if enc_blob and self.is_unlocked:
                    password = self._decrypt_smtp_password(enc_blob)
                elif data.get("sender_password"):
                    # Legacy: plaintext password from old config — will be
                    # re-encrypted on next save
                    password = data.get("sender_password", "")

                config = EmailConfig.from_dict(data)
                config.sender_password = password
                return config
            except Exception as e:
                logger.error(f"Failed to load email config: {e}")
        return EmailConfig()

    def reload_email_config(self) -> None:
        """Reload email config (call after unlock so SMTP password can be decrypted)."""
        self.email_config = self._load_email_config()
        self.email_sender = CredentialEmailSender(self.email_config)

    def save_email_config(self, smtp_server: str, smtp_port: int,
                          sender_email: str, sender_password: str,
                          sender_name: str = "Secure Vault",
                          recent_recipients: list = None) -> None:
        """Save email configuration. SMTP password is encrypted with vault key."""
        recipients = recent_recipients if recent_recipients is not None else self.email_config.recent_recipients
        self.email_config = EmailConfig(
            smtp_server=smtp_server, smtp_port=smtp_port,
            sender_email=sender_email, sender_password=sender_password,
            sender_name=sender_name, recent_recipients=recipients
        )
        self.email_sender = CredentialEmailSender(self.email_config)

        config_data = self.email_config.to_dict()
        # Encrypt SMTP password instead of storing plaintext
        enc_blob = self._encrypt_smtp_password(sender_password)
        if enc_blob:
            config_data["encrypted_sender_password"] = enc_blob
        else:
            # Vault not unlocked — store plaintext as fallback (shouldn't happen)
            config_data["sender_password"] = sender_password

        try:
            _save_json_securely(self.email_config_file, config_data)
            logger.info(f"Email config saved: {smtp_server}:{smtp_port} from {sender_email}")
        except Exception as e:
            logger.error(f"Failed to save email config: {e}")

    def add_recent_recipient(self, email: str) -> None:
        """Add an email to the recent recipients list and persist."""
        if email and email not in self.email_config.recent_recipients:
            self.email_config.recent_recipients.insert(0, email)
            # Keep max 20 recent recipients
            self.email_config.recent_recipients = self.email_config.recent_recipients[:20]
            self.save_email_config(
                smtp_server=self.email_config.smtp_server,
                smtp_port=self.email_config.smtp_port,
                sender_email=self.email_config.sender_email,
                sender_password=self.email_config.sender_password,
                sender_name=self.email_config.sender_name,
                recent_recipients=self.email_config.recent_recipients
            )

    def send_credentials_email(self, entry_id: str, recipient_email: str,
                               custom_message: str = "") -> tuple:
        """Send an entry's credentials to an email address."""
        details = self.get_entry_details(entry_id)
        if not details:
            return False, "Entry not found"
        success, msg = self.email_sender.send_credentials(
            recipient_email=recipient_email,
            entry_label=details["label"],
            username=details["username"],
            password=details["password"],
            url=details.get("url", ""),
            notes=details.get("notes", ""),
            category=details.get("category", ""),
            custom_message=custom_message,
            custom_attributes=details.get("custom_attributes", {}),
        )
        if success:
            self.add_recent_recipient(recipient_email)
        return success, msg

    def test_email_connection(self) -> tuple:
        """Test the SMTP connection."""
        return self.email_sender.test_connection()

    def change_master_password(self, old_password: str, new_password: str) -> bool:
        """Change the master password."""
        if not self.is_unlocked or self.vault_storage is None:
            logger.error("Vault not unlocked")
            return False

        with MemorySafeContext("change_master_password"):
            try:
                vault_metadata = self.vault_storage.metadata
                stored_hash = vault_metadata.get("master_password_hash")

                if not self.kdf.verify_password(old_password, stored_hash):
                    logger.warning("Invalid current master password")
                    return False

                new_salt = self.kdf.generate_salt()
                new_master_key = self.kdf.derive_key(new_password, new_salt)
                new_hash = self.kdf.create_hash(new_password)

                encrypted_vault_blob = vault_metadata.get("encrypted_vault_key")
                encrypted_vault_key = bytes.fromhex(encrypted_vault_blob["ciphertext"])
                nonce = bytes.fromhex(encrypted_vault_blob["nonce"])
                tag = bytes.fromhex(encrypted_vault_blob["tag"])

                new_encrypted_vault_key, new_nonce, new_tag = self.key_manager.re_encrypt_vault_key(
                    new_master_key, encrypted_vault_key, nonce, tag, self.encryption
                )

                vault_metadata["master_password_hash"] = new_hash
                vault_metadata["salt"] = new_salt.hex()
                vault_metadata["encrypted_vault_key"] = {
                    "ciphertext": new_encrypted_vault_key.hex(),
                    "nonce": new_nonce.hex(),
                    "tag": new_tag.hex()
                }

                self.vault_storage._save_vault(vault_metadata)

                self.master_key = new_master_key
                self.key_manager.set_master_key(new_master_key)

                self.audit.log_event("PASSWORD_CHANGE", self.current_username or "unknown",
                                     "change_master_password", success=True)
                logger.info("Master password changed successfully")
                return True
            except Exception as e:
                logger.error(f"Failed to change master password: {e}")
                self.audit.log_event("PASSWORD_CHANGE", self.current_username or "unknown",
                                     "change_master_password", success=False)
                return False

    # ══════════════════════════════════════════════════════════════
    #  PASSWORD GENERATION
    # ══════════════════════════════════════════════════════════════

    def generate_password(self, length: int = 16, include_uppercase: bool = True,
                         include_lowercase: bool = True, include_digits: bool = True,
                         include_special: bool = True) -> str:
        """
        Generate a secure random password.
        
        Args:
            length: Password length (minimum 10)
            include_uppercase: Include uppercase letters
            include_lowercase: Include lowercase letters
            include_digits: Include digits
            include_special: Include special characters

        Returns:
            Generated password
        """
        try:
            password = self.password_generator.generate(
                length=length,
                include_uppercase=include_uppercase,
                include_lowercase=include_lowercase,
                include_digits=include_digits,
                include_special=include_special
            )
            logger.info(f"Generated password of {length} characters")
            return password
        except Exception as e:
            logger.error(f"Failed to generate password: {e}")
            raise ValueError(f"Password generation failed: {e}")

    def validate_password_strength(self, password: str) -> dict:
        """Validate password strength."""
        return self.password_generator.validate_password_strength(password)

    # ══════════════════════════════════════════════════════════════
    #  CSV IMPORT / EXPORT
    # ══════════════════════════════════════════════════════════════

    def export_vault_to_csv(self, master_password: str) -> str:
        """
        Export all vault passwords as encrypted backup.
        Encrypted with a key derived from the master password so
        it can be restored on any machine.

        Args:
            master_password: Current master password (for backup encryption)

        Returns:
            Path to exported encrypted backup file
        """
        if not self.is_unlocked or self.vault_storage is None:
            raise ValueError("Vault not unlocked")

        try:
            entries = self.vault_storage.get_all_entries()
            entries_dict = [
                {
                    "id": e.id,
                    "label": e.label,
                    "username": e.username,
                    "password": e.password,
                    "url": e.url,
                    "notes": e.notes,
                    "category": e.category,
                    "email": e.email,
                    "phone": e.phone,
                    "two_factor_enabled": e.two_factor_enabled,
                    "custom_attributes": e.custom_attributes or {}
                }
                for e in entries
            ]

            csv_path = self.backup_manager.export_passwords_csv(
                entries_dict,
                encryption_manager=self.encryption,
                master_password=master_password,
                vault_username=self.current_username,
            )
            self.audit.log_event("EXPORT", self.current_username or "unknown",
                                 "export_vault", {"entries": len(entries_dict)})
            logger.info(f"Exported vault (encrypted): {csv_path}")
            return csv_path

        except Exception as e:
            logger.error(f"Failed to export vault: {e}")
            raise ValueError(f"Export failed: {e}")

    def import_passwords_from_csv(self, csv_file_path: str,
                                   master_password: str = "") -> Tuple[int, List[str]]:
        """
        Import passwords from CSV or encrypted backup file.

        Args:
            csv_file_path: Path to CSV or .enc file
            master_password: Master password for decrypting .enc backups

        Returns:
            Tuple of (imported_count, list_of_errors)
        """
        if not self.is_unlocked or self.vault_storage is None:
            raise ValueError("Vault not unlocked")

        try:
            entries = self.backup_manager.import_passwords_csv(
                csv_file_path,
                encryption_manager=self.encryption,
                master_password=master_password,
            )
            errors = []
            imported = 0

            for entry_data in entries:
                try:
                    self.add_password(
                        label=entry_data["label"],
                        username=entry_data["username"],
                        password=entry_data["password"],
                        url=entry_data.get("url", ""),
                        notes=entry_data.get("notes", ""),
                        category=entry_data.get("category", "Other"),
                        custom_attributes=entry_data.get("custom_attributes", {})
                    )
                    imported += 1
                except Exception as e:
                    errors.append(f"Failed to import '{entry_data.get('label', 'Unknown')}': {e}")

            logger.info(f"Imported {imported} passwords from CSV ({len(errors)} errors)")
            return imported, errors

        except Exception as e:
            logger.error(f"Failed to import CSV: {e}")
            raise ValueError(f"CSV import failed: {e}")

    # ══════════════════════════════════════════════════════════════
    #  BACKUP & RESTORE
    # ══════════════════════════════════════════════════════════════

    def backup_vault(self, master_password: str) -> str:
        """Create encrypted backup of vault."""
        return self.export_vault_to_csv(master_password)

    def list_backup_files(self) -> list:
        """List all available backup files."""
        return self.backup_manager.list_backups()

    def delete_backup_file(self, backup_file_path: str) -> bool:
        """Delete a backup file securely."""
        return self.backup_manager.delete_backup(backup_file_path)

    def setup_google_drive_backup(self, credentials_file: str) -> Tuple[bool, str]:
        """Setup Google Drive for cloud backups."""
        return self.backup_manager.setup_google_drive_sync(credentials_file)

    def get_google_drive_status(self) -> dict:
        """Get Google Drive backup status."""
        return self.backup_manager.get_gdrive_status()

    # ══════════════════════════════════════════════════════════════
    #  EMAIL CONTACTS MANAGEMENT
    # ══════════════════════════════════════════════════════════════

    def add_email_contact(self, firstname: str = "", lastname: str = "", 
                         email: str = "", phone: str = "", notes: str = "") -> Tuple[bool, str]:
        """Add a saved email contact."""
        return self.email_contacts.add_contact(email, firstname, lastname, phone, notes)

    def update_email_contact(self, contact_id: str, firstname: str = "", lastname: str = "",
                            phone: str = "", notes: str = "") -> Tuple[bool, str]:
        """Update an email contact by ID."""
        return self.email_contacts.update_contact(contact_id, firstname, lastname, phone, notes)

    def delete_email_contact(self, contact_id: str) -> Tuple[bool, str]:
        """Delete an email contact by ID."""
        return self.email_contacts.delete_contact(contact_id)

    def get_email_contact(self, contact_id: str):
        """Get a specific email contact by ID."""
        contact = self.email_contacts.get_contact_by_id(contact_id)
        if contact:
            return contact.to_dict()
        return None

    def list_email_contacts(self) -> list:
        """List all email contacts."""
        contacts = self.email_contacts.list_all_contacts()
        return [c.to_dict() for c in contacts]

    def search_email_contacts(self, query: str) -> list:
        """Search email contacts by name or email."""
        contacts = self.email_contacts.search_contacts(query)
        return [c.to_dict() for c in contacts]

    def import_email_contacts_csv(self, csv_file_path: str) -> list:
        """Import email contacts from CSV file."""
        imported, skipped, message = self.email_contacts.import_csv(csv_file_path)
        contacts = self.email_contacts.list_all_contacts()
        return [c.to_dict() for c in contacts]

    def export_email_contacts_csv(self, output_file: str = None) -> str:
        """Export email contacts to CSV file."""
        if output_file is None:
            output_file = str(self.vault_dir / f"email_contacts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv")
        success, message = self.email_contacts.export_csv(output_file)
        if success:
            return output_file
        raise Exception(message)

    def validate_master_password(self, password: str) -> Tuple[bool, str]:
        """
        Validate master password meets security requirements.
        
        Args:
            password: Password to validate
            
        Returns:
            Tuple of (is_valid, message)
        """
        if len(password) < 10:
            return False, "Password must be at least 10 characters"
        
        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_special = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password)
        
        if not has_upper:
            return False, "Password must contain at least 1 uppercase letter (A-Z)"
        if not has_special:
            return False, "Password must contain at least 1 special character (!@#$%^&*)"
        
        return True, "Password meets security requirements"

    def mark_email_contact_used(self, email: str) -> None:
        """Mark an email contact as recently used."""
        self.email_contacts.mark_used(email)


# Configure logging
def setup_logging():
    """Configure logging."""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler("secure_vault.log"),
            logging.StreamHandler()
        ]
    )
