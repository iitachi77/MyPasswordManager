"""
Backup and restore functionality with Google Drive integration.
Backups are encrypted with a key derived from the master password (Argon2id),
so they can be restored on any machine with only the master password.
"""

import csv
import json
import os
import secrets
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import io

from argon2.low_level import hash_secret_raw, Type

logger = logging.getLogger(__name__)


def _derive_backup_key(master_password: str, salt: bytes) -> bytes:
    """Derive a 32-byte AES key from the master password for backup encryption."""
    return hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=4,
        memory_cost=131072,  # 128 MB
        parallelism=4,
        hash_len=32,
        type=Type.ID,
    )


class BackupManager:
    """
    Manages vault backups. Exports are encrypted with a key derived from
    the user's master password so they can be restored on a fresh machine.
    """

    def __init__(self, vault_dir: str = "~/.secure_vault"):
        self.vault_dir = Path(vault_dir).expanduser()
        self.backup_dir = self.vault_dir / "backups"
        self.backup_dir.mkdir(exist_ok=True, parents=True)
        logger.info(f"Backup manager initialized at {self.backup_dir}")

    def export_passwords_csv(self, entries: List[Dict],
                             encryption_manager=None,
                             master_password: Optional[str] = None,
                             vault_username: Optional[str] = None) -> str:
        """
        Export all passwords as an AES-256-GCM encrypted file.
        The encryption key is derived from the master password so the backup
        can be restored on any machine without the original vault files.

        Args:
            entries: List of password entry dictionaries
            encryption_manager: EncryptionManager instance
            master_password: Master password to derive backup encryption key
            vault_username: Username of the vault (stored in backup header)

        Returns:
            Path to exported encrypted backup file
        """
        if not entries:
            raise ValueError("No entries to export")

        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

            # Build CSV content in memory
            fieldnames = [
                "label", "username", "password", "url", "notes", "category",
                "created_at", "email", "phone", "two_factor_enabled",
                "custom_attributes"
            ]

            csv_buffer = io.StringIO()
            writer = csv.DictWriter(csv_buffer, fieldnames=fieldnames)
            writer.writeheader()

            for entry in entries:
                row = {
                    "label": entry.get("label", ""),
                    "username": entry.get("username", ""),
                    "password": entry.get("password", ""),
                    "url": entry.get("url", ""),
                    "notes": entry.get("notes", ""),
                    "category": entry.get("category", "Other"),
                    "created_at": entry.get("created_at", ""),
                    "email": entry.get("email", ""),
                    "phone": entry.get("phone", ""),
                    "two_factor_enabled": entry.get("two_factor_enabled", False),
                    "custom_attributes": json.dumps(entry.get("custom_attributes", {}))
                }
                writer.writerow(row)

            csv_plaintext = csv_buffer.getvalue().encode("utf-8")

            if encryption_manager and master_password:
                # Derive a backup-specific key from the master password
                backup_salt = secrets.token_bytes(16)
                backup_key = _derive_backup_key(master_password, backup_salt)

                ct, nonce, tag = encryption_manager.encrypt(csv_plaintext, backup_key)
                encrypted_blob = {
                    "format": "secure-vault-backup-v3",
                    "cipher": "aes-256-gcm",
                    "kdf": "argon2id",
                    "kdf_salt": backup_salt.hex(),
                    "vault_username": vault_username or "",
                    "created_at": datetime.now().isoformat(),
                    "entry_count": len(entries),
                    "ciphertext": ct.hex(),
                    "nonce": nonce.hex(),
                    "tag": tag.hex(),
                }
                backup_file = self.backup_dir / f"vault_backup_{timestamp}.enc"
                with open(backup_file, "w", encoding="utf-8") as f:
                    json.dump(encrypted_blob, f, indent=2)
            else:
                logger.warning("No master password provided — exporting unencrypted!")
                backup_file = self.backup_dir / f"vault_backup_{timestamp}.csv"
                with open(backup_file, "w", newline="", encoding="utf-8") as f:
                    f.write(csv_plaintext.decode("utf-8"))

            try:
                os.chmod(backup_file, 0o600)
            except OSError:
                pass

            logger.info(f"Exported {len(entries)} entries to {backup_file}")
            return str(backup_file)

        except Exception as e:
            logger.error(f"Failed to export passwords: {e}")
            raise ValueError(f"Export failed: {e}")

    def import_passwords_csv(self, csv_file_path: str,
                             encryption_manager=None,
                             master_password: Optional[str] = None) -> List[Dict]:
        """
        Import passwords from CSV or encrypted backup file.
        For .enc files, the master password is used to derive the decryption key.

        Args:
            csv_file_path: Path to CSV or .enc file
            encryption_manager: EncryptionManager for decrypting .enc files
            master_password: Master password for key derivation

        Returns:
            List of imported password entries
        """
        if not os.path.exists(csv_file_path):
            raise ValueError(f"File not found: {csv_file_path}")

        try:
            csv_text = None
            if csv_file_path.endswith(".enc"):
                if not encryption_manager or not master_password:
                    raise ValueError("Encrypted backup requires master password to decrypt")
                with open(csv_file_path, "r", encoding="utf-8") as f:
                    blob = json.load(f)

                fmt = blob.get("format", "")
                if fmt == "secure-vault-backup-v3":
                    # Password-derived key backup
                    backup_salt = bytes.fromhex(blob["kdf_salt"])
                    backup_key = _derive_backup_key(master_password, backup_salt)
                elif fmt == "secure-vault-backup-v2":
                    # Legacy vault-key backup — try master password derivation anyway
                    raise ValueError(
                        "This backup was created with an older format (v2) that used "
                        "the vault key. It cannot be restored on a new machine. "
                        "Please re-export from the original vault."
                    )
                else:
                    raise ValueError("Unrecognized backup format")

                ct = bytes.fromhex(blob["ciphertext"])
                nonce = bytes.fromhex(blob["nonce"])
                tag = bytes.fromhex(blob["tag"])
                try:
                    csv_text = encryption_manager.decrypt(ct, backup_key, nonce, tag).decode("utf-8")
                except Exception:
                    raise ValueError("Decryption failed — wrong master password or corrupted backup")
            else:
                with open(csv_file_path, "r", encoding="utf-8", errors="replace") as f:
                    csv_text = f.read()

            entries = []
            reader = csv.DictReader(io.StringIO(csv_text))

            if not reader.fieldnames:
                raise ValueError("Backup file is empty or invalid format")

            required_fields = {"label", "username", "password"}
            if not required_fields.issubset(set(reader.fieldnames)):
                raise ValueError(f"Missing required fields. Required: {required_fields}")

            for row_num, row in enumerate(reader, start=2):
                try:
                    custom_attrs = {}
                    if row.get("custom_attributes"):
                        try:
                            custom_attrs = json.loads(row["custom_attributes"])
                        except json.JSONDecodeError:
                            pass

                    entry = {
                        "label": row.get("label", "").strip(),
                        "username": row.get("username", "").strip(),
                        "password": row.get("password", "").strip(),
                        "url": row.get("url", "").strip(),
                        "notes": row.get("notes", "").strip(),
                        "category": row.get("category", "Other").strip(),
                        "email": row.get("email", "").strip(),
                        "phone": row.get("phone", "").strip(),
                        "two_factor_enabled": row.get("two_factor_enabled", "").lower() in ("true", "yes", "1"),
                        "custom_attributes": custom_attrs,
                    }

                    if not all([entry["label"], entry["username"], entry["password"]]):
                        logger.warning(f"Row {row_num} missing required fields, skipping")
                        continue

                    entries.append(entry)

                except Exception as e:
                    logger.warning(f"Error parsing row {row_num}: {e}, skipping")
                    continue

            if not entries:
                raise ValueError("No valid entries found in backup")

            logger.info(f"Imported {len(entries)} entries")
            return entries

        except ValueError:
            raise
        except Exception as e:
            logger.error(f"Failed to import: {e}")
            raise ValueError(f"Import failed: {e}")

    def list_backups(self) -> List[Dict]:
        """List all available backup files (.enc and .csv)."""
        backups = []
        try:
            patterns = ["vault_backup_*.enc", "vault_backup_*.csv"]
            files = []
            for pat in patterns:
                files.extend(self.backup_dir.glob(pat))

            for backup_file in sorted(files, reverse=True):
                file_size = backup_file.stat().st_size
                timestamp = backup_file.stat().st_mtime
                encrypted = backup_file.suffix == ".enc"

                backups.append({
                    "filename": backup_file.name,
                    "filepath": str(backup_file),
                    "size": file_size,
                    "size_mb": f"{file_size / (1024*1024):.2f}",
                    "modified": datetime.fromtimestamp(timestamp).isoformat(),
                    "encrypted": encrypted,
                })

        except Exception as e:
            logger.error(f"Failed to list backups: {e}")

        return backups

    def delete_backup(self, backup_file_path: str) -> bool:
        """Delete a backup file securely."""
        try:
            backup_path = Path(backup_file_path)

            if not backup_path.exists():
                raise ValueError(f"Backup file not found: {backup_file_path}")

            if not str(backup_path).startswith(str(self.backup_dir)):
                raise ValueError("Invalid backup file path")

            with open(backup_path, "wb") as f:
                f.write(b"\x00" * backup_path.stat().st_size)

            backup_path.unlink()
            logger.info(f"Deleted backup: {backup_file_path}")
            return True

        except Exception as e:
            logger.error(f"Failed to delete backup: {e}")
            return False

    def setup_google_drive_sync(self, credentials_file: str) -> Tuple[bool, str]:
        """Setup Google Drive authentication for cloud backups."""
        try:
            gdrive_config = self.vault_dir / "gdrive_config.json"
            if not os.path.exists(credentials_file):
                return False, f"Credentials file not found: {credentials_file}"
            import shutil
            gdrive_creds_path = self.vault_dir / "gdrive_credentials.json"
            shutil.copy(credentials_file, gdrive_creds_path)
            config = {
                "enabled": True,
                "credentials_path": str(gdrive_creds_path),
                "setup_date": datetime.now().isoformat(),
                "last_sync": None
            }
            with open(gdrive_config, 'w') as f:
                json.dump(config, f, indent=2)
            return True, "Google Drive backup configured."
        except Exception as e:
            return False, f"Setup failed: {e}"

    def get_gdrive_status(self) -> Dict:
        """Get Google Drive backup status."""
        try:
            gdrive_config = self.vault_dir / "gdrive_config.json"
            status = {"configured": False, "enabled": False, "last_sync": None, "message": "Not configured"}
            if gdrive_config.exists():
                with open(gdrive_config, 'r') as f:
                    config = json.load(f)
                status["configured"] = True
                status["enabled"] = config.get("enabled", False)
                status["last_sync"] = config.get("last_sync")
                status["message"] = "Google Drive sync enabled" if status["enabled"] else "Configured but disabled"
            return status
        except Exception as e:
            return {"configured": False, "enabled": False, "message": f"Error: {e}"}
