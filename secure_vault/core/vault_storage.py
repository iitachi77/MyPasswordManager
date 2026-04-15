"""
Vault storage and database management.
Implements Zero-Knowledge architecture with encrypted storage.
"""

import json
import os
import secrets
from typing import Dict, List, Optional, Tuple
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


CATEGORIES = [
    "Servers",
    "Docker",
    "Bitrix",
    "CloudPanel",
    "Subscriptions",
    "Websites",
    "Databases",
    "Email Accounts",
    "APIs",
    "Other",
]

# Default labels per category - these ship with the app
DEFAULT_CATEGORY_LABELS: Dict[str, List[str]] = {
    "Servers": [
        "IP Address", "SSH Port", "SSH Key Path", "Sudo Password", "OS Distro",
    ],
    "CloudPanel": [
        "Panel URL", "Management Port", "Server IP", "Master User",
    ],
    "Databases": [
        "DB Engine", "Host", "Port", "DB Name", "Connection String",
    ],
    "Docker": [
        "Registry URL", "Image Name", "Container Name", "Port Mappings", "Volume Paths",
    ],
    "Bitrix": [
        "Portal URL", "License Key", "FTP Host", "PHP Version", "Admin Path",
    ],
    "Websites": [
        "URL", "CMS", "Admin Login URL", "SSL Expiry Date",
    ],
    "Email Accounts": [
        "SMTP/IMAP Host", "Port", "Encryption", "Recovery Email",
    ],
    "APIs": [
        "Base URL", "API Key", "Client Secret", "Scope/Permissions", "Doc Link",
    ],
    "Subscriptions": [
        "Renewal Date", "Monthly/Yearly Cost", "Payment Method", "Account Email",
    ],
    "Other": [
        "Tags", "Importance Level", "Last Security Audit Date",
    ],
}


class PasswordEntry:
    """
    Represents a single password entry in the vault with comprehensive specialized fields.
    """

    def __init__(self, label: str, username: str, password: str,
                 url: Optional[str] = None, notes: Optional[str] = None,
                 category: str = "Other", **kwargs):
        self.id = secrets.token_hex(16)
        self.label = label
        self.username = username
        self.password = password
        self.url = url or ""
        self.notes = notes or ""
        self.category = category
        self.custom_attributes = kwargs.get("custom_attributes", {})

        # Technical details
        self.ip_address = kwargs.get("ip_address", "")
        self.port = kwargs.get("port", "")
        self.protocol = kwargs.get("protocol", "")
        self.environment = kwargs.get("environment", "")

        # SSH & Key Management
        self.ssh_key_path = kwargs.get("ssh_key_path", "")
        self.ssh_key_passphrase = kwargs.get("ssh_key_passphrase", "")
        self.api_key = kwargs.get("api_key", "")
        self.api_secret = kwargs.get("api_secret", "")
        self.access_token = kwargs.get("access_token", "")
        self.refresh_token = kwargs.get("refresh_token", "")

        # Security & 2FA
        self.two_factor_enabled = kwargs.get("two_factor_enabled", False)
        self.two_factor_type = kwargs.get("two_factor_type", "")
        self.two_factor_secret = kwargs.get("two_factor_secret", "")
        self.backup_codes = kwargs.get("backup_codes", "")

        # Credential Metadata
        self.email = kwargs.get("email", "")
        self.phone = kwargs.get("phone", "")
        self.security_question = kwargs.get("security_question", "")
        self.security_answer = kwargs.get("security_answer", "")

        # Lifecycle & Compliance
        self.expiry_date = kwargs.get("expiry_date", "")
        self.password_changed_date = kwargs.get("password_changed_date", "")
        self.password_change_required = kwargs.get("password_change_required", False)
        self.password_expiry_days = kwargs.get("password_expiry_days", 0)

        # Access & Permissions
        self.access_level = kwargs.get("access_level", "")
        self.permissions = kwargs.get("permissions", "")
        self.shared_with = kwargs.get("shared_with", [])
        self.last_accessed_by = kwargs.get("last_accessed_by", "")
        self.access_log = kwargs.get("access_log", [])

        # Service Details
        self.service_type = kwargs.get("service_type", "")
        self.database_name = kwargs.get("database_name", "")
        self.database_type = kwargs.get("database_type", "")
        self.subscription_id = kwargs.get("subscription_id", "")
        self.subscription_plan = kwargs.get("subscription_plan", "")
        self.subscription_renewal_date = kwargs.get("subscription_renewal_date", "")

        # Billing & Cost
        self.billing_email = kwargs.get("billing_email", "")
        self.cost_center = kwargs.get("cost_center", "")
        self.invoice_details = kwargs.get("invoice_details", "")

        # Custom & Audit Fields
        self.custom_field_1 = kwargs.get("custom_field_1", "")
        self.custom_field_2 = kwargs.get("custom_field_2", "")
        self.custom_field_3 = kwargs.get("custom_field_3", "")
        self.tags = kwargs.get("tags", [])
        self.importance = kwargs.get("importance", "Medium")

        # Timestamps
        self.created_at = kwargs.get("created_at", datetime.now().isoformat())
        self.updated_at = kwargs.get("updated_at", datetime.now().isoformat())
        self.created_by = kwargs.get("created_by", "System")
        self.updated_by = kwargs.get("updated_by", "System")

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "label": self.label,
            "username": self.username,
            "password": self.password,
            "url": self.url,
            "notes": self.notes,
            "category": self.category,
            "custom_attributes": self.custom_attributes,
            "ip_address": self.ip_address,
            "port": self.port,
            "protocol": self.protocol,
            "environment": self.environment,
            "ssh_key_path": self.ssh_key_path,
            "ssh_key_passphrase": self.ssh_key_passphrase,
            "api_key": self.api_key,
            "api_secret": self.api_secret,
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "two_factor_enabled": self.two_factor_enabled,
            "two_factor_type": self.two_factor_type,
            "two_factor_secret": self.two_factor_secret,
            "backup_codes": self.backup_codes,
            "email": self.email,
            "phone": self.phone,
            "security_question": self.security_question,
            "security_answer": self.security_answer,
            "expiry_date": self.expiry_date,
            "password_changed_date": self.password_changed_date,
            "password_change_required": self.password_change_required,
            "password_expiry_days": self.password_expiry_days,
            "access_level": self.access_level,
            "permissions": self.permissions,
            "shared_with": self.shared_with,
            "last_accessed_by": self.last_accessed_by,
            "access_log": self.access_log,
            "service_type": self.service_type,
            "database_name": self.database_name,
            "database_type": self.database_type,
            "subscription_id": self.subscription_id,
            "subscription_plan": self.subscription_plan,
            "subscription_renewal_date": self.subscription_renewal_date,
            "billing_email": self.billing_email,
            "cost_center": self.cost_center,
            "invoice_details": self.invoice_details,
            "custom_field_1": self.custom_field_1,
            "custom_field_2": self.custom_field_2,
            "custom_field_3": self.custom_field_3,
            "tags": self.tags,
            "importance": self.importance,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "created_by": self.created_by,
            "updated_by": self.updated_by,
        }

    @staticmethod
    def from_dict(data: Dict) -> 'PasswordEntry':
        entry = PasswordEntry(
            label=data["label"],
            username=data["username"],
            password=data["password"],
            url=data.get("url"),
            notes=data.get("notes"),
            category=data.get("category", "Other"),
            custom_attributes=data.get("custom_attributes", {}),
            ip_address=data.get("ip_address", ""),
            port=data.get("port", ""),
            protocol=data.get("protocol", ""),
            environment=data.get("environment", ""),
            ssh_key_path=data.get("ssh_key_path", ""),
            ssh_key_passphrase=data.get("ssh_key_passphrase", ""),
            api_key=data.get("api_key", ""),
            api_secret=data.get("api_secret", ""),
            access_token=data.get("access_token", ""),
            refresh_token=data.get("refresh_token", ""),
            two_factor_enabled=data.get("two_factor_enabled", False),
            two_factor_type=data.get("two_factor_type", ""),
            two_factor_secret=data.get("two_factor_secret", ""),
            backup_codes=data.get("backup_codes", ""),
            email=data.get("email", ""),
            phone=data.get("phone", ""),
            security_question=data.get("security_question", ""),
            security_answer=data.get("security_answer", ""),
            expiry_date=data.get("expiry_date", ""),
            password_changed_date=data.get("password_changed_date", ""),
            password_change_required=data.get("password_change_required", False),
            password_expiry_days=data.get("password_expiry_days", 0),
            access_level=data.get("access_level", ""),
            permissions=data.get("permissions", ""),
            shared_with=data.get("shared_with", []),
            last_accessed_by=data.get("last_accessed_by", ""),
            access_log=data.get("access_log", []),
            service_type=data.get("service_type", ""),
            database_name=data.get("database_name", ""),
            database_type=data.get("database_type", ""),
            subscription_id=data.get("subscription_id", ""),
            subscription_plan=data.get("subscription_plan", ""),
            subscription_renewal_date=data.get("subscription_renewal_date", ""),
            billing_email=data.get("billing_email", ""),
            cost_center=data.get("cost_center", ""),
            invoice_details=data.get("invoice_details", ""),
            custom_field_1=data.get("custom_field_1", ""),
            custom_field_2=data.get("custom_field_2", ""),
            custom_field_3=data.get("custom_field_3", ""),
            tags=data.get("tags", []),
            importance=data.get("importance", "Medium"),
            created_at=data.get("created_at"),
            updated_at=data.get("updated_at"),
            created_by=data.get("created_by", "System"),
            updated_by=data.get("updated_by", "System"),
        )
        entry.id = data.get("id", entry.id)
        return entry


class VaultStorage:
    """
    Manages encrypted vault storage.
    Implements Zero-Knowledge architecture - database is opaque at rest.
    """

    def __init__(self, vault_file: str):
        self.vault_file = vault_file
        self.entries: Dict[str, PasswordEntry] = {}
        self.metadata: Dict = {}

    # ── Category Management ────────────────────────────────────

    def get_all_categories(self) -> List[str]:
        """Get standard categories plus custom, minus deleted built-ins."""
        hidden = self.metadata.get("metadata", {}).get("hidden_categories", [])
        custom = self.metadata.get("metadata", {}).get("custom_categories", [])
        base = [c for c in CATEGORIES if c not in hidden]
        return list(dict.fromkeys(base + custom))

    def add_custom_category(self, category: str) -> None:
        if not category:
            return
        meta = self.metadata.setdefault("metadata", {})
        custom = meta.setdefault("custom_categories", [])
        # If it was a hidden built-in, unhide it
        hidden = meta.get("hidden_categories", [])
        if category in hidden:
            hidden.remove(category)
        elif category not in CATEGORIES and category not in custom:
            custom.append(category)
        meta["last_modified"] = datetime.now().isoformat()
        self._save_vault(self.metadata)

    def delete_category(self, category: str) -> int:
        """Delete a category. Moves its entries to 'Other'. Returns count of moved entries."""
        meta = self.metadata.setdefault("metadata", {})
        moved = 0

        if category in CATEGORIES:
            # Built-in: hide it
            hidden = meta.setdefault("hidden_categories", [])
            if category not in hidden:
                hidden.append(category)
        else:
            # Custom: remove from list
            custom = meta.get("custom_categories", [])
            if category in custom:
                custom.remove(category)

        # Move entries in this category to "Other"
        for entry in self.entries.values():
            if entry.category == category:
                entry.category = "Other"
                entry.updated_at = datetime.now().isoformat()
                moved += 1

        # Clean up custom labels for this category
        custom_labels = meta.get("custom_labels", {})
        custom_labels.pop(category, None)

        meta["last_modified"] = datetime.now().isoformat()
        self._save_vault(self.metadata)
        return moved

    # ── Label Management ───────────────────────────────────────

    def get_labels_for_category(self, category: str) -> List[str]:
        """Get active labels (default minus hidden, plus custom) for a category."""
        meta = self.metadata.get("metadata", {})
        hidden_labels = meta.get("hidden_labels", {}).get(category, [])
        defaults = [l for l in DEFAULT_CATEGORY_LABELS.get(category, []) if l not in hidden_labels]
        custom_labels = meta.get("custom_labels", {}).get(category, [])
        seen = set(defaults)
        for lbl in custom_labels:
            if lbl not in seen:
                defaults.append(lbl)
                seen.add(lbl)
        return defaults

    def add_custom_label(self, category: str, label_name: str) -> None:
        if not label_name or not category:
            return
        meta = self.metadata.setdefault("metadata", {})
        custom_labels = meta.setdefault("custom_labels", {})
        cat_labels = custom_labels.setdefault(category, [])

        # If it's a hidden built-in, just unhide it
        hidden = meta.get("hidden_labels", {}).get(category, [])
        if label_name in hidden:
            hidden.remove(label_name)
            meta["last_modified"] = datetime.now().isoformat()
            self._save_vault(self.metadata)
            return

        all_defaults = DEFAULT_CATEGORY_LABELS.get(category, [])
        if label_name not in all_defaults and label_name not in cat_labels:
            cat_labels.append(label_name)
            meta["last_modified"] = datetime.now().isoformat()
            self._save_vault(self.metadata)

    def delete_label(self, category: str, label_name: str) -> None:
        """Delete any label - hides built-ins, removes custom."""
        meta = self.metadata.setdefault("metadata", {})
        all_defaults = DEFAULT_CATEGORY_LABELS.get(category, [])

        if label_name in all_defaults:
            # Built-in: hide it
            hidden = meta.setdefault("hidden_labels", {})
            cat_hidden = hidden.setdefault(category, [])
            if label_name not in cat_hidden:
                cat_hidden.append(label_name)
        else:
            # Custom: remove
            custom_labels = meta.get("custom_labels", {})
            cat_labels = custom_labels.get(category, [])
            if label_name in cat_labels:
                cat_labels.remove(label_name)

        meta["last_modified"] = datetime.now().isoformat()
        self._save_vault(self.metadata)

    def is_label_builtin(self, category: str, label_name: str) -> bool:
        return label_name in DEFAULT_CATEGORY_LABELS.get(category, [])

    def is_label_hidden(self, category: str, label_name: str) -> bool:
        return label_name in self.metadata.get("metadata", {}).get("hidden_labels", {}).get(category, [])

    # ── Login Audit Log ────────────────────────────────────────

    def add_login_event(self, method: str, success: bool) -> None:
        """Record a login attempt."""
        meta = self.metadata.setdefault("metadata", {})
        log = meta.setdefault("login_log", [])
        log.append({
            "timestamp": datetime.now().isoformat(),
            "method": method,
            "success": success,
        })
        # Keep last 100 entries
        if len(log) > 100:
            meta["login_log"] = log[-100:]
        self._save_vault(self.metadata)

    def get_login_log(self) -> List[Dict]:
        return list(reversed(self.metadata.get("metadata", {}).get("login_log", [])))

    # ── Vault CRUD ─────────────────────────────────────────────

    def create_vault(self, username: str, master_password_hash: str, salt: bytes,
                    encrypted_vault_key_blob: Dict) -> None:
        vault_data = {
            "version": "1.0",
            "format": "secure-vault",
            "created_at": datetime.now().isoformat(),
            "username": username.strip(),
            "master_password_hash": master_password_hash,
            "salt": salt.hex(),
            "encrypted_vault_key": encrypted_vault_key_blob,
            "entries": {},
            "metadata": {
                "entry_count": 0,
                "last_modified": datetime.now().isoformat(),
                "custom_categories": [],
                "custom_labels": {},
                "hidden_categories": [],
                "hidden_labels": {},
                "login_log": [],
            }
        }
        self.metadata = vault_data
        self._save_vault(vault_data)
        logger.info(f"Vault created for user '{username}' at {self.vault_file}")

    def add_entry(self, entry: PasswordEntry) -> None:
        self.entries[entry.id] = entry
        self.metadata["metadata"]["entry_count"] = len(self.entries)
        self.metadata["metadata"]["last_modified"] = datetime.now().isoformat()

    def get_entry(self, entry_id: str) -> Optional[PasswordEntry]:
        return self.entries.get(entry_id)

    def get_all_entries(self) -> List[PasswordEntry]:
        return list(self.entries.values())

    def update_entry(self, entry_id: str, updates: Dict) -> None:
        if entry_id not in self.entries:
            raise ValueError(f"Entry {entry_id} not found")
        entry = self.entries[entry_id]
        for key, value in updates.items():
            if hasattr(entry, key):
                setattr(entry, key, value)
        entry.updated_at = datetime.now().isoformat()
        self.metadata["metadata"]["last_modified"] = datetime.now().isoformat()

    def delete_entry(self, entry_id: str) -> None:
        if entry_id in self.entries:
            del self.entries[entry_id]
            self.metadata["metadata"]["entry_count"] = len(self.entries)
            self.metadata["metadata"]["last_modified"] = datetime.now().isoformat()

    def get_entries_by_category(self, category: str) -> List[PasswordEntry]:
        return [e for e in self.entries.values() if e.category == category]

    def search_entries(self, query: str) -> List[PasswordEntry]:
        q = query.lower()
        return [e for e in self.entries.values()
                if q in e.label.lower() or q in e.username.lower() or q in e.url.lower()]

    def to_encrypted_blob(self, encryption_manager, vault_key: bytes) -> Dict:
        entries_data = {eid: e.to_dict() for eid, e in self.entries.items()}
        plaintext = json.dumps(entries_data).encode()
        ciphertext, nonce, tag = encryption_manager.encrypt(plaintext, vault_key)
        return {"ciphertext": ciphertext.hex(), "nonce": nonce.hex(),
                "tag": tag.hex(), "cipher_type": encryption_manager.cipher_type}

    def from_encrypted_blob(self, blob: Dict, encryption_manager, vault_key: bytes) -> None:
        ciphertext = bytes.fromhex(blob["ciphertext"])
        nonce = bytes.fromhex(blob["nonce"])
        tag = bytes.fromhex(blob["tag"])
        plaintext = encryption_manager.decrypt(ciphertext, vault_key, nonce, tag)
        entries_data = json.loads(plaintext.decode())
        self.entries = {eid: PasswordEntry.from_dict(d) for eid, d in entries_data.items()}

    def _save_vault(self, data: Dict) -> None:
        with open(self.vault_file, 'w') as f:
            json.dump(data, f, indent=2)
        try:
            os.chmod(self.vault_file, 0o600)
        except OSError:
            pass

    def load_vault(self) -> Dict:
        if not os.path.exists(self.vault_file):
            raise FileNotFoundError(f"Vault file not found: {self.vault_file}")
        with open(self.vault_file, 'r') as f:
            self.metadata = json.load(f)
        # Ensure newer metadata keys exist for older vaults
        meta = self.metadata.setdefault("metadata", {})
        meta.setdefault("custom_categories", [])
        meta.setdefault("custom_labels", {})
        meta.setdefault("hidden_categories", [])
        meta.setdefault("hidden_labels", {})
        meta.setdefault("login_log", [])
        return self.metadata

    def get_vault_info(self) -> Dict:
        return {
            "created_at": self.metadata.get("created_at"),
            "entry_count": len(self.entries),
            "last_modified": self.metadata.get("metadata", {}).get("last_modified"),
            "cipher_type": self.metadata.get("metadata", {}).get("cipher_type", "aes-256-gcm")
        }
