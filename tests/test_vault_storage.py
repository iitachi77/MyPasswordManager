"""Tests for vault storage — entries, categories, labels, encryption blobs."""

import os
import sys
import json
import secrets
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from secure_vault.core.vault_storage import VaultStorage, PasswordEntry, CATEGORIES
from secure_vault.crypto.encryption import EncryptionManager


class TestPasswordEntry:
    def test_creation(self):
        e = PasswordEntry("Gmail", "user@gmail.com", "Pass123!")
        assert e.label == "Gmail"
        assert e.username == "user@gmail.com"
        assert e.password == "Pass123!"
        assert len(e.id) == 32  # hex token

    def test_to_dict_roundtrip(self):
        e = PasswordEntry("Test", "user", "pw", url="https://x.com", category="APIs")
        d = e.to_dict()
        e2 = PasswordEntry.from_dict(d)
        assert e2.label == e.label
        assert e2.username == e.username
        assert e2.password == e.password
        assert e2.url == e.url
        assert e2.category == e.category

    def test_custom_attributes(self):
        e = PasswordEntry("Server", "root", "pw", custom_attributes={"IP": "10.0.0.1"})
        assert e.custom_attributes["IP"] == "10.0.0.1"


class TestVaultStorage:
    @pytest.fixture
    def storage(self, tmp_path):
        vf = tmp_path / "vault.json"
        vs = VaultStorage(str(vf))
        vs.create_vault("testuser", "hash123", b"salt1234567890ab",
                        {"ciphertext": "aa", "nonce": "bb", "tag": "cc"})
        return vs

    def test_create_vault(self, storage):
        assert storage.metadata["username"] == "testuser"

    def test_add_and_get_entry(self, storage):
        e = PasswordEntry("Test", "user", "pw")
        storage.add_entry(e)
        assert storage.get_entry(e.id) is not None

    def test_delete_entry(self, storage):
        e = PasswordEntry("Del", "user", "pw")
        storage.add_entry(e)
        storage.delete_entry(e.id)
        assert storage.get_entry(e.id) is None

    def test_search_entries(self, storage):
        storage.add_entry(PasswordEntry("Production DB", "admin", "pw"))
        storage.add_entry(PasswordEntry("Staging API", "dev", "pw"))
        results = storage.search_entries("Production")
        assert len(results) == 1

    def test_encrypted_blob_roundtrip(self, storage):
        em = EncryptionManager("aes-256-gcm")
        key = secrets.token_bytes(32)
        storage.add_entry(PasswordEntry("Test", "user", "secret123"))
        blob = storage.to_encrypted_blob(em, key)
        storage2 = VaultStorage("dummy")
        storage2.from_encrypted_blob(blob, em, key)
        entries = storage2.get_all_entries()
        assert len(entries) == 1
        assert entries[0].password == "secret123"

    def test_category_management(self, storage):
        storage.add_custom_category("NewCat")
        cats = storage.get_all_categories()
        assert "NewCat" in cats

    def test_delete_category(self, storage):
        storage.add_custom_category("TempCat")
        e = PasswordEntry("In TempCat", "user", "pw", category="TempCat")
        storage.add_entry(e)
        moved = storage.delete_category("TempCat")
        assert moved == 1
        assert storage.get_entry(e.id).category == "Other"

    def test_label_management(self, storage):
        storage.add_custom_label("APIs", "Rate Limit")
        labels = storage.get_labels_for_category("APIs")
        assert "Rate Limit" in labels

    def test_login_log(self, storage):
        storage.add_login_event("password", True)
        storage.add_login_event("password", False)
        log = storage.get_login_log()
        assert len(log) == 2
        assert log[0]["success"] is False  # reversed order
