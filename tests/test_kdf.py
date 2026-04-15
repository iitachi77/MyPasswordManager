"""Tests for KDF module — pepper, hashing, key derivation."""

import os
import sys
import tempfile
import shutil
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from secure_vault.crypto.kdf import MasterKeyDerivation, _load_or_create_pepper


@pytest.fixture
def tmp_vault(tmp_path):
    """Create a temporary vault directory."""
    return str(tmp_path / "vault")


class TestPepper:
    def test_pepper_created_on_first_call(self, tmp_vault):
        pepper = _load_or_create_pepper(tmp_vault)
        assert len(pepper) == 64  # 32 bytes hex

    def test_pepper_persists(self, tmp_vault):
        p1 = _load_or_create_pepper(tmp_vault)
        p2 = _load_or_create_pepper(tmp_vault)
        assert p1 == p2

    def test_different_dirs_different_peppers(self, tmp_path):
        p1 = _load_or_create_pepper(str(tmp_path / "a"))
        p2 = _load_or_create_pepper(str(tmp_path / "b"))
        assert p1 != p2


class TestMasterKeyDerivation:
    def test_generate_salt(self, tmp_vault):
        kdf = MasterKeyDerivation(vault_dir=tmp_vault)
        s1 = kdf.generate_salt()
        s2 = kdf.generate_salt()
        assert len(s1) == 16
        assert s1 != s2

    def test_derive_key_returns_32_bytes(self, tmp_vault):
        kdf = MasterKeyDerivation(vault_dir=tmp_vault)
        salt = kdf.generate_salt()
        key = kdf.derive_key("TestPassword123!", salt)
        assert len(key) == 32

    def test_derive_key_deterministic(self, tmp_vault):
        kdf = MasterKeyDerivation(vault_dir=tmp_vault)
        salt = kdf.generate_salt()
        k1 = kdf.derive_key("TestPassword123!", salt)
        k2 = kdf.derive_key("TestPassword123!", salt)
        assert k1 == k2

    def test_derive_key_different_salts(self, tmp_vault):
        kdf = MasterKeyDerivation(vault_dir=tmp_vault)
        s1 = kdf.generate_salt()
        s2 = kdf.generate_salt()
        k1 = kdf.derive_key("TestPassword123!", s1)
        k2 = kdf.derive_key("TestPassword123!", s2)
        assert k1 != k2

    def test_short_password_rejected(self, tmp_vault):
        kdf = MasterKeyDerivation(vault_dir=tmp_vault)
        with pytest.raises(ValueError):
            kdf.derive_key("short", kdf.generate_salt())

    def test_empty_password_rejected(self, tmp_vault):
        kdf = MasterKeyDerivation(vault_dir=tmp_vault)
        with pytest.raises(ValueError):
            kdf.derive_key("", kdf.generate_salt())

    def test_hash_and_verify(self, tmp_vault):
        kdf = MasterKeyDerivation(vault_dir=tmp_vault)
        h = kdf.create_hash("MySecurePassword123!")
        assert kdf.verify_password("MySecurePassword123!", h)

    def test_verify_wrong_password(self, tmp_vault):
        kdf = MasterKeyDerivation(vault_dir=tmp_vault)
        h = kdf.create_hash("MySecurePassword123!")
        assert not kdf.verify_password("WrongPassword123!", h)

    def test_pepper_affects_hash(self, tmp_path):
        kdf1 = MasterKeyDerivation(vault_dir=str(tmp_path / "a"))
        kdf2 = MasterKeyDerivation(vault_dir=str(tmp_path / "b"))
        h1 = kdf1.create_hash("SamePassword123!")
        # Different pepper means cross-verify should fail
        assert not kdf2.verify_password("SamePassword123!", h1)
