"""Tests for the main vault module — create, unlock, CRUD, session, audit."""

import os
import sys
import json
import time
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from secure_vault.core.vault import (
    SecureVault, SessionManager, AuditLog, ValidationError, VaultException,
    BruteForceProtection,
    validate_entry_input, _create_secure_directory, _save_json_securely,
)

MASTER_PASS = "TestPassword123!"
USERNAME = "testuser"


@pytest.fixture
def vault_dir(tmp_path):
    return str(tmp_path / "vault")


@pytest.fixture
def vault(vault_dir):
    v = SecureVault(vault_dir=vault_dir)
    v.create_new_vault(USERNAME, MASTER_PASS)
    return v


class TestSecureDirectory:
    def test_creates_directory(self, tmp_path):
        d = tmp_path / "new_dir"
        _create_secure_directory(d)
        assert d.is_dir()


class TestSecureJsonSave:
    def test_save_and_read(self, tmp_path):
        f = tmp_path / "test.json"
        _save_json_securely(f, {"key": "value"})
        data = json.loads(f.read_text())
        assert data["key"] == "value"


class TestVaultCreation:
    def test_create_vault_success(self, vault_dir):
        v = SecureVault(vault_dir=vault_dir)
        result = v.create_new_vault(USERNAME, MASTER_PASS)
        assert result["status"] == "success"
        assert result["vault_created"]
        assert v.is_unlocked

    def test_create_vault_short_username(self, vault_dir):
        v = SecureVault(vault_dir=vault_dir)
        with pytest.raises(ValueError, match="Username"):
            v.create_new_vault("ab", MASTER_PASS)

    def test_create_vault_weak_password(self, vault_dir):
        v = SecureVault(vault_dir=vault_dir)
        with pytest.raises(ValueError):
            v.create_new_vault(USERNAME, "short")

    def test_recovery_code_returned(self, vault_dir):
        v = SecureVault(vault_dir=vault_dir)
        result = v.create_new_vault(USERNAME, MASTER_PASS)
        assert "emergency_recovery_code" in result
        assert len(result["emergency_recovery_code"]) > 0


class TestVaultUnlock:
    def test_unlock_success(self, vault_dir):
        v = SecureVault(vault_dir=vault_dir)
        v.create_new_vault(USERNAME, MASTER_PASS)
        v.lock_vault()
        v2 = SecureVault(vault_dir=vault_dir)
        assert v2.unlock_vault(USERNAME, MASTER_PASS)
        assert v2.is_unlocked

    def test_unlock_wrong_password(self, vault_dir):
        v = SecureVault(vault_dir=vault_dir)
        v.create_new_vault(USERNAME, MASTER_PASS)
        v.lock_vault()
        v2 = SecureVault(vault_dir=vault_dir)
        assert not v2.unlock_vault(USERNAME, "WrongPassword123!")

    def test_unlock_wrong_username(self, vault_dir):
        v = SecureVault(vault_dir=vault_dir)
        v.create_new_vault(USERNAME, MASTER_PASS)
        v.lock_vault()
        v2 = SecureVault(vault_dir=vault_dir)
        assert not v2.unlock_vault("wronguser", MASTER_PASS)

    def test_unlock_empty_credentials(self, vault_dir):
        v = SecureVault(vault_dir=vault_dir)
        v.create_new_vault(USERNAME, MASTER_PASS)
        v.lock_vault()
        v2 = SecureVault(vault_dir=vault_dir)
        assert not v2.unlock_vault("", "")


class TestPasswordCRUD:
    def test_add_password(self, vault):
        eid = vault.add_password("Gmail", "user@gmail.com", "Pass123!")
        assert eid is not None

    def test_list_entries(self, vault):
        vault.add_password("Gmail", "user@gmail.com", "Pass123!")
        vault.add_password("GitHub", "dev@github.com", "GH456!")
        entries = vault.list_entries()
        assert len(entries) == 2

    def test_get_password(self, vault):
        eid = vault.add_password("Test", "user", "MySecret123!")
        pw = vault.get_password(eid, copy_to_clipboard=False)
        assert pw == "MySecret123!"

    def test_delete_entry(self, vault):
        eid = vault.add_password("ToDelete", "user", "Pass!")
        assert vault.delete_entry(eid)
        assert len(vault.list_entries()) == 0

    def test_update_entry(self, vault):
        eid = vault.add_password("Original", "user", "Pass123!")
        assert vault.update_entry(eid, {"label": "Updated", "username": "user", "password": "Pass123!"})
        details = vault.get_entry_details(eid)
        assert details["label"] == "Updated"

    def test_search_entries(self, vault):
        vault.add_password("Production DB", "admin", "DbPass!")
        vault.add_password("Staging API", "dev", "ApiPass!")
        results = vault.search_entries("Production")
        assert len(results) == 1

    def test_entries_persist_after_relock(self, vault_dir):
        v = SecureVault(vault_dir=vault_dir)
        v.create_new_vault(USERNAME, MASTER_PASS)
        v.add_password("Persist", "user", "Pass123!")
        v.lock_vault()
        v2 = SecureVault(vault_dir=vault_dir)
        v2.unlock_vault(USERNAME, MASTER_PASS)
        entries = v2.list_entries()
        assert len(entries) == 1
        assert entries[0]["label"] == "Persist"


class TestInputValidation:
    def test_empty_label_rejected(self):
        with pytest.raises(ValidationError):
            validate_entry_input("", "user", "pass")

    def test_long_label_rejected(self):
        with pytest.raises(ValidationError):
            validate_entry_input("x" * 256, "user", "pass")

    def test_empty_username_rejected(self):
        with pytest.raises(ValidationError):
            validate_entry_input("label", "", "pass")

    def test_empty_password_rejected(self):
        with pytest.raises(ValidationError):
            validate_entry_input("label", "user", "")

    def test_long_url_rejected(self):
        with pytest.raises(ValidationError):
            validate_entry_input("label", "user", "pass", url="x" * 2049)

    def test_valid_input_passes(self):
        validate_entry_input("Gmail", "user@gmail.com", "Pass123!", "https://gmail.com", "notes")


class TestSessionManager:
    def test_initial_state(self):
        sm = SessionManager(timeout_seconds=5)
        assert not sm.locked
        assert not sm.check_activity()

    def test_reset_timer(self):
        sm = SessionManager(timeout_seconds=5)
        sm.reset_timer()
        assert not sm.check_activity()

    def test_timeout_detection(self):
        sm = SessionManager(timeout_seconds=1)
        sm.last_activity = time.time() - 2  # Simulate 2s ago
        assert sm.check_activity()
        assert sm.locked

    def test_seconds_remaining(self):
        sm = SessionManager(timeout_seconds=300)
        remaining = sm.seconds_remaining
        assert 298 <= remaining <= 300


class TestAuditLog:
    def test_log_event(self, tmp_path):
        audit = AuditLog(str(tmp_path))
        audit.log_event("LOGIN", "testuser", "unlock_vault", success=True)
        logs = audit.get_logs(days=1)
        assert len(logs) == 1
        assert logs[0]["event_type"] == "LOGIN"

    def test_multiple_events(self, tmp_path):
        audit = AuditLog(str(tmp_path))
        audit.log_event("LOGIN", "user1", "login", success=True)
        audit.log_event("ENTRY_ADD", "user1", "add", success=True)
        audit.log_event("LOGIN", "user2", "login", success=False)
        logs = audit.get_logs(days=1)
        assert len(logs) == 3

    def test_empty_logs(self, tmp_path):
        audit = AuditLog(str(tmp_path))
        logs = audit.get_logs(days=1)
        assert len(logs) == 0


class TestBruteForceProtection:
    def test_no_lockout_initially(self, tmp_path):
        bf = BruteForceProtection(str(tmp_path))
        locked, wait = bf.check_locked("testuser")
        assert not locked
        assert wait == 0

    def test_lockout_after_3_failures(self, tmp_path):
        bf = BruteForceProtection(str(tmp_path))
        for _ in range(3):
            bf.record_failure("testuser")
        locked, wait = bf.check_locked("testuser")
        assert locked
        assert wait > 0

    def test_success_resets_lockout(self, tmp_path):
        bf = BruteForceProtection(str(tmp_path))
        for _ in range(3):
            bf.record_failure("testuser")
        bf.record_success("testuser")
        locked, wait = bf.check_locked("testuser")
        assert not locked
        assert bf.get_failure_count("testuser") == 0

    def test_progressive_lockout(self, tmp_path):
        bf = BruteForceProtection(str(tmp_path))
        bf.record_failure("user1")  # 1
        bf.record_failure("user1")  # 2
        lockout = bf.record_failure("user1")  # 3 -> 30s
        assert lockout == 30
        bf._user_state("user1")["locked_until"] = 0  # clear for next test
        bf.record_failure("user1")  # 4
        lockout = bf.record_failure("user1")  # 5 -> 60s
        assert lockout == 60

    def test_per_user_isolation(self, tmp_path):
        bf = BruteForceProtection(str(tmp_path))
        for _ in range(5):
            bf.record_failure("alice")
        locked_alice, _ = bf.check_locked("alice")
        locked_bob, _ = bf.check_locked("bob")
        assert locked_alice
        assert not locked_bob

    def test_persists_to_disk(self, tmp_path):
        bf1 = BruteForceProtection(str(tmp_path))
        for _ in range(3):
            bf1.record_failure("testuser")
        # New instance reads from disk
        bf2 = BruteForceProtection(str(tmp_path))
        assert bf2.get_failure_count("testuser") == 3

    def test_vault_lockout_blocks_login(self, vault_dir):
        v = SecureVault(vault_dir=vault_dir)
        v.create_new_vault(USERNAME, MASTER_PASS)
        v.lock_vault()
        # Simulate 3 failed logins
        v2 = SecureVault(vault_dir=vault_dir)
        for _ in range(3):
            v2.unlock_vault(USERNAME, "WrongPassword123!")
        # Next attempt should raise VaultException
        v3 = SecureVault(vault_dir=vault_dir)
        with pytest.raises(VaultException):
            v3.unlock_vault(USERNAME, MASTER_PASS)


class TestChangePassword:
    def test_change_password_success(self, vault_dir):
        v = SecureVault(vault_dir=vault_dir)
        v.create_new_vault(USERNAME, MASTER_PASS)
        new_pass = "NewSecurePass456!"
        assert v.change_master_password(MASTER_PASS, new_pass)
        v.lock_vault()
        v2 = SecureVault(vault_dir=vault_dir)
        assert v2.unlock_vault(USERNAME, new_pass)

    def test_change_password_wrong_current(self, vault_dir):
        v = SecureVault(vault_dir=vault_dir)
        v.create_new_vault(USERNAME, MASTER_PASS)
        assert not v.change_master_password("WrongCurrent!", "NewPass456!")


class TestMultiUser:
    def test_multiple_vaults(self, vault_dir):
        v1 = SecureVault(vault_dir=vault_dir)
        v1.create_new_vault("alice", "AlicePassword123!")

        v2 = SecureVault(vault_dir=vault_dir)
        v2.create_new_vault("bob", "BobPassword456!")

        v3 = SecureVault(vault_dir=vault_dir)
        vaults = v3.list_available_vaults()
        assert "alice" in vaults
        assert "bob" in vaults

    def test_user_isolation(self, vault_dir):
        v1 = SecureVault(vault_dir=vault_dir)
        v1.create_new_vault("alice", "AlicePassword123!")
        v1.add_password("Alice Secret", "alice", "AlicePass!")

        v2 = SecureVault(vault_dir=vault_dir)
        v2.create_new_vault("bob", "BobPassword456!")
        v2.add_password("Bob Secret", "bob", "BobPass!")

        # Re-open alice's vault
        v3 = SecureVault(vault_dir=vault_dir)
        v3.unlock_vault("alice", "AlicePassword123!")
        entries = v3.list_entries()
        assert len(entries) == 1
        assert entries[0]["label"] == "Alice Secret"


class TestRecovery:
    def test_recovery_code_unlocks(self, vault_dir):
        v = SecureVault(vault_dir=vault_dir)
        result = v.create_new_vault(USERNAME, MASTER_PASS)
        recovery_code = result["emergency_recovery_code"]
        v.lock_vault()

        v2 = SecureVault(vault_dir=vault_dir)
        assert v2.unlock_vault_with_recovery(recovery_code)
        assert v2.is_unlocked

    def test_wrong_recovery_code(self, vault_dir):
        v = SecureVault(vault_dir=vault_dir)
        v.create_new_vault(USERNAME, MASTER_PASS)
        v.lock_vault()

        v2 = SecureVault(vault_dir=vault_dir)
        assert not v2.unlock_vault_with_recovery("00000000-00000000-00000000-00000000-00000000-00000000-00000000-00000000")


class TestLockVault:
    def test_lock_clears_state(self, vault):
        vault.lock_vault()
        assert not vault.is_unlocked
        assert vault.master_key is None

    def test_operations_fail_when_locked(self, vault):
        vault.lock_vault()
        assert vault.add_password("Test", "user", "pass") is None
        assert vault.list_entries() == []
        assert vault.get_password("nonexistent") is None
