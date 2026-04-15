"""Tests for recovery mechanisms — emergency kit, Shamir SSS."""

import os
import sys
import json
import secrets
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from secure_vault.recovery.recovery import (
    EmergencyRecoveryKit, ShamirSecretSharing,
    shamir_split, shamir_combine, RecoveryManager
)


class TestEmergencyRecoveryKit:
    def test_generate_key(self):
        kit = EmergencyRecoveryKit()
        key, code = kit.generate_recovery_key()
        assert len(key) == 32
        assert "-" in code
        assert len(code.replace("-", "")) == 64

    def test_recover_from_code(self):
        kit = EmergencyRecoveryKit()
        key, code = kit.generate_recovery_key()
        kit2 = EmergencyRecoveryKit()
        recovered = kit2.recover_from_code(code)
        assert recovered == key

    def test_invalid_code_length(self):
        kit = EmergencyRecoveryKit()
        with pytest.raises(ValueError):
            kit.recover_from_code("ABCD-1234")

    def test_export_recovery_kit(self, tmp_path):
        kit = EmergencyRecoveryKit()
        kit.generate_recovery_key()
        filepath = str(tmp_path / "recovery.json")
        kit.export_recovery_kit(filepath)
        data = json.loads(open(filepath).read())
        assert "recovery_code" in data
        assert "security_warnings" in data
        assert len(data["security_warnings"]) >= 5

    def test_qr_code_generation(self):
        kit = EmergencyRecoveryKit()
        kit.generate_recovery_key()
        qr_bytes = kit.generate_qr_code(kit.recovery_code)
        assert qr_bytes.getvalue()[:4] == b'\x89PNG'


class TestShamirSSS:
    def test_split_and_combine_exact(self):
        """Any k shares must reconstruct the exact original secret."""
        secret = secrets.token_bytes(32)
        sss = ShamirSecretSharing(total_shares=3, threshold_shares=2)
        shares = sss.split_secret(secret)
        assert len(shares) == 3
        recovered = sss.combine_shares(shares[:2])
        assert recovered == secret

    def test_any_k_of_n_works(self):
        """Any 2-of-3 combination must recover the secret."""
        secret = secrets.token_bytes(32)
        sss = ShamirSecretSharing(total_shares=3, threshold_shares=2)
        shares = sss.split_secret(secret)
        # Try all 2-share combinations
        from itertools import combinations
        for combo in combinations(shares, 2):
            recovered = sss.combine_shares(list(combo))
            assert recovered == secret, f"Failed with shares: {combo}"

    def test_5_of_3_threshold(self):
        """5 shares, any 3 recover the secret."""
        secret = secrets.token_bytes(16)
        sss = ShamirSecretSharing(total_shares=5, threshold_shares=3)
        shares = sss.split_secret(secret)
        assert len(shares) == 5
        from itertools import combinations
        for combo in combinations(shares, 3):
            assert sss.combine_shares(list(combo)) == secret

    def test_not_enough_shares(self):
        sss = ShamirSecretSharing(total_shares=3, threshold_shares=2)
        sss.split_secret(secrets.token_bytes(32))
        with pytest.raises(ValueError):
            sss.combine_shares(sss.shares[:1])

    def test_invalid_parameters(self):
        with pytest.raises(ValueError):
            ShamirSecretSharing(total_shares=2, threshold_shares=3)

    def test_threshold_minimum(self):
        with pytest.raises(ValueError):
            ShamirSecretSharing(total_shares=3, threshold_shares=1)

    def test_raw_functions(self):
        """Test the low-level split/combine functions directly."""
        secret = b"this_is_a_32_byte_secret_value!!"
        shares = shamir_split(secret, n=4, k=3)
        assert len(shares) == 4
        recovered = shamir_combine(shares[1:4], k=3)  # shares 2,3,4
        assert recovered == secret


class TestRecoveryManager:
    def test_setup_all_mechanisms(self):
        rm = RecoveryManager()
        vault_key = secrets.token_bytes(32)
        info = rm.setup_all_recovery_mechanisms(vault_key)
        assert "emergency_recovery_code" in info
        assert "shamir_shares" in info
        assert len(info["shamir_shares"]) == 3
