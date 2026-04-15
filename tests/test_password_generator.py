"""Tests for password generator."""

import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from secure_vault.utils.password_generator import PasswordGenerator


class TestPasswordGeneration:
    def test_default_length(self):
        pw = PasswordGenerator.generate()
        assert len(pw) == 16

    def test_custom_length(self):
        pw = PasswordGenerator.generate(length=20)
        assert len(pw) == 20

    def test_minimum_length_enforced(self):
        with pytest.raises(ValueError):
            PasswordGenerator.generate(length=5)

    def test_contains_required_types(self):
        pw = PasswordGenerator.generate(length=16)
        assert any(c.isupper() for c in pw)
        assert any(c.islower() for c in pw)
        assert any(c.isdigit() for c in pw)
        assert any(c in PasswordGenerator.SPECIAL for c in pw)

    def test_uppercase_only(self):
        pw = PasswordGenerator.generate(
            length=10, include_uppercase=True, include_lowercase=False,
            include_digits=False, include_special=False
        )
        assert all(c.isupper() for c in pw)

    def test_no_types_raises(self):
        with pytest.raises(ValueError):
            PasswordGenerator.generate(
                include_uppercase=False, include_lowercase=False,
                include_digits=False, include_special=False
            )

    def test_randomness(self):
        passwords = {PasswordGenerator.generate() for _ in range(20)}
        assert len(passwords) == 20  # All unique


class TestMemorablePassword:
    def test_generates_string(self):
        pw = PasswordGenerator.generate_memorable()
        assert isinstance(pw, str)
        assert len(pw) > 10

    def test_contains_separator(self):
        pw = PasswordGenerator.generate_memorable(separator="-")
        assert "-" in pw

    def test_word_count_validation(self):
        with pytest.raises(ValueError):
            PasswordGenerator.generate_memorable(num_words=1)
        with pytest.raises(ValueError):
            PasswordGenerator.generate_memorable(num_words=5)


class TestStrengthValidation:
    def test_strong_password(self):
        result = PasswordGenerator.validate_password_strength("MyStr0ng!Pass")
        assert result["strength"] == "Strong"
        assert result["meets_complexity"]

    def test_weak_password(self):
        result = PasswordGenerator.validate_password_strength("abc")
        assert result["strength"] == "Weak"
        assert not result["meets_complexity"]

    def test_medium_password(self):
        result = PasswordGenerator.validate_password_strength("Abcdefgh12")
        assert result["has_uppercase"]
        assert result["has_lowercase"]
        assert result["has_digits"]
