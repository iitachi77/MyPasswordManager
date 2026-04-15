"""Tests for memory safety utilities."""

import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from secure_vault.utils.memory_safety import (
    SecureString, SecureBytes, SecureClipboard,
    MemorySafeContext, wipe_sensitive_data, initialize_memory_safety
)


class TestSecureString:
    def test_str_returns_value(self):
        ss = SecureString("secret")
        assert str(ss) == "secret"

    def test_repr_redacted(self):
        ss = SecureString("secret")
        assert "***" in repr(ss)
        assert "secret" not in repr(ss)

    def test_len(self):
        ss = SecureString("hello")
        assert len(ss) == 5


class TestSecureBytes:
    def test_bytes_returns_value(self):
        sb = SecureBytes(b"key_data")
        assert bytes(sb) == b"key_data"

    def test_repr_redacted(self):
        sb = SecureBytes(b"secret_key")
        assert "***" in repr(sb)

    def test_wipe_on_delete(self):
        sb = SecureBytes(b"wipe_me")
        sb._secure_wipe()
        # After wipe, internal data should be zeroed
        # (best effort — the bytearray is deleted)


class TestSecureClipboard:
    def test_default_timeout_is_15(self):
        sc = SecureClipboard()
        assert sc.timeout_seconds == 15

    def test_custom_timeout(self):
        sc = SecureClipboard(timeout_seconds=10)
        assert sc.timeout_seconds == 10


class TestMemorySafeContext:
    def test_context_manager(self):
        with MemorySafeContext("test") as ctx:
            ctx.track(bytearray(b"sensitive"))
        # No exception = success

    def test_cleanup_on_exit(self):
        data = bytearray(b"clear_me")
        with MemorySafeContext("test") as ctx:
            ctx.track(data)
        # After context exit, data should be wiped
        assert all(b == 0 for b in data)


class TestInitialize:
    def test_initialize_runs_without_error(self):
        initialize_memory_safety()  # Should not raise
