"""Tests for encryption module — AES-GCM, ChaCha20, nonce tracking."""

import os
import sys
import secrets
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from secure_vault.crypto.encryption import EncryptionManager


class TestAESGCM:
    def test_encrypt_decrypt_roundtrip(self):
        em = EncryptionManager("aes-256-gcm")
        key = secrets.token_bytes(32)
        plaintext = b"Hello, Secure Vault!"
        ct, nonce, tag = em.encrypt_aes_gcm(plaintext, key)
        result = em.decrypt_aes_gcm(ct, key, nonce, tag)
        assert result == plaintext

    def test_different_nonces_each_call(self):
        em = EncryptionManager("aes-256-gcm")
        key = secrets.token_bytes(32)
        _, n1, _ = em.encrypt_aes_gcm(b"data1", key)
        _, n2, _ = em.encrypt_aes_gcm(b"data2", key)
        assert n1 != n2

    def test_tampered_ciphertext_fails(self):
        em = EncryptionManager("aes-256-gcm")
        key = secrets.token_bytes(32)
        ct, nonce, tag = em.encrypt_aes_gcm(b"secret data", key)
        tampered = bytearray(ct)
        tampered[0] ^= 0xFF
        with pytest.raises(Exception):
            em.decrypt_aes_gcm(bytes(tampered), key, nonce, tag)

    def test_wrong_key_fails(self):
        em = EncryptionManager("aes-256-gcm")
        key1 = secrets.token_bytes(32)
        key2 = secrets.token_bytes(32)
        ct, nonce, tag = em.encrypt_aes_gcm(b"secret", key1)
        with pytest.raises(Exception):
            em.decrypt_aes_gcm(ct, key2, nonce, tag)

    def test_associated_data(self):
        em = EncryptionManager("aes-256-gcm")
        key = secrets.token_bytes(32)
        aad = b"context info"
        ct, nonce, tag = em.encrypt_aes_gcm(b"payload", key, aad)
        result = em.decrypt_aes_gcm(ct, key, nonce, tag, aad)
        assert result == b"payload"

    def test_wrong_associated_data_fails(self):
        em = EncryptionManager("aes-256-gcm")
        key = secrets.token_bytes(32)
        ct, nonce, tag = em.encrypt_aes_gcm(b"payload", key, b"correct")
        with pytest.raises(Exception):
            em.decrypt_aes_gcm(ct, key, nonce, tag, b"wrong")

    def test_invalid_key_size(self):
        em = EncryptionManager("aes-256-gcm")
        with pytest.raises(ValueError):
            em.encrypt_aes_gcm(b"data", b"short")

    def test_nonce_tracking(self):
        em = EncryptionManager("aes-256-gcm")
        key = secrets.token_bytes(32)
        em.encrypt_aes_gcm(b"a", key)
        em.encrypt_aes_gcm(b"b", key)
        assert len(em._used_nonces) == 2


class TestChaCha20:
    def test_encrypt_decrypt_roundtrip(self):
        em = EncryptionManager("xchacha20-poly1305")
        key = secrets.token_bytes(32)
        plaintext = b"ChaCha20 test data"
        ct, nonce, tag = em.encrypt_chacha20(plaintext, key)
        result = em.decrypt_chacha20(ct, key, nonce, tag)
        assert result == plaintext


class TestGenericInterface:
    def test_aes_via_generic(self):
        em = EncryptionManager("aes-256-gcm")
        key = secrets.token_bytes(32)
        ct, n, t = em.encrypt(b"generic", key)
        assert em.decrypt(ct, key, n, t) == b"generic"

    def test_chacha_via_generic(self):
        em = EncryptionManager("xchacha20-poly1305")
        key = secrets.token_bytes(32)
        ct, n, t = em.encrypt(b"generic", key)
        assert em.decrypt(ct, key, n, t) == b"generic"

    def test_unsupported_cipher(self):
        with pytest.raises(ValueError):
            EncryptionManager("aes-128-cbc")
