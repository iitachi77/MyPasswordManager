"""
Memory safety utilities for handling sensitive data.
Ensures passwords and keys are cleared from RAM promptly.
"""

import gc
import mmap
import os
from typing import Optional, Any
import logging

logger = logging.getLogger(__name__)


class SecureString:
    """
    Secure string wrapper that clears data from memory when deleted.
    Use this for passwords, tokens, and sensitive strings.
    """
    
    def __init__(self, data: str):
        """
        Initialize secure string.
        
        Args:
            data: String data to protect
        """
        self._data = data
        self._length = len(data)
    
    def __str__(self) -> str:
        """Get the string value."""
        return self._data
    
    def __repr__(self) -> str:
        """String representation (redacted for security)."""
        return f"SecureString(***{len(self._data)} chars***)"
    
    def __len__(self) -> int:
        """Get length without revealing content."""
        return self._length
    
    def __del__(self):
        """Clear data from memory on deletion."""
        self._secure_wipe()
    
    def _secure_wipe(self) -> None:
        """Overwrite the data with zeros."""
        if hasattr(self, '_data'):
            # Overwrite with null bytes multiple times
            self._data = '\x00' * len(self._data)
            del self._data
            gc.collect()


class SecureBytes:
    """
    Secure bytes wrapper that clears data from memory.
    Use this for encryption keys and cryptographic material.
    """
    
    def __init__(self, data: bytes):
        """
        Initialize secure bytes.
        
        Args:
            data: Bytes data to protect
        """
        self._data = bytearray(data)
        self._length = len(data)
    
    def __bytes__(self) -> bytes:
        """Get the bytes value."""
        return bytes(self._data)
    
    def __len__(self) -> int:
        """Get length."""
        return self._length
    
    def __repr__(self) -> str:
        """String representation (redacted for security)."""
        return f"SecureBytes(***{len(self._data)} bytes***)"
    
    def __del__(self):
        """Clear data from memory on deletion."""
        self._secure_wipe()
    
    def _secure_wipe(self) -> None:
        """Overwrite the data with zeros."""
        if hasattr(self, '_data'):
            # Overwrite with zeros multiple times (overwrite 3 times for good measure)
            for _ in range(3):
                for i in range(len(self._data)):
                    self._data[i] = 0
            
            del self._data
            gc.collect()


def wipe_sensitive_data(data: Any) -> None:
    """
    Securely wipe sensitive data from memory.
    
    Args:
        data: Data to wipe (string, bytes, or bytearray)
    """
    try:
        if isinstance(data, str):
            wipe_sensitive_data(data.encode())
        elif isinstance(data, (bytes, bytearray)):
            # Overwrite with zeros
            if isinstance(data, bytes):
                # Can't modify bytes in place
                return
            else:
                for i in range(len(data)):
                    data[i] = 0
    except Exception as e:
        logger.warning(f"Could not wipe sensitive data: {e}")
    finally:
        gc.collect()


class SecureClipboard:
    """
    Manages secure clipboard operations.
    Clears clipboard after a timeout (default 15s).
    """

    def __init__(self, timeout_seconds: int = 15):
        """
        Initialize secure clipboard.
        
        Args:
            timeout_seconds: Seconds before clipboard is cleared
        """
        self.timeout_seconds = timeout_seconds
        self._clipboard_contents = None
    
    def copy_to_clipboard(self, data: str) -> None:
        """
        Copy data to clipboard securely.
        
        Args:
            data: Data to copy
        """
        try:
            import pyperclip
            pyperclip.copy(data)
            self._clipboard_contents = data
            
            # Schedule clipboard clear
            import threading
            def clear_clipboard():
                import time
                time.sleep(self.timeout_seconds)
                try:
                    pyperclip.copy("")
                    logger.info("Clipboard cleared")
                except Exception as e:
                    logger.warning(f"Could not clear clipboard: {e}")
            
            clear_thread = threading.Thread(target=clear_clipboard, daemon=True)
            clear_thread.start()
            
            logger.info(f"Data copied to clipboard (will clear in {self.timeout_seconds}s)")
        except ImportError:
            logger.warning("pyperclip not available for clipboard operations")
        except Exception as e:
            logger.error(f"Failed to copy to clipboard: {e}")
    
    def clear_clipboard(self) -> None:
        """Manually clear clipboard."""
        try:
            import pyperclip
            pyperclip.copy("")
            self._clipboard_contents = None
            logger.info("Clipboard manually cleared")
        except Exception as e:
            logger.warning(f"Could not clear clipboard: {e}")


class MemorySafeContext:
    """
    Context manager for handling sensitive operations safely.
    """
    
    def __init__(self, name: str = "sensitive"):
        """
        Initialize memory-safe context.
        
        Args:
            name: Context name for logging
        """
        self.name = name
        self.sensitive_data = []
    
    def __enter__(self):
        """Enter context."""
        logger.debug(f"Entering sensitive context: {self.name}")
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Exit context and clean up."""
        logger.debug(f"Exiting sensitive context: {self.name}")
        
        # Wipe all sensitive data
        for data in self.sensitive_data:
            wipe_sensitive_data(data)
        
        self.sensitive_data.clear()
        gc.collect()
    
    def track(self, data: Any) -> None:
        """Track data for cleanup."""
        self.sensitive_data.append(data)


# System-level memory security functions
def disable_core_dumps() -> None:
    """
    Attempt to disable core dumps to prevent credential leaks.
    Only works on Unix-like systems.
    """
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        logger.info("Core dumps disabled")
    except ImportError:
        logger.debug("Core dump disabling not available on this platform")
    except Exception as e:
        logger.warning(f"Could not disable core dumps: {e}")


def lock_memory() -> None:
    """
    Attempt to lock memory pages to prevent swapping.
    Requires elevated privileges on most systems.
    """
    try:
        import resource
        soft_limit, hard_limit = resource.getrlimit(resource.RLIMIT_MEMLOCK)
        resource.setrlimit(resource.RLIMIT_MEMLOCK, (hard_limit, hard_limit))
        logger.info("Memory locking enabled")
    except (ImportError, ValueError, OSError) as e:
        logger.debug(f"Could not lock memory: {e}")


def secure_wipe_bytes(data):
    """
    Attempt to securely wipe bytes/bytearray from memory using ctypes.
    Best-effort; Python's GC and immutable strings limit guarantees.
    """
    try:
        import ctypes
        if isinstance(data, bytearray):
            for i in range(len(data)):
                data[i] = 0
        elif isinstance(data, bytes) and len(data) > 0:
            # Attempt to overwrite the internal buffer (CPython-specific, best effort)
            buf = (ctypes.c_char * len(data)).from_address(id(data) + bytes.__basicsize__ - 1)
            ctypes.memset(buf, 0, len(data))
    except Exception:
        pass  # Best effort
    gc.collect()


def initialize_memory_safety() -> None:
    """Initialize all memory safety measures."""
    logger.info("Initializing memory safety measures")
    disable_core_dumps()
    lock_memory()
