"""
Main application router for Secure Vault GUI.
"""

import tkinter as tk
from tkinter import messagebox
import customtkinter as ctk
import logging
from typing import Optional

from secure_vault.core.vault import SecureVault, setup_logging
from secure_vault.ui.theme import *

logger = logging.getLogger(__name__)


class SecureVaultUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Secure Vault")
        self.root.geometry("1120x760")
        self.root.minsize(960, 660)
        self.root.configure(bg=BG_DARK)

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.vault: Optional[SecureVault] = None
        self.current_frame: Optional[ctk.CTkFrame] = None
        self.active_category: str = "All"
        self.selected_vault_username: Optional[str] = None
        self._session_check_id = None
        setup_logging()
        
        from secure_vault.ui.screens.welcome_screen import WelcomeScreen
        self.show_screen(WelcomeScreen)

    def show_screen(self, screen_class, *args, **kwargs):
        """Clear current frame and load a new screen."""
        self.clear_frame()
        self.current_frame = ctk.CTkFrame(self.root, fg_color=BG_DARK)
        self.current_frame.pack(fill="both", expand=True)
        # Instantiate the screen, passing app instance and current frame container
        screen_class(self, self.current_frame, *args, **kwargs)

    def clear_frame(self):
        if self.current_frame:
            self.current_frame.destroy()

    def _start_session_monitor(self):
        """Start periodic session timeout check."""
        if self._session_check_id:
            self.root.after_cancel(self._session_check_id)
        self._check_session()

    def _check_session(self):
        """Check if session has expired and auto-lock if so."""
        if self.vault and self.vault.is_unlocked and self.vault.session.check_activity():
            self.lock_vault()
            messagebox.showwarning("Session Expired", "Vault locked due to inactivity.")
            return
        self._session_check_id = self.root.after(10000, self._check_session)  # Check every 10s

    def lock_vault(self):
        """Locks the vault and redirects to welcome screen."""
        if self.vault:
            self.vault.lock_vault()
        self.active_category = "All"
        from secure_vault.ui.screens.welcome_screen import WelcomeScreen
        self.show_screen(WelcomeScreen)

    def _cats(self):
        from secure_vault.core.vault_storage import CATEGORIES
        if self.vault and self.vault.vault_storage:
            return self.vault.vault_storage.get_all_categories()
        return list(CATEGORIES)

    def _labels(self, cat):
        from secure_vault.core.vault_storage import DEFAULT_CATEGORY_LABELS
        if self.vault and self.vault.vault_storage:
            return self.vault.vault_storage.get_labels_for_category(cat)
        return list(DEFAULT_CATEGORY_LABELS.get(cat, []))
