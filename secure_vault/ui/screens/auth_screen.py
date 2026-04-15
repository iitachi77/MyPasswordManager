import customtkinter as ctk
from tkinter import messagebox
from typing import Optional
import logging

from secure_vault.ui.theme import *
from secure_vault.core.vault import SecureVault, VaultException

logger = logging.getLogger(__name__)

class CreateVaultScreen:
    def __init__(self, app, frame: ctk.CTkFrame):
        self.app = app
        self.frame = frame

        c = ctk.CTkFrame(self.frame, fg_color="transparent")
        c.place(relx=0.5, rely=0.43, anchor="center")

        ctk.CTkLabel(c, text="Create New Vault", font=(FONT, 26, "bold"), text_color=TEXT).pack(pady=(0, 8))
        ctk.CTkLabel(c, text="Set a username and strong master password\n10+ chars, 1 UPPERCASE, 1 special char (!@#$%)",
                     font=(FONT, 10), text_color=TEXT_DIM, justify="center").pack(pady=(0, 20))

        self.un = ctk.CTkEntry(c, width=360, height=44, font=(FONT, 13), corner_radius=10,
                           fg_color=BG_INPUT, border_color=BORDER, placeholder_text="Username (3+ chars)")
        self.un.pack(pady=4)

        self.pw = ctk.CTkEntry(c, show="\u2022", width=360, height=44, font=(FONT, 13), corner_radius=10,
                           fg_color=BG_INPUT, border_color=BORDER, placeholder_text="Master Password")
        self.pw.pack(pady=4)
        self.cf = ctk.CTkEntry(c, show="\u2022", width=360, height=44, font=(FONT, 13), corner_radius=10,
                           fg_color=BG_INPUT, border_color=BORDER, placeholder_text="Confirm Password")
        self.cf.pack(pady=4)

        self.sl = ctk.CTkLabel(c, text="", font=(FONT, 10))
        self.sl.pack(pady=(2, 12))

        self.pw.bind("<KeyRelease>", self.update_password_strength)

        bf = ctk.CTkFrame(c, fg_color="transparent"); bf.pack(pady=8)
        ctk.CTkButton(bf, text="Create", command=self.create_vault, width=140, height=44, corner_radius=10,
                       fg_color=ACCENT, hover_color=ACCENT_HOVER).pack(side="left", padx=6)
        
        from secure_vault.ui.screens.welcome_screen import WelcomeScreen
        ctk.CTkButton(bf, text="Back", command=lambda: self.app.show_screen(WelcomeScreen), width=140, height=44,
                       corner_radius=10, fg_color=BG_CARD, hover_color=BG_CARD_HOVER).pack(side="left", padx=6)

    def update_password_strength(self, *_):
        p = self.pw.get()
        if len(p) < 10:
            self.sl.configure(text="Weak - needs 10+ characters", text_color=RED)
        else:
            has_upper = any(c.isupper() for c in p)
            has_special = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in p)
            
            if not has_upper and not has_special:
                self.sl.configure(text="Missing: uppercase letter + special char", text_color=RED)
            elif not has_upper:
                self.sl.configure(text="Missing: uppercase letter (A-Z)", text_color=ORANGE)
            elif not has_special:
                self.sl.configure(text="Missing: special char (!@#$%^&*)", text_color=ORANGE)
            else:
                if len(p) < 16:
                    self.sl.configure(text="Strong \u2713", text_color=GREEN)
                else:
                    self.sl.configure(text="Very Strong \u2713\u2713", text_color=GREEN)

    def create_vault(self):
        u = self.un.get().strip()
        p = self.pw.get()
        
        if not u:
            messagebox.showerror("Error", "Enter username")
            return
        if len(u) < 3:
            messagebox.showerror("Error", "Username must be 3+ characters")
            return
        if p != self.cf.get():
            messagebox.showerror("Error", "Passwords do not match")
            return
        
        try:
            temp_vault = SecureVault()
            is_valid, msg = temp_vault.validate_master_password(p)
            if not is_valid:
                messagebox.showerror("Invalid Password", msg)
                return
            
            self.app.vault = SecureVault()
            r = self.app.vault.create_new_vault(u, p)
            from secure_vault.ui.screens.recovery_screen import RecoveryScreen
            self.app.show_screen(RecoveryScreen, info=r)
        except VaultException as e:
            messagebox.showerror("Error", e.message)
        except Exception as e:
            logger.error(f"Vault creation failed: {e}", exc_info=True)
            messagebox.showerror("Error", "An unexpected error occurred. Check logs.")


class SelectVaultScreen:
    def __init__(self, app, frame: ctk.CTkFrame):
        self.app = app
        self.frame = frame

        c = ctk.CTkFrame(self.frame, fg_color="transparent")
        c.place(relx=0.5, rely=0.42, anchor="center")

        ctk.CTkLabel(c, text="Select Vault", font=(FONT, 26, "bold"), text_color=TEXT).pack(pady=(0, 20))
        ctk.CTkLabel(c, text="Choose an existing vault or create new", font=(FONT, 11), text_color=TEXT_DIM).pack(pady=(0, 16))

        try:
            vault = SecureVault()
            available = vault.list_available_vaults()
            
            from secure_vault.ui.screens.welcome_screen import WelcomeScreen

            if not available:
                ctk.CTkLabel(c, text="No vaults found", font=(FONT, 12), text_color=TEXT_DIM).pack(pady=20)
                ctk.CTkButton(c, text="Create New Vault", command=lambda: self.app.show_screen(CreateVaultScreen),
                             width=200, height=40, corner_radius=10, fg_color=ACCENT, 
                             hover_color=ACCENT_HOVER).pack(pady=10)
                ctk.CTkButton(c, text="Back", command=lambda: self.app.show_screen(WelcomeScreen),
                             width=200, height=40, corner_radius=10, fg_color=BG_CARD,
                             hover_color=BG_CARD_HOVER).pack(pady=6)
                return

            vault_frame = ctk.CTkScrollableFrame(c, width=360, height=200, fg_color=BG_CARD, 
                                               corner_radius=10, scrollbar_button_color=BORDER)
            vault_frame.pack(pady=(0, 16))

            for vault_name in available:
                def select_vault(v=vault_name):
                    self.app.selected_vault_username = v
                    self.app.show_screen(UnlockVaultScreen)
                
                btn = ctk.CTkButton(vault_frame, text=f"  \U0001f464  {vault_name}", anchor="w",
                                  font=(FONT, 12), height=40, corner_radius=8,
                                  fg_color=BG_CARD, hover_color=ACCENT_HOVER,
                                  command=select_vault)
                btn.pack(fill="x", padx=8, pady=6)

            bf = ctk.CTkFrame(c, fg_color="transparent"); bf.pack(pady=6)
            ctk.CTkButton(bf, text="Create New", command=lambda: self.app.show_screen(CreateVaultScreen),
                         width=140, height=40, corner_radius=10, fg_color=BG_CARD,
                         hover_color=BG_CARD_HOVER).pack(side="left", padx=6)
            ctk.CTkButton(bf, text="Back", command=lambda: self.app.show_screen(WelcomeScreen),
                         width=140, height=40, corner_radius=10, fg_color=BG_CARD,
                         hover_color=BG_CARD_HOVER).pack(side="left", padx=6)

        except Exception as e:
            messagebox.showerror("Error", f"Failed to list vaults: {str(e)}")
            from secure_vault.ui.screens.welcome_screen import WelcomeScreen
            self.app.show_screen(WelcomeScreen)


class UnlockVaultScreen:
    def __init__(self, app, frame: ctk.CTkFrame):
        self.app = app
        self.frame = frame

        c = ctk.CTkFrame(self.frame, fg_color="transparent")
        c.place(relx=0.5, rely=0.42, anchor="center")

        ctk.CTkLabel(c, text=f"Unlock: {self.app.selected_vault_username}", 
                    font=(FONT, 26, "bold"), text_color=TEXT).pack(pady=(0, 20))

        self.pw = ctk.CTkEntry(c, show="\u2022", width=360, height=44, font=(FONT, 13), corner_radius=10,
                           fg_color=BG_INPUT, border_color=BORDER, placeholder_text="Master Password")
        self.pw.pack(pady=8); self.pw.focus()

        self.pw.bind("<Return>", self.login)

        bf = ctk.CTkFrame(c, fg_color="transparent"); bf.pack(pady=12)
        ctk.CTkButton(bf, text="Unlock", command=self.login, width=140, height=44, corner_radius=10,
                       fg_color=ACCENT, hover_color=ACCENT_HOVER).pack(side="left", padx=6)
        ctk.CTkButton(bf, text="Back", command=lambda: self.app.show_screen(SelectVaultScreen), width=140, height=44,
                       corner_radius=10, fg_color=BG_CARD, hover_color=BG_CARD_HOVER).pack(side="left", padx=6)

        ctk.CTkLabel(c, text="Lost your password?", font=(FONT, 10), text_color=TEXT_FAINT).pack(pady=(16, 2))
        from secure_vault.ui.screens.recovery_screen import RecoveryUnlockScreen
        ctk.CTkButton(c, text="Use Recovery Code", command=lambda: self.app.show_screen(RecoveryUnlockScreen),
                       width=200, height=36, corner_radius=10, fg_color=ORANGE, hover_color="#d97706",
                       font=(FONT, 11)).pack()

    def login(self, ev=None):
        p = self.pw.get()
        if not p:
            messagebox.showerror("Error", "Enter password")
            return
        try:
            self.app.vault = SecureVault()
            if self.app.vault.unlock_vault(self.app.selected_vault_username, p):
                from secure_vault.ui.screens.dashboard_screen import DashboardScreen
                self.app.show_screen(DashboardScreen)
            else:
                messagebox.showerror("Error", "Invalid password")
                self.pw.delete(0, "end")
        except FileNotFoundError:
            messagebox.showerror("Error", "No vault found")
        except VaultException as e:
            messagebox.showerror("Error", e.message)
        except Exception as e:
            logger.error(f"Login failed: {e}", exc_info=True)
            messagebox.showerror("Error", "An unexpected error occurred")
