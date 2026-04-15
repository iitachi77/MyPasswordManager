import customtkinter as ctk
from tkinter import messagebox, filedialog
import logging

from secure_vault.ui.theme import *
from secure_vault.core.vault import SecureVault, VaultException

logger = logging.getLogger(__name__)

class RecoveryScreen:
    def __init__(self, app, frame: ctk.CTkFrame, info: dict):
        self.app = app
        self.frame = frame

        c = ctk.CTkFrame(self.frame, fg_color="transparent")
        c.place(relx=.5, rely=.42, anchor="center")

        ctk.CTkLabel(c, text="Save Your Recovery Code", font=(FONT, 24, "bold"), text_color=ORANGE).pack(pady=(0, 8))
        ctk.CTkLabel(c, text="This is your ONLY way to recover if you forget your master password.\nStore it in a secure offline location.",
                     font=(FONT, 10), text_color=ORANGE, justify="center").pack(pady=(0, 16))

        self.code = info.get("emergency_recovery_code", "")
        box = ctk.CTkTextbox(c, height=56, width=620, font=(MONO, 10), fg_color=BG_INPUT, corner_radius=10)
        box.pack(pady=8)
        box.insert("1.0", self.code)
        box.configure(state="disabled")

        br = ctk.CTkFrame(c, fg_color="transparent"); br.pack(pady=6)
        ctk.CTkButton(br, text="Copy", command=self.cp, width=120, corner_radius=10, fg_color=BG_CARD, hover_color=BG_CARD_HOVER).pack(side="left", padx=4)
        ctk.CTkButton(br, text="Export", command=self.ex, width=120, corner_radius=10, fg_color=BG_CARD, hover_color=BG_CARD_HOVER).pack(side="left", padx=4)

        from secure_vault.ui.screens.dashboard_screen import DashboardScreen
        ctk.CTkButton(c, text="I've Saved It - Continue", command=lambda: self.app.show_screen(DashboardScreen),
                       width=280, height=44, font=(FONT, 13), corner_radius=12,
                       fg_color=ACCENT, hover_color=ACCENT_HOVER).pack(pady=24)

    def cp(self):
        self.app.vault.clipboard.copy_to_clipboard(self.code)
        messagebox.showinfo("Copied", "Copied!")

    def ex(self):
        fn = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")])
        if fn:
            self.app.vault.recovery_manager.emergency_kit.export_recovery_kit(fn)
            messagebox.showinfo("OK", f"Saved to {fn}")


class RecoveryUnlockScreen:
    def __init__(self, app, frame: ctk.CTkFrame):
        self.app = app
        self.frame = frame

        c = ctk.CTkFrame(self.frame, fg_color="transparent")
        c.place(relx=.5, rely=.42, anchor="center")

        ctk.CTkLabel(c, text="Recover Access", font=(FONT, 24, "bold"), text_color=ORANGE).pack(pady=(0, 8))
        ctk.CTkLabel(c, text="Enter your Emergency Recovery Code", font=(FONT, 11), text_color=TEXT_DIM).pack(pady=(0, 16))

        self.re = ctk.CTkTextbox(c, height=72, width=520, font=(MONO, 11), fg_color=BG_INPUT, corner_radius=10)
        self.re.pack(pady=8)

        bf = ctk.CTkFrame(c, fg_color="transparent"); bf.pack(pady=12)
        ctk.CTkButton(bf, text="Unlock", command=self.go, width=140, height=44, corner_radius=10,
                       fg_color=ORANGE, hover_color="#d97706").pack(side="left", padx=6)
        
        from secure_vault.ui.screens.auth_screen import SelectVaultScreen
        ctk.CTkButton(bf, text="Back", command=lambda: self.app.show_screen(SelectVaultScreen), width=140, height=44,
                       corner_radius=10, fg_color=BG_CARD, hover_color=BG_CARD_HOVER).pack(side="left", padx=6)

    def go(self):
        code = self.re.get("1.0", "end-1c").strip()
        if not code:
            messagebox.showerror("Error", "Enter code")
            return
        try:
            self.app.vault = SecureVault()
            if self.app.vault.unlock_vault_with_recovery(code):
                messagebox.showinfo("Success", "Vault unlocked! Set a new master password.")
                self.app.show_screen(ResetPasswordRecoveryScreen)
            else:
                messagebox.showerror("Error", "Invalid recovery code")
        except VaultException as e:
            messagebox.showerror("Error", e.message)
        except Exception as e:
            logger.error(f"Recovery failed: {e}", exc_info=True)
            messagebox.showerror("Error", "An unexpected error occurred")


class ResetPasswordRecoveryScreen:
    def __init__(self, app, frame: ctk.CTkFrame):
        self.app = app
        self.frame = frame

        c = ctk.CTkFrame(self.frame, fg_color="transparent")
        c.place(relx=.5, rely=.38, anchor="center")

        ctk.CTkLabel(c, text="Set New Master Password", font=(FONT, 24, "bold"), text_color=ORANGE).pack(pady=(0, 8))
        ctk.CTkLabel(c, text="Your vault is unlocked. Set a new password to continue.", font=(FONT, 11), text_color=TEXT_DIM).pack(pady=(4, 4))
        ctk.CTkLabel(c, text="10+ chars, 1 UPPERCASE, 1 special char (!@#$%)", font=(FONT, 9), text_color=TEXT_DIM).pack(pady=(0, 16))

        self.np = ctk.CTkEntry(c, show="\u2022", width=360, height=44, font=(FONT, 13), corner_radius=10, fg_color=BG_INPUT, border_color=BORDER, placeholder_text="New Password")
        self.np.pack(pady=4)
        self.cp = ctk.CTkEntry(c, show="\u2022", width=360, height=44, font=(FONT, 13), corner_radius=10, fg_color=BG_INPUT, border_color=BORDER, placeholder_text="Confirm")
        self.cp.pack(pady=4)
        self.sl = ctk.CTkLabel(c, text="", font=(FONT, 10))
        self.sl.pack(pady=4)

        self.np.bind("<KeyRelease>", self.upd)

        ctk.CTkButton(c, text="Set Password", command=self.go, width=200, height=44, corner_radius=12,
                       fg_color=ORANGE, hover_color="#d97706", font=(FONT, 13)).pack(pady=16)

    def upd(self, *_):
        p = self.np.get()
        if not p:
            self.sl.configure(text="")
            return
        valid, msg = self.app.vault.validate_master_password(p)
        if valid:
            self.sl.configure(text=msg, text_color=GREEN if len(p) >= 12 else TEXT_DIM)
        else:
            self.sl.configure(text=msg, text_color=RED)

    def go(self):
        p, conf = self.np.get(), self.cp.get()
        valid, msg = self.app.vault.validate_master_password(p)
        if not valid:
            self.sl.configure(text=msg, text_color=RED)
            return
        if p != conf:
            self.sl.configure(text="Passwords don't match", text_color=RED)
            return
        if self.app.vault.force_reset_master_password(p):
            messagebox.showinfo("Success", "Password reset! Use it to log in next time.")
            from secure_vault.ui.screens.dashboard_screen import DashboardScreen
            self.app.show_screen(DashboardScreen)
        else:
            self.sl.configure(text="Reset failed", text_color=RED)
