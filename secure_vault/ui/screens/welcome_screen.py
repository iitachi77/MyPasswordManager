import customtkinter as ctk
from secure_vault.ui.theme import *

class WelcomeScreen:
    def __init__(self, app, frame: ctk.CTkFrame):
        self.app = app
        self.frame = frame

        # Center container
        c = ctk.CTkFrame(self.frame, fg_color="transparent")
        c.place(relx=0.5, rely=0.45, anchor="center")

        # Logo area
        logo_ring = ctk.CTkFrame(c, width=80, height=80, corner_radius=40, fg_color=ACCENT)
        logo_ring.pack(pady=(0, 20))
        logo_ring.pack_propagate(False)
        ctk.CTkLabel(logo_ring, text="SV", font=(FONT, 28, "bold"), text_color="white").place(relx=.5, rely=.5, anchor="center")

        ctk.CTkLabel(c, text="Secure Vault", font=(FONT, 32, "bold"), text_color=TEXT).pack()
        ctk.CTkLabel(c, text="Server & Credential Manager", font=(FONT, 13), text_color=TEXT_DIM).pack(pady=(4, 30))

        from secure_vault.ui.screens.auth_screen import CreateVaultScreen, SelectVaultScreen

        ctk.CTkButton(c, text="Create New Vault", command=lambda: self.app.show_screen(CreateVaultScreen),
                       width=260, height=48, font=(FONT, 14), corner_radius=12,
                       fg_color=ACCENT, hover_color=ACCENT_HOVER).pack(pady=6)
        ctk.CTkButton(c, text="Open Existing Vault", command=lambda: self.app.show_screen(SelectVaultScreen),
                       width=260, height=48, font=(FONT, 14), corner_radius=12,
                       fg_color=BG_CARD, hover_color=BG_CARD_HOVER, border_width=1, border_color=BORDER).pack(pady=6)

        ctk.CTkLabel(self.frame, text="AES-256-GCM    Argon2id    Zero-Knowledge    Email Sharing",
                     font=(FONT, 9), text_color=TEXT_FAINT).pack(side="bottom", pady=16)
