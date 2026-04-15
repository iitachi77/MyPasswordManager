import customtkinter as ctk
from tkinter import messagebox

from secure_vault.ui.theme import *

class DashboardScreen:
    def __init__(self, app, frame: ctk.CTkFrame):
        self.app = app
        self.frame = frame

        if self.app.vault:
            self.app.vault.session.reset_timer()
            self.app._start_session_monitor()

        # ── Sidebar ──
        sb = ctk.CTkFrame(self.frame, width=210, corner_radius=0, fg_color=BG_SIDEBAR)
        sb.pack(side="left", fill="y"); sb.pack_propagate(False)

        # Sidebar header
        hdr = ctk.CTkFrame(sb, fg_color="transparent", height=70)
        hdr.pack(fill="x"); hdr.pack_propagate(False)
        ctk.CTkLabel(hdr, text="Secure Vault", font=(FONT, 15, "bold"), text_color=TEXT).pack(pady=(18, 2))
        ctk.CTkLabel(hdr, text="Credential Manager", font=(FONT, 9), text_color=TEXT_FAINT).pack()

        sep = ctk.CTkFrame(sb, height=1, fg_color=BORDER); sep.pack(fill="x", padx=12, pady=8)

        cat_scroll = ctk.CTkScrollableFrame(sb, fg_color="transparent", scrollbar_button_color=BORDER)
        cat_scroll.pack(fill="both", expand=True)

        self.category_buttons = {}
        cats = ["All"] + self.app._cats()
        for cat in cats:
            icon = CATEGORY_ICONS.get(cat, "*")
            is_active = cat == self.app.active_category
            btn = ctk.CTkButton(
                cat_scroll, text=f"  {icon}   {cat}", anchor="w",
                font=(FONT, 12), height=36, corner_radius=8,
                fg_color=ACCENT if is_active else "transparent",
                hover_color=ACCENT_HOVER if is_active else BG_CARD_HOVER,
                text_color="white" if is_active else TEXT_DIM,
                command=lambda c=cat: self._select_category(c)
            )
            btn.pack(fill="x", padx=8, pady=1)
            self.category_buttons[cat] = btn

        ctk.CTkButton(cat_scroll, text="  +  Add Category", anchor="w", font=(FONT, 11), height=30,
                       corner_radius=8, fg_color="transparent", hover_color=BG_CARD_HOVER,
                       text_color=TEXT_FAINT, command=self._add_custom_category).pack(fill="x", padx=8, pady=(6, 2))

        sep2 = ctk.CTkFrame(sb, height=1, fg_color=BORDER); sep2.pack(fill="x", padx=12, pady=8)
        
        from secure_vault.ui.screens.settings_screen import SettingsScreen
        ctk.CTkButton(sb, text="Settings", fg_color=BG_CARD, hover_color=BG_CARD_HOVER, height=34,
                       corner_radius=8, command=lambda: self.app.show_screen(SettingsScreen)).pack(fill="x", padx=10, pady=2)
        ctk.CTkButton(sb, text="Lock Vault", fg_color=RED, hover_color=RED_HOVER, height=34,
                       corner_radius=8, command=self.app.lock_vault).pack(fill="x", padx=10, pady=(2, 14))

        # ── Content ──
        self.content_area = ctk.CTkFrame(self.frame, fg_color=BG_DARK)
        self.content_area.pack(side="left", fill="both", expand=True)
        self._build_content()

    def _add_custom_category(self):
        d = ctk.CTkInputDialog(text="Category name:", title="New Category")
        n = d.get_input()
        if n and n.strip():
            self.app.vault.vault_storage.add_custom_category(n.strip())
            self.app.show_screen(DashboardScreen)

    def _select_category(self, cat):
        self.app.active_category = cat
        for c, btn in self.category_buttons.items():
            active = c == cat
            btn.configure(fg_color=ACCENT if active else "transparent",
                          hover_color=ACCENT_HOVER if active else BG_CARD_HOVER,
                          text_color="white" if active else TEXT_DIM)
        self._build_content()

    def _build_content(self):
        for w in self.content_area.winfo_children():
            w.destroy()

        # Top bar
        top = ctk.CTkFrame(self.content_area, fg_color=BG_CARD, height=56, corner_radius=0)
        top.pack(fill="x"); top.pack_propagate(False)

        title = "All Credentials" if self.app.active_category == "All" else self.app.active_category
        ctk.CTkLabel(top, text=title, font=(FONT, 17, "bold"), text_color=TEXT).pack(side="left", padx=18)

        self.search_var = ctk.StringVar()
        ctk.CTkEntry(top, textvariable=self.search_var, width=240, height=34, corner_radius=8,
                      fg_color=BG_INPUT, border_color=BORDER, placeholder_text="Search...").pack(side="right", padx=12, pady=11)
        self.search_var.trace_add("write", lambda *_: self._refresh_list())

        from secure_vault.ui.screens.credential_screen import AddCredentialScreen
        ctk.CTkButton(top, text="+ Add", width=80, height=34, corner_radius=8,
                       fg_color=ACCENT, hover_color=ACCENT_HOVER,
                       command=lambda: self.app.show_screen(AddCredentialScreen)).pack(side="right", pady=11)

        entries = self._filtered()
        ctk.CTkLabel(self.content_area, text=f"{len(entries)} credential{'s' if len(entries) != 1 else ''}",
                     font=(FONT, 10), text_color=TEXT_FAINT).pack(anchor="w", padx=18, pady=(10, 4))

        self.list_frame = ctk.CTkScrollableFrame(self.content_area, fg_color="transparent")
        self.list_frame.pack(fill="both", expand=True, padx=10, pady=(0, 8))
        self._populate(entries)

    def _filtered(self):
        entries = self.app.vault.list_entries() if self.app.active_category == "All" else self.app.vault.list_entries_by_category(self.app.active_category)
        q = self.search_var.get().lower() if hasattr(self, 'search_var') else ""
        if q:
            entries = [e for e in entries if q in e["label"].lower() or q in e["username"].lower() or q in e.get("url","").lower()]
        return entries

    def _refresh_list(self):
        for w in self.list_frame.winfo_children(): w.destroy()
        self._populate(self._filtered())

    def _populate(self, entries):
        if not entries:
            ctk.CTkLabel(self.list_frame, text="No credentials found.", font=(FONT, 13), text_color=TEXT_FAINT).pack(pady=50)
            return
        for e in entries:
            self._card(e)

    def _card(self, entry):
        card = ctk.CTkFrame(self.list_frame, fg_color=BG_CARD, corner_radius=10, border_width=1, border_color=BORDER)
        card.pack(fill="x", pady=3, padx=4)

        info = ctk.CTkFrame(card, fg_color="transparent")
        info.pack(side="left", fill="both", expand=True, padx=14, pady=10)

        tr = ctk.CTkFrame(info, fg_color="transparent"); tr.pack(anchor="w", fill="x")
        ctk.CTkLabel(tr, text=entry["label"], font=(FONT, 13, "bold"), text_color=TEXT).pack(side="left")

        cat = entry.get("category", "Other")
        if cat and cat != "Other":
            ctk.CTkLabel(tr, text=f" {cat} ", font=(FONT, 9), fg_color=BG_INPUT, corner_radius=6,
                          text_color=CYAN).pack(side="left", padx=(10, 0))

        ctk.CTkLabel(info, text=entry['username'], font=(FONT, 10), text_color=TEXT_DIM).pack(anchor="w")
        if entry.get("url"):
            ctk.CTkLabel(info, text=entry["url"], font=(FONT, 9), text_color=ACCENT).pack(anchor="w")

        acts = ctk.CTkFrame(card, fg_color="transparent"); acts.pack(side="right", padx=10, pady=8)
        
        from secure_vault.ui.screens.credential_screen import EditCredentialScreen
        from secure_vault.ui.screens.email_screen import EmailDialogScreen

        for txt, clr, hov, cmd in [
            ("Copy", ACCENT, ACCENT_HOVER, lambda eid=entry["id"]: self._copy_pw(eid)),
            ("Email", GREEN, GREEN_HOVER, lambda eid=entry["id"]: EmailDialogScreen(self.app, eid)),
            ("Edit", BG_CARD_HOVER, BORDER, lambda eid=entry["id"]: self.app.show_screen(EditCredentialScreen, eid)),
            ("Del", RED, RED_HOVER, lambda eid=entry["id"], lbl=entry["label"]: self._del(eid, lbl)),
        ]:
            ctk.CTkButton(acts, text=txt, width=56, height=28, font=(FONT, 10), corner_radius=6,
                           fg_color=clr, hover_color=hov, command=cmd).pack(side="left", padx=2)

    def _copy_pw(self, eid):
        self.app.vault.get_password(eid)
        if self.app.vault:
            self.app.vault.session.reset_timer()
        messagebox.showinfo("Copied", "Password copied (auto-clears in 15s)")

    def _del(self, eid, lbl):
        if messagebox.askyesno("Delete", f"Delete '{lbl}'?"):
            self.app.vault.delete_entry(eid)
            self._build_content()
