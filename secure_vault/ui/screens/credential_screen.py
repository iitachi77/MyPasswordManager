import customtkinter as ctk
from tkinter import messagebox

from secure_vault.ui.theme import *

class AddCredentialScreen:
    def __init__(self, app, frame: ctk.CTkFrame):
        self.app = app
        self.frame = frame

        ctk.CTkLabel(self.frame, text="Add New Credential", font=(FONT, 22, "bold"), text_color=TEXT).pack(pady=(16, 12))

        scroll = ctk.CTkScrollableFrame(self.frame, fg_color="transparent"); scroll.pack(fill="both", expand=True, padx=16)

        form = ctk.CTkFrame(scroll, fg_color="transparent"); form.pack(fill="both", expand=True)
        left = ctk.CTkFrame(form, fg_color="transparent"); left.pack(side="left", fill="both", expand=True, padx=(0, 8))
        right = ctk.CTkFrame(form, fg_color="transparent"); right.pack(side="left", fill="both", expand=True, padx=(8, 0))

        self.fields = {}
        for lbl, key, ph in [("Service / Label *", "label", "e.g. Production Server"), ("Username *", "username", "e.g. admin"),
                              ("Password *", "password", ""), ("URL", "url", "https://...")]:
            ctk.CTkLabel(left, text=lbl, font=(FONT, 11), text_color=TEXT_DIM).pack(anchor="w", pady=(6, 1))
            e = ctk.CTkEntry(left, width=380, height=36, corner_radius=8, fg_color=BG_INPUT, border_color=BORDER,
                              show="\u2022" if key == "password" else None, placeholder_text=ph)
            e.pack(anchor="w", pady=(0, 2)); self.fields[key] = e

        ctk.CTkLabel(right, text="Category", font=(FONT, 11), text_color=TEXT_DIM).pack(anchor="w", pady=(6, 1))
        self.cv = ctk.StringVar(value=self.app.active_category if self.app.active_category and self.app.active_category != "All" else "Other")
        ctk.CTkOptionMenu(right, values=self.app._cats(), variable=self.cv, width=380, height=36, corner_radius=8,
                           fg_color=BG_INPUT).pack(anchor="w", pady=(0, 2))

        ctk.CTkLabel(right, text="Notes", font=(FONT, 11), text_color=TEXT_DIM).pack(anchor="w", pady=(6, 1))
        self.nb = ctk.CTkTextbox(right, height=90, width=380, fg_color=BG_INPUT, corner_radius=8); self.nb.pack(anchor="w", pady=(0, 2))

        # Dynamic label fields
        lbl_sec = ctk.CTkFrame(scroll, fg_color="transparent"); lbl_sec.pack(fill="x", pady=(10, 4))
        self.lbl_hdr = ctk.CTkLabel(lbl_sec, text="", font=(FONT, 12, "bold"), text_color=CYAN); self.lbl_hdr.pack(anchor="w", padx=4, pady=(4, 4))
        self.lbl_area = ctk.CTkFrame(lbl_sec, fg_color="transparent"); self.lbl_area.pack(fill="x")
        self.lbl_entries = {}

        self.cv.trace_add("write", self.rebuild)
        self.rebuild()

        bf = ctk.CTkFrame(self.frame, fg_color="transparent"); bf.pack(pady=10)
        ctk.CTkButton(bf, text="Save", command=self.save, width=140, height=42, corner_radius=10, fg_color=ACCENT, hover_color=ACCENT_HOVER).pack(side="left", padx=6)
        from secure_vault.ui.screens.dashboard_screen import DashboardScreen
        ctk.CTkButton(bf, text="Cancel", command=lambda: self.app.show_screen(DashboardScreen), width=140, height=42, corner_radius=10, fg_color=BG_CARD, hover_color=BG_CARD_HOVER).pack(side="left", padx=6)

    def rebuild(self, *_):
        for w in self.lbl_area.winfo_children(): w.destroy()
        self.lbl_entries.clear()
        cat = self.cv.get(); labels = self.app._labels(cat)
        self.lbl_hdr.configure(text=f"{cat} Fields" if labels else "")
        for i, ln in enumerate(labels):
            if i % 2 == 0:
                row = ctk.CTkFrame(self.lbl_area, fg_color="transparent"); row.pack(fill="x", pady=1)
            else:
                children = self.lbl_area.winfo_children()
                row = children[-1] if children else self.lbl_area
            cell = ctk.CTkFrame(row, fg_color="transparent"); cell.pack(side="left", fill="x", expand=True, padx=4)
            ctk.CTkLabel(cell, text=ln, font=(FONT, 10), text_color=TEXT_FAINT).pack(anchor="w")
            e = ctk.CTkEntry(cell, width=360, height=32, corner_radius=8, fg_color=BG_INPUT, border_color=BORDER, placeholder_text=ln)
            e.pack(anchor="w"); self.lbl_entries[ln] = e

    def save(self):
        la, un, pw, ur = self.fields["label"].get(), self.fields["username"].get(), self.fields["password"].get(), self.fields["url"].get()
        if not all([la, un, pw]):
            messagebox.showerror("Error", "Label, Username, Password required"); return
        attrs = {k: e.get().strip() for k, e in self.lbl_entries.items() if e.get().strip()}
        self.app.vault.add_password(la, un, pw, ur, self.nb.get("1.0", "end-1c"), self.cv.get(), custom_attributes=attrs)
        messagebox.showinfo("Success", "Saved!")
        self.app.active_category = self.cv.get()
        from secure_vault.ui.screens.dashboard_screen import DashboardScreen
        self.app.show_screen(DashboardScreen)


class EditCredentialScreen:
    def __init__(self, app, frame: ctk.CTkFrame, eid: str):
        self.app = app
        self.frame = frame
        self.eid = eid

        det = self.app.vault.get_entry_details(eid)
        if not det:
            messagebox.showerror("Error", "Not found")
            from secure_vault.ui.screens.dashboard_screen import DashboardScreen
            self.app.show_screen(DashboardScreen)
            return

        ctk.CTkLabel(self.frame, text="Edit Credential", font=(FONT, 22, "bold"), text_color=TEXT).pack(pady=(16, 12))

        scroll = ctk.CTkScrollableFrame(self.frame, fg_color="transparent"); scroll.pack(fill="both", expand=True, padx=16)
        form = ctk.CTkFrame(scroll, fg_color="transparent"); form.pack(fill="both", expand=True)
        left = ctk.CTkFrame(form, fg_color="transparent"); left.pack(side="left", fill="both", expand=True, padx=(0, 8))
        right = ctk.CTkFrame(form, fg_color="transparent"); right.pack(side="left", fill="both", expand=True, padx=(8, 0))

        self.fields = {}
        for lbl, key, val in [("Service / Label", "label", det["label"]), ("Username", "username", det["username"]),
                               ("Password", "password", det["password"]), ("URL", "url", det.get("url", ""))]:
            ctk.CTkLabel(left, text=lbl, font=(FONT, 11), text_color=TEXT_DIM).pack(anchor="w", pady=(6, 1))
            e = ctk.CTkEntry(left, width=380, height=36, corner_radius=8, fg_color=BG_INPUT, border_color=BORDER,
                              show="\u2022" if key == "password" else None)
            e.insert(0, val); e.pack(anchor="w", pady=(0, 2)); self.fields[key] = e

        ctk.CTkLabel(right, text="Category", font=(FONT, 11), text_color=TEXT_DIM).pack(anchor="w", pady=(6, 1))
        self.cv = ctk.StringVar(value=det.get("category", "Other"))
        ctk.CTkOptionMenu(right, values=self.app._cats(), variable=self.cv, width=380, height=36, corner_radius=8, fg_color=BG_INPUT).pack(anchor="w", pady=(0, 2))

        ctk.CTkLabel(right, text="Notes", font=(FONT, 11), text_color=TEXT_DIM).pack(anchor="w", pady=(6, 1))
        self.nb = ctk.CTkTextbox(right, height=90, width=380, fg_color=BG_INPUT, corner_radius=8); self.nb.pack(anchor="w", pady=(0, 2))
        self.nb.insert("1.0", det.get("notes", ""))

        self.existing_attrs = det.get("custom_attributes", {})
        lbl_sec = ctk.CTkFrame(scroll, fg_color="transparent"); lbl_sec.pack(fill="x", pady=(10, 4))
        self.lbl_hdr = ctk.CTkLabel(lbl_sec, text="", font=(FONT, 12, "bold"), text_color=CYAN); self.lbl_hdr.pack(anchor="w", padx=4, pady=(4, 4))
        self.lbl_area = ctk.CTkFrame(lbl_sec, fg_color="transparent"); self.lbl_area.pack(fill="x")
        self.lbl_entries = {}

        self.cv.trace_add("write", self.rebuild)
        self.rebuild()

        bf = ctk.CTkFrame(self.frame, fg_color="transparent"); bf.pack(pady=10)
        ctk.CTkButton(bf, text="Save", command=self.save, width=140, height=42, corner_radius=10, fg_color=ACCENT, hover_color=ACCENT_HOVER).pack(side="left", padx=6)
        
        from secure_vault.ui.screens.dashboard_screen import DashboardScreen
        ctk.CTkButton(bf, text="Cancel", command=lambda: self.app.show_screen(DashboardScreen), width=140, height=42, corner_radius=10, fg_color=BG_CARD, hover_color=BG_CARD_HOVER).pack(side="left", padx=6)

    def rebuild(self, *_):
        for w in self.lbl_area.winfo_children(): w.destroy()
        self.lbl_entries.clear()
        cat = self.cv.get(); labels = self.app._labels(cat)
        self.lbl_hdr.configure(text=f"{cat} Fields" if labels else "")
        for i, ln in enumerate(labels):
            if i % 2 == 0:
                row = ctk.CTkFrame(self.lbl_area, fg_color="transparent"); row.pack(fill="x", pady=1)
            else:
                children = self.lbl_area.winfo_children()
                row = children[-1] if children else self.lbl_area
            cell = ctk.CTkFrame(row, fg_color="transparent"); cell.pack(side="left", fill="x", expand=True, padx=4)
            ctk.CTkLabel(cell, text=ln, font=(FONT, 10), text_color=TEXT_FAINT).pack(anchor="w")
            e = ctk.CTkEntry(cell, width=360, height=32, corner_radius=8, fg_color=BG_INPUT, border_color=BORDER, placeholder_text=ln)
            v = self.existing_attrs.get(ln, "")
            if v: e.insert(0, v)
            e.pack(anchor="w"); self.lbl_entries[ln] = e

    def save(self):
        upd = {"label": self.fields["label"].get(), "username": self.fields["username"].get(),
                "password": self.fields["password"].get(), "url": self.fields["url"].get(),
                "notes": self.nb.get("1.0", "end-1c"), "category": self.cv.get()}
        if not all([upd["label"], upd["username"], upd["password"]]):
            messagebox.showerror("Error", "Label, Username, Password required"); return
        new_attrs = dict(self.existing_attrs)
        for k, e in self.lbl_entries.items():
            v = e.get().strip()
            if v: new_attrs[k] = v
            elif k in new_attrs: del new_attrs[k]
        upd["custom_attributes"] = new_attrs
        if self.app.vault.update_entry(self.eid, upd):
            messagebox.showinfo("Success", "Updated!")
            from secure_vault.ui.screens.dashboard_screen import DashboardScreen
            self.app.show_screen(DashboardScreen)
        else:
            messagebox.showerror("Error", "Update failed")
