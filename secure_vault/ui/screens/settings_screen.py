import customtkinter as ctk
from tkinter import messagebox, filedialog
from datetime import datetime

from secure_vault.ui.theme import *

class SettingsScreen:
    def __init__(self, app, frame: ctk.CTkFrame):
        self.app = app
        self.frame = frame

        ctk.CTkLabel(self.frame, text="Settings", font=(FONT, 24, "bold"), text_color=TEXT).pack(pady=(0, 16))

        sf = ctk.CTkScrollableFrame(self.frame, fg_color="transparent"); sf.pack(fill="both", expand=True)

        from secure_vault.ui.screens.email_screen import EmailSettingsScreen, EmailContactsScreen

        items = [
            ("Email Settings", "Configure SMTP for credential sharing", lambda: self.app.show_screen(EmailSettingsScreen), GREEN),
            ("Email Contacts", "Manage saved email addresses with names", lambda: self.app.show_screen(EmailContactsScreen), CYAN),
            ("Backup & Import", "Export vault or import passwords from CSV", self.show_csv_menu_screen, ACCENT),
            ("Categories & Labels", "Add/delete categories and labels", lambda: self.app.show_screen(ManageCatsScreen), PURPLE),
            ("Login History", "View login attempts and dates", lambda: self.app.show_screen(LoginLogScreen), ORANGE),
            ("Change Password", "Update master password", lambda: self.app.show_screen(ChangePasswordScreen), ACCENT),
        ]
        
        for txt, desc, cmd, clr in items:
            card = ctk.CTkFrame(sf, fg_color=BG_CARD, corner_radius=10, border_width=1, border_color=BORDER)
            card.pack(fill="x", pady=4, padx=2)
            ci = ctk.CTkFrame(card, fg_color="transparent"); ci.pack(side="left", fill="both", expand=True, padx=16, pady=12)
            ctk.CTkLabel(ci, text=txt, font=(FONT, 13, "bold"), text_color=TEXT).pack(anchor="w")
            ctk.CTkLabel(ci, text=desc, font=(FONT, 10), text_color=TEXT_DIM).pack(anchor="w")
            ctk.CTkButton(card, text="Open", command=cmd, width=76, height=32, corner_radius=8,
                           fg_color=clr).pack(side="right", padx=14, pady=12)

        st = "Configured" if self.app.vault.email_config.is_configured() else "Not configured"
        ctk.CTkLabel(self.frame, text=f"Email: {st}", font=(FONT, 10), text_color=GREEN if "Conf" in st else ORANGE).pack(pady=8)
        from secure_vault.ui.screens.dashboard_screen import DashboardScreen
        ctk.CTkButton(self.frame, text="Back", command=lambda: self.app.show_screen(DashboardScreen), width=150, height=40, corner_radius=10,
                       fg_color=BG_CARD, hover_color=BG_CARD_HOVER).pack(pady=8)

    def show_csv_menu_screen(self):
        dlg = ctk.CTkToplevel(self.app.root)
        dlg.title("Backup & Import")
        dlg.geometry("480x420")
        dlg.transient(self.app.root)
        dlg.grab_set()
        dlg.configure(fg_color=BG_DARK)

        ctk.CTkLabel(dlg, text="Backup & Restore", font=(FONT, 16, "bold"), text_color=TEXT).pack(pady=(16, 4))
        ctk.CTkLabel(dlg, text="Backups are encrypted with your master password.\nYou can restore them on any machine.",
                     font=(FONT, 10), text_color=TEXT_DIM, justify="center").pack(pady=(0, 12))

        frame = ctk.CTkFrame(dlg, fg_color="transparent")
        frame.pack(fill="both", expand=True, padx=20, pady=10)

        def export():
            pw_dlg = ctk.CTkInputDialog(text="Enter your master password to encrypt the backup:", title="Export Backup")
            pw = pw_dlg.get_input()
            if not pw:
                return
            try:
                path = self.app.vault.export_vault_to_csv(pw)
                messagebox.showinfo("Success", f"Encrypted backup saved to:\n{path}\n\nUpload this file to Google Drive or USB for safekeeping.")
                dlg.destroy()
            except Exception as e:
                messagebox.showerror("Error", str(e))

        ctk.CTkButton(frame, text="Export Encrypted Backup", command=export, height=50, corner_radius=10,
                     fg_color=ACCENT, hover_color=ACCENT_HOVER, font=(FONT, 12)).pack(fill="x", pady=4)
        ctk.CTkLabel(frame, text="Encrypt all passwords with your master password and save", font=(FONT, 9), text_color=TEXT_FAINT).pack(anchor="w", padx=4)

        def import_backup():
            file = filedialog.askopenfilename(filetypes=[("Encrypted backup", "*.enc"), ("CSV files", "*.csv"), ("All", "*.*")])
            if not file:
                return
            master_pw = ""
            if file.endswith(".enc"):
                pw_dlg = ctk.CTkInputDialog(text="Enter the master password used when this backup was created:", title="Decrypt Backup")
                master_pw = pw_dlg.get_input()
                if not master_pw:
                    return
            try:
                imported, errors = self.app.vault.import_passwords_from_csv(file, master_password=master_pw)
                msg = f"Imported {imported} password(s)"
                if errors:
                    msg += f"\n\nErrors ({len(errors)}):\n" + "\n".join(errors[:3])
                messagebox.showinfo("Import Complete", msg)
                from secure_vault.ui.screens.dashboard_screen import DashboardScreen
                self.app.show_screen(DashboardScreen)
                dlg.destroy()
            except Exception as e:
                messagebox.showerror("Error", str(e))

        ctk.CTkButton(frame, text="Import Backup", command=import_backup, height=50, corner_radius=10,
                     fg_color=GREEN, hover_color=GREEN_HOVER, font=(FONT, 12)).pack(fill="x", pady=4)
        ctk.CTkLabel(frame, text="Restore from encrypted backup (.enc) or plain CSV", font=(FONT, 9), text_color=TEXT_FAINT).pack(anchor="w", padx=4)

        ctk.CTkButton(dlg, text="Close", command=dlg.destroy, width=100, height=36,
                     corner_radius=8, fg_color=BG_CARD, hover_color=BG_CARD_HOVER).pack(pady=10)


class LoginLogScreen:
    def __init__(self, app, frame: ctk.CTkFrame):
        self.app = app
        self.frame = frame

        ctk.CTkLabel(self.frame, text="Login History", font=(FONT, 22, "bold"), text_color=TEXT).pack(pady=(0, 4))
        ctk.CTkLabel(self.frame, text="Recent login attempts to your vault", font=(FONT, 10), text_color=TEXT_DIM).pack(pady=(0, 14))

        log = self.app.vault.vault_storage.get_login_log()

        lf = ctk.CTkScrollableFrame(self.frame, fg_color="transparent"); lf.pack(fill="both", expand=True)

        if not log:
            ctk.CTkLabel(lf, text="No login history yet.", font=(FONT, 12), text_color=TEXT_FAINT).pack(pady=40)
        else:
            hdr = ctk.CTkFrame(lf, fg_color=BG_CARD, corner_radius=8)
            hdr.pack(fill="x", pady=(0, 4), padx=2)
            ctk.CTkLabel(hdr, text="Date & Time", font=(FONT, 11, "bold"), text_color=TEXT_DIM, width=220).pack(side="left", padx=12, pady=8)
            ctk.CTkLabel(hdr, text="Method", font=(FONT, 11, "bold"), text_color=TEXT_DIM, width=140).pack(side="left", padx=8)
            ctk.CTkLabel(hdr, text="Status", font=(FONT, 11, "bold"), text_color=TEXT_DIM, width=100).pack(side="left", padx=8)

            for entry in log:
                ts = entry.get("timestamp", "")
                try:
                    dt = datetime.fromisoformat(ts)
                    ts_display = dt.strftime("%Y-%m-%d  %H:%M:%S")
                except Exception:
                    ts_display = ts

                method = entry.get("method", "unknown")
                method_display = {"password": "Master Password", "recovery_code": "Recovery Code"}.get(method, method)
                success = entry.get("success", False)

                row = ctk.CTkFrame(lf, fg_color=BG_CARD, corner_radius=8, border_width=1, border_color=BORDER)
                row.pack(fill="x", pady=1, padx=2)

                ctk.CTkLabel(row, text=ts_display, font=(MONO, 10), text_color=TEXT, width=220).pack(side="left", padx=12, pady=7)
                ctk.CTkLabel(row, text=method_display, font=(FONT, 10), text_color=TEXT_DIM, width=140).pack(side="left", padx=8)

                status_text = "Success" if success else "Failed"
                status_color = GREEN if success else RED
                ctk.CTkLabel(row, text=status_text, font=(FONT, 10, "bold"), text_color=status_color, width=100).pack(side="left", padx=8)

        ctk.CTkButton(self.frame, text="Back", command=lambda: self.app.show_screen(SettingsScreen), width=150, height=40, corner_radius=10,
                       fg_color=BG_CARD, hover_color=BG_CARD_HOVER).pack(pady=12)


class ManageCatsScreen:
    def __init__(self, app, frame: ctk.CTkFrame):
        self.app = app
        self.frame = frame

        ctk.CTkLabel(self.frame, text="Categories & Labels", font=(FONT, 22, "bold"), text_color=TEXT).pack(pady=(0, 4))
        ctk.CTkLabel(self.frame, text="Click a category to manage its labels. You can delete any label or category.", font=(FONT, 10), text_color=TEXT_DIM).pack(pady=(0, 10))

        split = ctk.CTkFrame(self.frame, fg_color="transparent"); split.pack(fill="both", expand=True)

        lp = ctk.CTkFrame(split, fg_color=BG_CARD, width=230, corner_radius=10, border_width=1, border_color=BORDER)
        lp.pack(side="left", fill="y", padx=(0, 8), pady=4); lp.pack_propagate(False)

        ctk.CTkLabel(lp, text="Categories", font=(FONT, 13, "bold"), text_color=TEXT).pack(pady=(12, 6))
        self.cl = ctk.CTkScrollableFrame(lp, fg_color="transparent"); self.cl.pack(fill="both", expand=True)

        self.all_cats = self.app._cats()
        self.custom_cats = self.app.vault.vault_storage.metadata.get("metadata", {}).get("custom_categories", [])
        self.sel_var = ctk.StringVar(value=self.all_cats[0] if self.all_cats else "Other")

        rp = ctk.CTkFrame(split, fg_color=BG_CARD, corner_radius=10, border_width=1, border_color=BORDER)
        rp.pack(side="left", fill="both", expand=True, pady=4)

        self.rh = ctk.CTkLabel(rp, text="", font=(FONT, 14, "bold"), text_color=TEXT); self.rh.pack(pady=(14, 6))
        self.ls = ctk.CTkScrollableFrame(rp, fg_color="transparent"); self.ls.pack(fill="both", expand=True, padx=10, pady=4)

        alf = ctk.CTkFrame(rp, fg_color="transparent"); alf.pack(fill="x", padx=10, pady=(4, 10))
        self.nle = ctk.CTkEntry(alf, width=240, height=34, corner_radius=8, fg_color=BG_INPUT, border_color=BORDER, placeholder_text="New label...")
        self.nle.pack(side="left", padx=(0, 6))

        ctk.CTkButton(alf, text="+ Add", command=self.add_label, width=80, height=34, corner_radius=8,
                       fg_color=PURPLE, hover_color=PURPLE_HOVER).pack(side="left")

        for cat in self.all_cats:
            icon = CATEGORY_ICONS.get(cat, "*")
            row = ctk.CTkFrame(self.cl, fg_color="transparent"); row.pack(fill="x", padx=4, pady=1)

            btn = ctk.CTkButton(row, text=f" {icon}  {cat}", anchor="w", font=(FONT, 11), height=32, corner_radius=6,
                                 fg_color=ACCENT if cat == self.sel_var.get() else "transparent",
                                 hover_color=BG_CARD_HOVER, text_color=TEXT,
                                 command=lambda c=cat: self.select_cat(c))
            btn._cat_name = cat
            btn.pack(side="left", fill="x", expand=True)

            if cat != "Other":
                ctk.CTkButton(row, text="X", width=26, height=26, font=(FONT, 9), corner_radius=6,
                               fg_color=RED, hover_color=RED_HOVER,
                               command=lambda c=cat: self.del_cat(c)).pack(side="right", padx=2)

        acf = ctk.CTkFrame(lp, fg_color="transparent"); acf.pack(fill="x", padx=8, pady=(4, 10))
        self.nce = ctk.CTkEntry(acf, width=140, height=30, corner_radius=6, fg_color=BG_INPUT, border_color=BORDER, placeholder_text="New category")
        self.nce.pack(side="left", padx=(0, 4))
        ctk.CTkButton(acf, text="+", width=36, height=30, corner_radius=6, fg_color=PURPLE, hover_color=PURPLE_HOVER, command=self.add_cat).pack(side="left")

        self.refresh_labels()

        ctk.CTkButton(self.frame, text="Back", command=lambda: self.app.show_screen(SettingsScreen), width=150, height=40, corner_radius=10,
                       fg_color=BG_CARD, hover_color=BG_CARD_HOVER).pack(pady=8)

    def refresh_labels(self):
        for w in self.ls.winfo_children(): w.destroy()
        cat = self.sel_var.get()
        self.rh.configure(text=f"Labels: {cat}")
        labels = self.app._labels(cat)
        from secure_vault.core.vault_storage import DEFAULT_CATEGORY_LABELS
        user_custom = self.app.vault.vault_storage.metadata.get("metadata", {}).get("custom_labels", {}).get(cat, [])

        if not labels:
            ctk.CTkLabel(self.ls, text="No labels for this category.", font=(FONT, 11), text_color=TEXT_FAINT).pack(pady=20)
        else:
            for ln in labels:
                is_custom = ln in user_custom
                row = ctk.CTkFrame(self.ls, fg_color=BG_INPUT, corner_radius=8); row.pack(fill="x", pady=2, padx=2)
                ctk.CTkLabel(row, text=f"  {ln}", font=(FONT, 11), text_color=TEXT).pack(side="left", padx=8, pady=6)
                tag = "custom" if is_custom else "built-in"
                tag_color = PURPLE if is_custom else TEXT_FAINT
                ctk.CTkLabel(row, text=tag, font=(FONT, 9), text_color=tag_color).pack(side="right", padx=(0, 4), pady=6)
                ctk.CTkButton(row, text="X", width=28, height=24, font=(FONT, 10), corner_radius=6,
                               fg_color=RED, hover_color=RED_HOVER,
                               command=lambda c=cat, l=ln: self.del_label(c, l)).pack(side="right", padx=4, pady=6)

    def add_label(self):
        n = self.nle.get().strip()
        if not n: return
        self.app.vault.vault_storage.add_custom_label(self.sel_var.get(), n)
        self.nle.delete(0, "end"); self.refresh_labels()

    def del_label(self, cat, ln):
        if messagebox.askyesno("Delete Label", f"Delete '{ln}' from {cat}?"):
            self.app.vault.vault_storage.delete_label(cat, ln); self.refresh_labels()

    def select_cat(self, cat):
        self.sel_var.set(cat)
        for w in self.cl.winfo_children():
            if isinstance(w, ctk.CTkFrame):
                for child in w.winfo_children():
                    if isinstance(child, ctk.CTkButton) and hasattr(child, '_cat_name') and child._cat_name == cat:
                        child.configure(fg_color=ACCENT)
                    elif isinstance(child, ctk.CTkButton) and hasattr(child, '_cat_name'):
                        child.configure(fg_color="transparent")
        self.refresh_labels()

    def del_cat(self, cat):
        count = len([e for e in self.app.vault.vault_storage.entries.values() if e.category == cat])
        msg = f"Delete category '{cat}'?"
        if count: msg += f"\n{count} credential(s) will be moved to 'Other'."
        if messagebox.askyesno("Delete Category", msg):
            self.app.vault.vault_storage.delete_category(cat)
            self.app.vault.save_vault()
            self.app.show_screen(ManageCatsScreen)

    def add_cat(self):
        n = self.nce.get().strip()
        if n:
            self.app.vault.vault_storage.add_custom_category(n)
            self.app.show_screen(ManageCatsScreen)


class ChangePasswordScreen:
    def __init__(self, app, frame: ctk.CTkFrame):
        self.app = app
        self.frame = frame

        c = ctk.CTkFrame(self.frame, fg_color="transparent")
        c.place(relx=.5, rely=.35, anchor="center")

        ctk.CTkLabel(c, text="Change Master Password", font=(FONT, 22, "bold"), text_color=TEXT).pack(pady=(0, 8))
        ctk.CTkLabel(c, text="10+ chars, 1 UPPERCASE, 1 special char (!@#$%)", font=(FONT, 9), text_color=TEXT_DIM).pack(pady=(0, 16))

        self.fields = {}
        for lbl, key in [("Current Password", "current"), ("New Password", "new"), ("Confirm", "confirm")]:
            ctk.CTkLabel(c, text=lbl, font=(FONT, 11), text_color=TEXT_DIM).pack(anchor="w", padx=4, pady=(8, 1))
            e = ctk.CTkEntry(c, show="\u2022", width=360, height=40, corner_radius=8, fg_color=BG_INPUT, border_color=BORDER)
            e.pack(pady=(0, 2)); self.fields[key] = e

        self.status_lbl = ctk.CTkLabel(c, text="", font=(FONT, 9), text_color=TEXT_DIM)
        self.status_lbl.pack(pady=(4, 12))

        self.fields["new"].bind("<KeyRelease>", self.upd)

        bf = ctk.CTkFrame(c, fg_color="transparent"); bf.pack(pady=20)
        ctk.CTkButton(bf, text="Change", command=self.go, width=140, height=42, corner_radius=10, fg_color=ACCENT, hover_color=ACCENT_HOVER).pack(side="left", padx=6)
        ctk.CTkButton(bf, text="Back", command=lambda: self.app.show_screen(SettingsScreen), width=140, height=42, corner_radius=10, fg_color=BG_CARD, hover_color=BG_CARD_HOVER).pack(side="left", padx=6)

    def upd(self, *args):
        new_pass = self.fields["new"].get()
        if not new_pass:
            self.status_lbl.configure(text="")
            return
        valid, msg = self.app.vault.validate_master_password(new_pass)
        if valid:
            self.status_lbl.configure(text=msg, text_color=GREEN if len(new_pass) >= 12 else TEXT_DIM)
        else:
            self.status_lbl.configure(text=msg, text_color=RED)

    def go(self):
        cur, new, conf = self.fields["current"].get(), self.fields["new"].get(), self.fields["confirm"].get()
        if not all([cur, new, conf]): messagebox.showerror("Error", "Fill all fields"); return
        valid, msg = self.app.vault.validate_master_password(new)
        if not valid: messagebox.showerror("Error", msg); return
        if new != conf: messagebox.showerror("Error", "Passwords don't match"); return
        if self.app.vault.change_master_password(cur, new):
            messagebox.showinfo("Success", "Password changed!")
            from secure_vault.ui.screens.dashboard_screen import DashboardScreen
            self.app.show_screen(DashboardScreen)
        else:
            messagebox.showerror("Error", "Failed - check current password")
