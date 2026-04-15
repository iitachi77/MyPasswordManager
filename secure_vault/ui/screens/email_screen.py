import customtkinter as ctk
from tkinter import messagebox, filedialog
import threading

from secure_vault.ui.theme import *

class EmailDialogScreen:
    def __init__(self, app, eid):
        self.app = app
        self.eid = eid
        
        det = self.app.vault.get_entry_details(eid)
        if not det:
            messagebox.showerror("Error", "Not found")
            return
        if not self.app.vault.email_config.is_configured():
            messagebox.showwarning("Email", "Configure email in Settings first.")
            self.app.show_screen(EmailSettingsScreen)
            return

        self.dlg = ctk.CTkToplevel(self.app.root)
        self.dlg.title(f"Send: {det['label']}")
        self.dlg.geometry("550x550")
        self.dlg.transient(self.app.root)
        self.dlg.grab_set()
        self.dlg.configure(fg_color=BG_DARK)

        ctk.CTkLabel(self.dlg, text=f"Send: {det['label']}", font=(FONT, 15, "bold"), text_color=TEXT).pack(pady=(18, 4))
        ctk.CTkLabel(self.dlg, text=f"{det['username']}  |  {det.get('category','')}", font=(FONT, 10), text_color=TEXT_DIM).pack(pady=(0, 12))

        self.ev = ctk.StringVar()

        search_frame = ctk.CTkFrame(self.dlg, fg_color="transparent")
        search_frame.pack(fill="x", padx=28, pady=(0, 8))
        ctk.CTkLabel(self.dlg, text="Search or Select Recipient", font=(FONT, 11), text_color=TEXT_DIM).pack(anchor="w", padx=28)
        
        self.search_var = ctk.StringVar()
        self.search_entry = ctk.CTkEntry(search_frame, textvariable=self.search_var, width=420, height=36, corner_radius=8,
                                    fg_color=BG_INPUT, border_color=BORDER, placeholder_text="Search contacts by name or email...")
        self.search_entry.pack(side="left", fill="x", expand=True)

        contacts_frame = ctk.CTkFrame(self.dlg, fg_color="transparent")
        contacts_frame.pack(fill="both", expand=True, padx=28, pady=(0, 8))
        
        ctk.CTkLabel(contacts_frame, text="Email Contacts", font=(FONT, 9), text_color=TEXT_DIM).pack(anchor="w")
        
        self.contacts_list = ctk.CTkScrollableFrame(contacts_frame, fg_color=BG_INPUT, corner_radius=8, height=180)
        self.contacts_list.pack(fill="both", expand=True, pady=(4, 0))

        self.search_var.trace_add("write", lambda *_: self.display_contacts(self.search_var.get()))
        self.display_contacts()

        ctk.CTkLabel(self.dlg, text="Message (optional)", font=(FONT, 11), text_color=TEXT_DIM).pack(anchor="w", padx=28, pady=(4, 0))
        self.mb = ctk.CTkTextbox(self.dlg, height=70, width=420, fg_color=BG_INPUT, corner_radius=8); self.mb.pack(padx=28, pady=(2, 10))

        self.sl = ctk.CTkLabel(self.dlg, text="", font=(FONT, 10)); self.sl.pack(pady=4)

        ctk.CTkButton(self.dlg, text="Send Credentials", command=self.send, width=200, height=42, corner_radius=10,
                       fg_color=GREEN, hover_color=GREEN_HOVER).pack(pady=6)

    def display_contacts(self, query=""):
        for w in self.contacts_list.winfo_children(): w.destroy()
        
        if query:
            contacts = self.app.vault.search_email_contacts(query)
        else:
            contacts = self.app.vault.list_email_contacts()
        
        if not contacts:
            ctk.CTkLabel(self.contacts_list, text="No contacts found", font=(FONT, 10), text_color=TEXT_FAINT).pack(pady=20)
            return
        
        for contact in contacts:
            name = contact.get("firstname", "").strip() + " " + contact.get("lastname", "").strip()
            name = name.strip() if name.strip() else contact["email"]
            
            def select_contact(email=contact["email"], full_name=name):
                self.ev.set(email)
                self.search_entry.delete(0, "end")
                self.search_entry.insert(0, f"{full_name} ({email})")
            
            ctk.CTkButton(self.contacts_list, text=name, command=select_contact, width=400, height=30, corner_radius=6,
                         fg_color=BG_CARD, hover_color=ACCENT, text_color=TEXT).pack(fill="x", padx=8, pady=2)
                         
    def send(self):
        r = self.ev.get().strip()
        if not r or "@" not in r:
            self.sl.configure(text="Invalid email address", text_color=RED)
            return
        self.sl.configure(text="Sending...", text_color=ORANGE)
        self.dlg.update()
        custom_msg = self.mb.get("1.0", "end-1c").strip()
        def _send_bg():
            ok, msg = self.app.vault.send_credentials_email(self.eid, r, custom_msg)
            def _update():
                if ok:
                    self.sl.configure(text=msg, text_color=GREEN)
                    self.dlg.after(2000, self.dlg.destroy)
                else:
                    self.sl.configure(text=msg, text_color=RED)
            self.app.root.after(0, _update)
        threading.Thread(target=_send_bg, daemon=True).start()


class EmailSettingsScreen:
    def __init__(self, app, frame: ctk.CTkFrame):
        self.app = app
        self.frame = frame

        ctk.CTkLabel(self.frame, text="Email Settings", font=(FONT, 22, "bold"), text_color=TEXT).pack(pady=(0, 4))
        ctk.CTkLabel(self.frame, text="Gmail: smtp.gmail.com, port 587 (STARTTLS) or 465 (SSL), App Password", font=(FONT, 10), text_color=TEXT_DIM).pack(pady=(0, 12))

        scroll = ctk.CTkScrollableFrame(self.frame, fg_color="transparent"); scroll.pack(fill="both", expand=True)
        form = ctk.CTkFrame(scroll, fg_color="transparent"); form.pack(anchor="center")

        cfg = self.app.vault.email_config
        self.fields = {}
        for lbl, key, val, show in [
            ("SMTP Server", "smtp_server", cfg.smtp_server, None),
            ("SMTP Port", "smtp_port", str(cfg.smtp_port), None),
            ("Sender Email", "sender_email", cfg.sender_email, None),
            ("Email Password / App Password", "sender_password", cfg.sender_password, "\u2022"),
            ("Display Name", "sender_name", cfg.sender_name, None),
        ]:
            ctk.CTkLabel(form, text=lbl, font=(FONT, 11), text_color=TEXT_DIM).pack(anchor="w", pady=(8, 1))
            e = ctk.CTkEntry(form, width=400, height=36, corner_radius=8, fg_color=BG_INPUT, border_color=BORDER, show=show)
            e.insert(0, val); e.pack(pady=(0, 2)); self.fields[key] = e

        self.sl = ctk.CTkLabel(self.frame, text="", font=(FONT, 10))
        self.sl.pack(pady=6)

        bf = ctk.CTkFrame(self.frame, fg_color="transparent"); bf.pack(pady=8)
        ctk.CTkButton(bf, text="Save", command=self.save, width=120, height=38, corner_radius=8, fg_color=ACCENT, hover_color=ACCENT_HOVER).pack(side="left", padx=4)
        ctk.CTkButton(bf, text="Test", command=self.test, width=120, height=38, corner_radius=8, fg_color=GREEN, hover_color=GREEN_HOVER).pack(side="left", padx=4)
        from secure_vault.ui.screens.settings_screen import SettingsScreen
        ctk.CTkButton(bf, text="Back", command=lambda: self.app.show_screen(SettingsScreen), width=120, height=38, corner_radius=8, fg_color=BG_CARD, hover_color=BG_CARD_HOVER).pack(side="left", padx=4)

    def save(self):
        try: port = int(self.fields["smtp_port"].get())
        except ValueError: messagebox.showerror("Error", "Port must be a number"); return
        self.app.vault.save_email_config(self.fields["smtp_server"].get(), port, self.fields["sender_email"].get(), self.fields["sender_password"].get(), self.fields["sender_name"].get())
        self.sl.configure(text="Saved!", text_color=GREEN)

    def test(self):
        self.save()
        self.sl.configure(text="Testing connection...", text_color=ORANGE)
        self.frame.update()
        def _test_bg():
            ok, msg = self.app.vault.test_email_connection()
            self.app.root.after(0, lambda: self.sl.configure(text=msg, text_color=GREEN if ok else RED))
        threading.Thread(target=_test_bg, daemon=True).start()


class EmailContactsScreen:
    def __init__(self, app, frame: ctk.CTkFrame):
        self.app = app
        self.frame = frame

        ctk.CTkLabel(self.frame, text="Email Contacts", font=(FONT, 22, "bold"), text_color=TEXT).pack(pady=(0, 4))
        ctk.CTkLabel(self.frame, text="Manage saved email addresses with names and details", font=(FONT, 10), text_color=TEXT_DIM).pack(pady=(0, 12))

        self.search_var = ctk.StringVar()
        self.search_entry = ctk.CTkEntry(self.frame, textvariable=self.search_var, width=300, height=36, corner_radius=8,
                                    fg_color=BG_INPUT, border_color=BORDER, placeholder_text="Search contacts...")
        self.search_entry.pack(fill="x", pady=(0, 12), padx=2)

        self.lf = ctk.CTkScrollableFrame(self.frame, fg_color="transparent")
        self.lf.pack(fill="both", expand=True, pady=(0, 12))
        
        self.search_var.trace_add("write", lambda *_: self.display_contacts(self.search_var.get()))

        button_frame = ctk.CTkFrame(self.frame, fg_color="transparent")
        button_frame.pack(fill="x", pady=8)

        ctk.CTkButton(button_frame, text="+ Add Contact", width=130, height=38, corner_radius=8,
                     fg_color=GREEN, hover_color=GREEN_HOVER, command=self._show_add_dialog).pack(side="left", padx=4)
        
        import_btn = ctk.CTkButton(button_frame, text="\U0001f4e5 Import CSV", width=130, height=38, corner_radius=8,
                     fg_color=ACCENT, hover_color=ACCENT_HOVER, command=self.import_csv)
        import_btn.pack(side="left", padx=4)
        
        ctk.CTkButton(button_frame, text="\U0001f4e4 Export CSV", width=130, height=38, corner_radius=8,
                     fg_color=PURPLE, hover_color=PURPLE_HOVER, command=self.export_csv).pack(side="left", padx=4)

        from secure_vault.ui.screens.settings_screen import SettingsScreen
        ctk.CTkButton(button_frame, text="Back", width=100, height=38, corner_radius=8,
                     fg_color=BG_CARD, hover_color=BG_CARD_HOVER, command=lambda: self.app.show_screen(SettingsScreen)).pack(side="right", padx=4)

        self.display_contacts()

    def display_contacts(self, query=""):
        for w in self.lf.winfo_children(): w.destroy()

        if query: contacts = self.app.vault.search_email_contacts(query)
        else: contacts = self.app.vault.list_email_contacts()

        if not contacts:
            ctk.CTkLabel(self.lf, text="No contacts found", font=(FONT, 12), text_color=TEXT_FAINT).pack(pady=40)
            return

        for contact in contacts:
            card = ctk.CTkFrame(self.lf, fg_color=BG_CARD, corner_radius=8, border_width=1, border_color=BORDER)
            card.pack(fill="x", pady=2, padx=2)

            info = ctk.CTkFrame(card, fg_color="transparent")
            info.pack(side="left", fill="both", expand=True, padx=12, pady=8)

            name = contact.get("firstname", "").strip() + " " + contact.get("lastname", "").strip()
            if name.strip():
                ctk.CTkLabel(info, text=name.strip(), font=(FONT, 12, "bold"), text_color=TEXT).pack(anchor="w")

            ctk.CTkLabel(info, text=contact["email"], font=(FONT, 10), text_color=CYAN).pack(anchor="w")

            acts = ctk.CTkFrame(card, fg_color="transparent")
            acts.pack(side="right", padx=10, pady=8)

            ctk.CTkButton(acts, text="Edit", width=50, height=28, font=(FONT, 9), corner_radius=6,
                         fg_color=ACCENT, hover_color=ACCENT_HOVER, command=lambda c=contact["id"]: self._show_edit_dialog(c)).pack(side="left", padx=2)
            ctk.CTkButton(acts, text="Delete", width=50, height=28, font=(FONT, 9), corner_radius=6,
                         fg_color=RED, hover_color=RED_HOVER, command=lambda c=contact["id"]: self.delete_contact(c)).pack(side="left", padx=2)

    def delete_contact(self, c_id):
        if messagebox.askyesno("Delete", "Remove this contact?"):
            self.app.vault.delete_email_contact(c_id)
            self.display_contacts(self.search_var.get())

    def import_csv(self):
        file = filedialog.askopenfilename(filetypes=[("CSV files", "*.csv"), ("All", "*.*")])
        if file:
            try:
                imported = self.app.vault.import_email_contacts_csv(file)
                messagebox.showinfo("Import Complete", f"Imported {len(imported)} contact(s) successfully!")
                self.display_contacts()
            except Exception as e:
                messagebox.showerror("Import Error", str(e))

    def export_csv(self):
        try:
            path = self.app.vault.export_email_contacts_csv()
            messagebox.showinfo("Export Complete", f"Exported to:\n{path}")
        except Exception as e:
            messagebox.showerror("Export Error", str(e))

    def _show_add_dialog(self):
        dlg = ctk.CTkToplevel(self.app.root); dlg.title("Add Email Contact"); dlg.geometry("400x280"); dlg.transient(self.app.root); dlg.grab_set(); dlg.configure(fg_color=BG_DARK)
        ctk.CTkLabel(dlg, text="Add Email Contact", font=(FONT, 14, "bold"), text_color=TEXT).pack(pady=(12, 12))

        fields = {}
        for lbl, key in [("First Name", "firstname"), ("Last Name", "lastname"), ("Email *", "email")]:
            ctk.CTkLabel(dlg, text=lbl, font=(FONT, 10), text_color=TEXT_DIM).pack(anchor="w", padx=16, pady=(4, 1))
            e = ctk.CTkEntry(dlg, width=360, height=32, corner_radius=6, fg_color=BG_INPUT, border_color=BORDER)
            e.pack(padx=16, pady=(0, 4)); fields[key] = e

        msg_lbl = ctk.CTkLabel(dlg, text="", font=(FONT, 9), text_color=RED); msg_lbl.pack(pady=4)

        def save():
            data = {k: e.get().strip() for k, e in fields.items()}
            if not data["email"] or "@" not in data["email"]: msg_lbl.configure(text="Valid email required"); return
            ok, msg = self.app.vault.add_email_contact(data["firstname"], data["lastname"], data["email"])
            if ok: dlg.destroy(); self.display_contacts()
            else: msg_lbl.configure(text=msg)

        bf = ctk.CTkFrame(dlg, fg_color="transparent"); bf.pack(pady=12)
        ctk.CTkButton(bf, text="Save", command=save, width=100, height=32, corner_radius=6, fg_color=GREEN, hover_color=GREEN_HOVER).pack(side="left", padx=4)
        ctk.CTkButton(bf, text="Cancel", command=dlg.destroy, width=100, height=32, corner_radius=6, fg_color=BG_CARD, hover_color=BG_CARD_HOVER).pack(side="left", padx=4)

    def _show_edit_dialog(self, contact_id):
        contact = self.app.vault.get_email_contact(contact_id)
        if not contact: messagebox.showerror("Error", "Contact not found"); return

        dlg = ctk.CTkToplevel(self.app.root); dlg.title("Edit Email Contact"); dlg.geometry("400x280"); dlg.transient(self.app.root); dlg.grab_set(); dlg.configure(fg_color=BG_DARK)
        ctk.CTkLabel(dlg, text="Edit Email Contact", font=(FONT, 14, "bold"), text_color=TEXT).pack(pady=(12, 12))

        fields = {}
        for lbl, key in [("First Name", "firstname"), ("Last Name", "lastname"), ("Email *", "email")]:
            ctk.CTkLabel(dlg, text=lbl, font=(FONT, 10), text_color=TEXT_DIM).pack(anchor="w", padx=16, pady=(4, 1))
            e = ctk.CTkEntry(dlg, width=360, height=32, corner_radius=6, fg_color=BG_INPUT, border_color=BORDER)
            e.insert(0, contact.get(key, "")); e.pack(padx=16, pady=(0, 4)); fields[key] = e

        msg_lbl = ctk.CTkLabel(dlg, text="", font=(FONT, 9), text_color=RED); msg_lbl.pack(pady=4)

        def save():
            data = {k: e.get().strip() for k, e in fields.items()}
            if not data["email"] or "@" not in data["email"]: msg_lbl.configure(text="Valid email required"); return
            ok, msg = self.app.vault.update_email_contact(contact_id, data["firstname"], data["lastname"], data["email"])
            if ok: dlg.destroy(); self.display_contacts()
            else: msg_lbl.configure(text=msg)

        bf = ctk.CTkFrame(dlg, fg_color="transparent"); bf.pack(pady=12)
        ctk.CTkButton(bf, text="Save", command=save, width=100, height=32, corner_radius=6, fg_color=GREEN, hover_color=GREEN_HOVER).pack(side="left", padx=4)
        ctk.CTkButton(bf, text="Cancel", command=dlg.destroy, width=100, height=32, corner_radius=6, fg_color=BG_CARD, hover_color=BG_CARD_HOVER).pack(side="left", padx=4)
