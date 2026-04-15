"""
Email contacts manager for managing saved email addresses with metadata.
Supports bulk import from CSV and search functionality.
"""

import csv
import json
import logging
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


class EmailContact:
    """Represents a saved email contact with metadata."""

    def __init__(self, email: str, firstname: str = "", lastname: str = "", phone: str = "", notes: str = ""):
        """
        Initialize email contact.

        Args:
            email: Email address
            firstname: Contact first name
            lastname: Contact last name
            phone: Contact phone number
            notes: Additional notes
        """
        self.id = str(uuid.uuid4())
        self.email = email
        self.firstname = firstname
        self.lastname = lastname
        self.phone = phone
        self.notes = notes
        self.created_at = datetime.now().isoformat()
        self.last_used = None

    def to_dict(self) -> Dict:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "email": self.email,
            "firstname": self.firstname,
            "lastname": self.lastname,
            "phone": self.phone,
            "notes": self.notes,
            "created_at": self.created_at,
            "last_used": self.last_used
        }

    @staticmethod
    def from_dict(data: Dict) -> 'EmailContact':
        """Create from dictionary."""
        contact = EmailContact(
            email=data.get("email", ""),
            firstname=data.get("firstname", ""),
            lastname=data.get("lastname", ""),
            phone=data.get("phone", ""),
            notes=data.get("notes", "")
        )
        contact.id = data.get("id", str(uuid.uuid4()))
        contact.created_at = data.get("created_at", contact.created_at)
        contact.last_used = data.get("last_used")
        return contact

    @property
    def full_name(self) -> str:
        """Get full name or email if no name."""
        name = f"{self.firstname} {self.lastname}".strip()
        return name or self.email

    def __repr__(self) -> str:
        return f"EmailContact({self.full_name}, {self.email})"


class EmailContactManager:
    """Manages saved email contacts (per-user isolated)."""

    def __init__(self, vault_dir: str = "~/.secure_vault", username: str = "default"):
        """
        Initialize email contact manager with user-specific storage.

        Args:
            vault_dir: Directory for storing contact files
            username: Username for per-user contact isolation
        """
        self.vault_dir = Path(vault_dir).expanduser()
        self.vault_dir.mkdir(exist_ok=True, parents=True)
        self.username = username.strip().lower()
        # Store contacts per-user: email_contacts_[username].json
        self.contacts_file = self.vault_dir / f"email_contacts_{self.username}.json"
        self.contacts: Dict[str, EmailContact] = {}  # Store by ID
        self._email_to_id: Dict[str, str] = {}  # Map email to ID for lookup
        self._load_contacts()
        logger.info(f"Email contact manager initialized for user '{self.username}'")

    def _load_contacts(self) -> None:
        """Load contacts from file."""
        try:
            if self.contacts_file.exists():
                with open(self.contacts_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    # Handle both old format (email as key) and new format (ID as key)
                    for key, contact_data in data.items():
                        contact = EmailContact.from_dict(contact_data)
                        self.contacts[contact.id] = contact
                        self._email_to_id[contact.email.lower()] = contact.id
                logger.info(f"Loaded {len(self.contacts)} email contacts")
        except Exception as e:
            logger.error(f"Failed to load contacts: {e}")
            self.contacts = {}
            self._email_to_id = {}

    def _save_contacts(self) -> None:
        """Save contacts to file."""
        try:
            data = {contact_id: contact.to_dict() for contact_id, contact in self.contacts.items()}
            with open(self.contacts_file, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            logger.debug(f"Saved {len(self.contacts)} email contacts")
        except Exception as e:
            logger.error(f"Failed to save contacts: {e}")

    def add_contact(self, email: str, firstname: str = "", lastname: str = "", 
                   phone: str = "", notes: str = "") -> Tuple[bool, str]:
        """
        Add a new email contact.

        Args:
            email: Email address
            firstname: First name
            lastname: Last name
            phone: Phone number
            notes: Notes

        Returns:
            Tuple of (success, message)
        """
        try:
            email = email.strip().lower()

            if not self._is_valid_email(email):
                return False, "Invalid email address"

            # Check if email already exists
            if email in self._email_to_id:
                return False, f"Contact with email '{email}' already exists"

            contact = EmailContact(email, firstname, lastname, phone, notes)
            self.contacts[contact.id] = contact
            self._email_to_id[email] = contact.id
            self._save_contacts()

            logger.info(f"Added email contact: {contact.full_name} ({email})")
            return True, f"Contact '{contact.full_name}' added successfully"

        except Exception as e:
            logger.error(f"Failed to add contact: {e}")
            return False, f"Failed to add contact: {e}"

    def update_contact(self, contact_id: str, firstname: str = "", lastname: str = "",
                      phone: str = "", notes: str = "") -> Tuple[bool, str]:
        """
        Update an existing email contact by ID.

        Args:
            contact_id: Contact ID
            firstname: First name
            lastname: Last name
            phone: Phone number
            notes: Notes

        Returns:
            Tuple of (success, message)
        """
        try:
            if contact_id not in self.contacts:
                return False, f"Contact not found"

            contact = self.contacts[contact_id]
            if firstname:
                contact.firstname = firstname
            if lastname:
                contact.lastname = lastname
            if phone is not None:
                contact.phone = phone
            if notes is not None:
                contact.notes = notes

            self._save_contacts()
            logger.info(f"Updated contact: {contact.full_name}")
            return True, "Contact updated successfully"

        except Exception as e:
            logger.error(f"Failed to update contact: {e}")
            return False, f"Failed to update contact: {e}"

    def delete_contact(self, contact_id: str) -> Tuple[bool, str]:
        """
        Delete an email contact by ID.

        Args:
            contact_id: Contact ID

        Returns:
            Tuple of (success, message)
        """
        try:
            if contact_id not in self.contacts:
                return False, f"Contact not found"

            contact = self.contacts[contact_id]
            name = contact.full_name
            email = contact.email.lower()
            
            del self.contacts[contact_id]
            if email in self._email_to_id:
                del self._email_to_id[email]
            self._save_contacts()

            logger.info(f"Deleted contact: {name}")
            return True, f"Contact '{name}' deleted"

        except Exception as e:
            logger.error(f"Failed to delete contact: {e}")
            return False, f"Failed to delete contact: {e}"

    def get_contact(self, email: str) -> Optional[EmailContact]:
        """Get a contact by email."""
        email_key = email.strip().lower()
        contact_id = self._email_to_id.get(email_key)
        if contact_id:
            return self.contacts.get(contact_id)
        return None

    def get_contact_by_id(self, contact_id: str) -> Optional[EmailContact]:
        """Get a contact by ID."""
        return self.contacts.get(contact_id)

    def list_all_contacts(self) -> List[EmailContact]:
        """Get all contacts."""
        return list(self.contacts.values())

    def search_contacts(self, query: str) -> List[EmailContact]:
        """
        Search contacts by name or email.

        Args:
            query: Search query

        Returns:
            List of matching contacts
        """
        query = query.lower().strip()
        results = []

        for contact in self.contacts.values():
            if (query in contact.email.lower() or 
                query in contact.firstname.lower() or 
                query in contact.lastname.lower() or 
                query in contact.full_name.lower()):
                results.append(contact)

        return results

    def import_csv(self, csv_file_path: str) -> Tuple[int, int, str]:
        """
        Import email contacts from CSV file.

        CSV should have columns: firstname, lastname, email, phone, notes

        Args:
            csv_file_path: Path to CSV file

        Returns:
            Tuple of (imported_count, skipped_count, message)
        """
        try:
            imported = 0
            skipped = 0
            errors = []

            if not Path(csv_file_path).exists():
                return 0, 0, f"File not found: {csv_file_path}"

            with open(csv_file_path, 'r', encoding='utf-8', errors='replace') as f:
                reader = csv.DictReader(f)

                if not reader.fieldnames:
                    return 0, 0, "CSV file is empty"

                # Check required field
                if "email" not in reader.fieldnames:
                    return 0, 0, "CSV must have 'email' column"

                for row_num, row in enumerate(reader, start=2):
                    try:
                        email = row.get("email", "").strip()

                        if not email:
                            skipped += 1
                            continue

                        if not self._is_valid_email(email):
                            errors.append(f"Row {row_num}: Invalid email '{email}'")
                            skipped += 1
                            continue

                        firstname = row.get("firstname", "").strip()
                        lastname = row.get("lastname", "").strip()
                        phone = row.get("phone", "").strip()
                        notes = row.get("notes", "").strip()

                        success, _ = self.add_contact(email, firstname, lastname, phone, notes)
                        if success:
                            imported += 1
                        else:
                            skipped += 1

                    except Exception as e:
                        errors.append(f"Row {row_num}: {e}")
                        skipped += 1

            message = f"Imported {imported} contact(s)"
            if skipped > 0:
                message += f", skipped {skipped}"
            if errors:
                message += f"\n\nErrors:\n" + "\n".join(errors[:5])

            logger.info(f"CSV import: {imported} imported, {skipped} skipped")
            return imported, skipped, message

        except Exception as e:
            logger.error(f"Failed to import CSV: {e}")
            return 0, 0, f"Import failed: {e}"

    def export_csv(self, output_file: str) -> Tuple[bool, str]:
        """
        Export all contacts to CSV file.

        Args:
            output_file: Path for output CSV file

        Returns:
            Tuple of (success, message)
        """
        try:
            if not self.contacts:
                return False, "No contacts to export"

            fieldnames = ["firstname", "lastname", "email", "phone", "notes", "created_at"]

            with open(output_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()

                for contact in sorted(self.contacts.values(), key=lambda c: c.email):
                    writer.writerow({
                        "firstname": contact.firstname,
                        "lastname": contact.lastname,
                        "email": contact.email,
                        "phone": contact.phone,
                        "notes": contact.notes,
                        "created_at": contact.created_at
                    })

            logger.info(f"Exported {len(self.contacts)} contacts to {output_file}")
            return True, f"Exported {len(self.contacts)} contact(s)"

        except Exception as e:
            logger.error(f"Failed to export CSV: {e}")
            return False, f"Export failed: {e}"

    def mark_used(self, email: str) -> None:
        """Mark a contact as recently used."""
        email = email.strip().lower()
        if email in self.contacts:
            self.contacts[email].last_used = datetime.now().isoformat()
            self._save_contacts()

    @staticmethod
    def _is_valid_email(email: str) -> bool:
        """Check if email format is valid."""
        return "@" in email and "." in email.split("@")[1]
