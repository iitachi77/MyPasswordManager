"""
Secure email sender for sharing credentials with employees.
Uses SMTP with TLS/SSL for secure transmission.
"""

import smtplib
import ssl
import json
import os
import logging
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Optional, Dict
from pathlib import Path

logger = logging.getLogger(__name__)


class EmailConfig:
    """Stores SMTP configuration for sending emails."""

    def __init__(self, smtp_server: str = "", smtp_port: int = 587,
                 sender_email: str = "", sender_password: str = "",
                 sender_name: str = "Secure Vault", recent_recipients: list = None):
        self.smtp_server = smtp_server
        self.smtp_port = smtp_port
        self.sender_email = sender_email
        self.sender_password = sender_password
        self.sender_name = sender_name
        self.recent_recipients = recent_recipients if recent_recipients is not None else []

    def is_configured(self) -> bool:
        return all([self.smtp_server, self.sender_email, self.sender_password])

    def to_dict(self) -> Dict:
        return {
            "smtp_server": self.smtp_server,
            "smtp_port": self.smtp_port,
            "sender_email": self.sender_email,
            "sender_name": self.sender_name,
            "recent_recipients": self.recent_recipients
        }

    @staticmethod
    def from_dict(data: Dict) -> 'EmailConfig':
        return EmailConfig(
            smtp_server=data.get("smtp_server", ""),
            smtp_port=data.get("smtp_port", 587),
            sender_email=data.get("sender_email", ""),
            sender_password=data.get("sender_password", ""),
            sender_name=data.get("sender_name", "Secure Vault"),
            recent_recipients=data.get("recent_recipients", [])
        )


def _smtp_connect(config: EmailConfig):
    """
    Create an SMTP connection using the right method for the port.
    Port 465 = direct SSL, Port 587/other = STARTTLS.
    Returns the connected & authenticated server object.
    """
    context = ssl.create_default_context()

    if config.smtp_port == 465:
        server = smtplib.SMTP_SSL(config.smtp_server, config.smtp_port,
                                   timeout=15, context=context)
        server.ehlo()
    else:
        server = smtplib.SMTP(config.smtp_server, config.smtp_port, timeout=15)
        server.ehlo()
        server.starttls(context=context)
        server.ehlo()

    server.login(config.sender_email, config.sender_password)
    return server


class CredentialEmailSender:
    """Sends credential information to employees via email."""

    def __init__(self, config: EmailConfig):
        self.config = config

    def test_connection(self) -> tuple[bool, str]:
        """Test the SMTP connection. Returns (success, message)."""
        if not self.config.is_configured():
            return False, "Email not configured. Go to Settings > Email Settings."

        try:
            server = _smtp_connect(self.config)
            server.quit()
            return True, "Connection successful!"
        except smtplib.SMTPAuthenticationError:
            return False, "Authentication failed. Check email/password (use App Password for Gmail)."
        except smtplib.SMTPConnectError:
            return False, f"Cannot connect to {self.config.smtp_server}:{self.config.smtp_port}"
        except ConnectionRefusedError:
            return False, f"Connection refused by {self.config.smtp_server}:{self.config.smtp_port}. Check server/port."
        except TimeoutError:
            return False, f"Connection timed out. Check server address and port."
        except ssl.SSLError as e:
            if self.config.smtp_port == 587:
                return False, f"SSL error on port 587. Try port 465 for direct SSL."
            return False, f"SSL error: {e}"
        except OSError as e:
            return False, f"Network error: {e}"
        except Exception as e:
            return False, f"Connection failed: {e}"

    def send_credentials(self, recipient_email: str, entry_label: str,
                         username: str, password: str,
                         url: str = "", notes: str = "",
                         category: str = "", custom_message: str = "",
                         custom_attributes: dict = None) -> tuple[bool, str]:
        """
        Send credentials to an employee via email.
        custom_attributes: dict of label_name -> value for category-specific fields.
        """
        if not self.config.is_configured():
            return False, "Email not configured. Go to Settings > Email Settings."

        if not self.config.sender_password:
            return False, "Email password is not set. Check Settings > Email Settings."

        if not self.config.smtp_server:
            return False, "SMTP server is not set. Check Settings > Email Settings."

        attrs = custom_attributes or {}

        try:
            msg = MIMEMultipart("alternative")
            msg["From"] = f"{self.config.sender_name} <{self.config.sender_email}>"
            msg["To"] = recipient_email
            msg["Subject"] = f"Credentials: {entry_label}"

            html_body = self._build_email_html(
                entry_label, username, password, url, notes, category,
                custom_message, attrs
            )
            text_body = self._build_email_text(
                entry_label, username, password, url, notes, category,
                custom_message, attrs
            )

            msg.attach(MIMEText(text_body, "plain"))
            msg.attach(MIMEText(html_body, "html"))

            logger.debug(f"Attempting to connect to {self.config.smtp_server}:{self.config.smtp_port}")

            server = _smtp_connect(self.config)
            server.send_message(msg)
            server.quit()

            logger.info(f"Credentials for '{entry_label}' sent to {recipient_email}")
            return True, f"Credential email sent to {recipient_email}"

        except smtplib.SMTPAuthenticationError as e:
            error_msg = "Authentication failed. Verify your email/password in Settings > Email Settings. (For Gmail use App Password, not your regular password)"
            logger.error(f"SMTP Authentication Error: {e}")
            return False, error_msg
        except smtplib.SMTPRecipientsRefused as e:
            error_msg = f"Email address rejected by server: {recipient_email}"
            logger.error(f"SMTP Recipients Refused: {e}")
            return False, error_msg
        except smtplib.SMTPConnectError as e:
            error_msg = f"Cannot connect to {self.config.smtp_server}:{self.config.smtp_port}. Check server/port in Email Settings."
            logger.error(f"SMTP Connect Error: {e}")
            return False, error_msg
        except TimeoutError:
            return False, "Connection timed out. Check server address and port."
        except ConnectionRefusedError:
            return False, f"Connection refused. Check server/port."
        except smtplib.SMTPException as e:
            error_msg = f"SMTP Error: {str(e)[:100]}"
            logger.error(f"SMTP Error: {e}")
            return False, error_msg
        except Exception as e:
            error_msg = f"Failed to send: {str(e)[:100]}"
            logger.error(f"Failed to send email: {e}", exc_info=True)
            return False, error_msg

    def _build_email_html(self, label: str, username: str, password: str,
                          url: str, notes: str, category: str,
                          custom_message: str, custom_attributes: dict) -> str:
        cat_row = ""
        if category:
            cat_row = f"""
            <tr>
                <td style="padding:8px 12px;font-weight:bold;color:#94a3b8;width:120px;">Category</td>
                <td style="padding:8px 12px;color:#e2e8f0;">{category}</td>
            </tr>"""

        url_row = ""
        if url:
            url_row = f"""
            <tr>
                <td style="padding:8px 12px;font-weight:bold;color:#94a3b8;">URL</td>
                <td style="padding:8px 12px;"><a href="{url}" style="color:#60a5fa;">{url}</a></td>
            </tr>"""

        notes_row = ""
        if notes:
            notes_row = f"""
            <tr>
                <td style="padding:8px 12px;font-weight:bold;color:#94a3b8;">Notes</td>
                <td style="padding:8px 12px;color:#e2e8f0;">{notes}</td>
            </tr>"""

        # Build rows for custom attributes (category-specific labels)
        attr_rows = ""
        for attr_label, attr_value in custom_attributes.items():
            if attr_value and str(attr_value).strip():
                attr_rows += f"""
            <tr>
                <td style="padding:8px 12px;font-weight:bold;color:#94a3b8;">{attr_label}</td>
                <td style="padding:8px 12px;color:#e2e8f0;font-family:monospace;">{attr_value}</td>
            </tr>"""

        msg_section = ""
        if custom_message:
            msg_section = f"""
            <p style="color:#cbd5e1;margin:16px 0;">{custom_message}</p>"""

        return f"""
        <html>
        <body style="margin:0;padding:0;background:#0f172a;font-family:Arial,sans-serif;">
        <div style="max-width:600px;margin:20px auto;background:#1e293b;border-radius:12px;overflow:hidden;">
            <div style="background:#3b82f6;padding:20px 24px;">
                <h2 style="margin:0;color:#fff;font-size:20px;">Credentials: {label}</h2>
            </div>
            <div style="padding:24px;">
                {msg_section}
                <table style="width:100%;border-collapse:collapse;background:#0f172a;border-radius:8px;overflow:hidden;">
                    {cat_row}
                    <tr>
                        <td style="padding:8px 12px;font-weight:bold;color:#94a3b8;width:120px;">Username</td>
                        <td style="padding:8px 12px;color:#e2e8f0;font-family:monospace;">{username}</td>
                    </tr>
                    <tr style="background:#1a2332;">
                        <td style="padding:8px 12px;font-weight:bold;color:#94a3b8;">Password</td>
                        <td style="padding:8px 12px;color:#fbbf24;font-family:monospace;font-weight:bold;">{password}</td>
                    </tr>
                    {url_row}
                    {attr_rows}
                    {notes_row}
                </table>
                <p style="color:#64748b;font-size:12px;margin-top:20px;text-align:center;">
                    This email contains sensitive credentials. Please store them securely and delete this email after use.
                </p>
            </div>
        </div>
        </body>
        </html>
        """

    def _build_email_text(self, label: str, username: str, password: str,
                          url: str, notes: str, category: str,
                          custom_message: str, custom_attributes: dict) -> str:
        lines = [f"Credentials: {label}", "=" * 40]
        if custom_message:
            lines.append(f"\n{custom_message}\n")
        if category:
            lines.append(f"Category: {category}")
        lines.append(f"Username: {username}")
        lines.append(f"Password: {password}")
        if url:
            lines.append(f"URL: {url}")
        # Add custom attributes
        for attr_label, attr_value in custom_attributes.items():
            if attr_value and str(attr_value).strip():
                lines.append(f"{attr_label}: {attr_value}")
        if notes:
            lines.append(f"Notes: {notes}")
        lines.append("\n---")
        lines.append("This email contains sensitive credentials.")
        lines.append("Please store them securely and delete this email after use.")
        return "\n".join(lines)
