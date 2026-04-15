# Secure Vault - Password Manager

A robust, modern password manager built with security best practices.

## Features
- **Industry-Standard Encryption**: Uses AES-256-GCM for authenticated encryption.
- **Strong Key Derivation**: Argon2id for deriving master keys from passwords.
- **Zero-Knowledge Architecture**: Your data is encrypted locally and never sent anywhere in plain text.
- **Recovery System**: Emergency recovery kit and Shamir Secret Sharing support.
- **Modular UI**: Refactored, clean, and modern dark-mode GUI using CustomTkinter.
- **Secure Clipboard**: Auto-clearing clipboard to prevent sensitive data leaks.
- **Audit Logging**: Tracks security-relevant events for transparency.

## Tech Stack
- **Language**: Python 3
- **GUI**: CustomTkinter
- **Cryptographic Primitives**: Cryptography.io, Argon2-cffi
- **Data Validation**: Pydantic

## Installation
1. Clone the repository:
   ```bash
   git clone <your-repo-url>
   cd "Password Manager Completed Edition"
   ```
2. Create a virtual environment and install dependencies:
   ```bash
   python -m venv venv
   .\venv\Scripts\activate
   pip install -r secure_vault/requirements.txt
   ```
3. Run the application:
   ```bash
   python main.py
   ```

## Security
This application implements several layers of security, including memory safety measures and brute-force protection. No data is sent to external servers unless explicitly configured by the user (e.g., SMTP for credential sharing).
