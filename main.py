#!/usr/bin/env python3
"""
Secure Vault - Password Manager
Entry point for the application
"""

import sys
import os

# Add the parent directory to the path so we can import secure_vault
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

if __name__ == "__main__":
    from secure_vault.ui.gui import main
    main()
