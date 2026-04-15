"""
Secure Vault GUI - Entry Point
"""

import tkinter as tk
from secure_vault.ui.app import SecureVaultUI

def main():
    root = tk.Tk()
    app = SecureVaultUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()
