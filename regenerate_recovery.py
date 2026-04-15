#!/usr/bin/env python3
"""Regenerate recovery mechanism for existing vaults"""

import sys
import os
import json
sys.path.insert(0, '.')

from secure_vault.core.vault import SecureVault
from pathlib import Path

def regenerate_recovery_for_vault(vault_dir: str, master_password: str) -> bool:
    """
    Regenerate recovery mechanism for an existing vault.
    
    Args:
        vault_dir: Path to vault directory
        master_password: Master password to unlock vault
        
    Returns:
        bool: True if successful
    """
    try:
        vault_path = Path(vault_dir).expanduser()
        vault_file = vault_path / "vault.json"
        
        if not vault_file.exists():
            print(f"✗ Vault file not found: {vault_file}")
            return False
        
        print(f"Loading vault from {vault_dir}...")
        
        # Initialize vault and unlock with password
        vault = SecureVault(vault_dir=vault_dir)
        if not vault.unlock_vault(master_password):
            print("✗ Failed to unlock vault with master password")
            return False
        
        print("✓ Vault unlocked")
        
        # Get the vault key (this is what we'll encrypt with recovery key)
        vault_key = vault.key_manager.get_vault_key()
        if not vault_key:
            print("✗ Could not retrieve vault key")
            return False
        
        print("✓ Vault key retrieved")
        
        # Generate recovery mechanism
        recovery_info = vault.recovery_manager.setup_all_recovery_mechanisms(vault_key)
        
        # Encrypt vault key with recovery key
        recovery_key = vault.recovery_manager.emergency_kit.recovery_key
        encrypted_vault_key_with_recovery, nonce_recovery, tag_recovery = \
            vault.encryption.encrypt_aes_gcm(vault_key, recovery_key)
        
        # Load existing vault metadata
        with open(vault_file, 'r') as f:
            vault_metadata = json.load(f)
        
        # Add recovery encryption
        vault_metadata["encrypted_vault_key_for_recovery"] = {
            "ciphertext": encrypted_vault_key_with_recovery.hex(),
            "nonce": nonce_recovery.hex(),
            "tag": tag_recovery.hex()
        }
        
        # Save updated metadata
        with open(vault_file, 'w') as f:
            json.dump(vault_metadata, f, indent=2)
        
        print("✓ Vault metadata updated with recovery encryption")
        
        # Save recovery kit
        kit_file = vault_path / "emergency_recovery.json"
        vault.recovery_manager.emergency_kit.export_recovery_kit(str(kit_file))
        
        print(f"\n{'='*60}")
        print("✓ RECOVERY MECHANISM REGENERATED SUCCESSFULLY")
        print(f"{'='*60}")
        print(f"\nYour new Emergency Recovery Code:")
        print(f"{recovery_info['emergency_recovery_code']}")
        print(f"\nSave this code in a secure location!")
        print(f"Recovery kit exported to: {kit_file}")
        print(f"{'='*60}\n")
        
        return True
        
    except Exception as e:
        print(f"✗ Error: {e}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == "__main__":
    print("Secure Vault - Recovery Mechanism Regenerator")
    print("=" * 60)
    
    # Use default vault location
    vault_dir = "~/.secure_vault"
    vault_path = Path(vault_dir).expanduser()
    
    if not vault_path.exists():
        print(f"✗ Vault directory not found: {vault_path}")
        print("\nUsage: python regenerate_recovery.py")
        print("This script regenerates the recovery code for your existing vault.")
        sys.exit(1)
    
    # Get master password
    import getpass
    master_password = getpass.getpass("Enter your master password: ")
    
    if not master_password:
        print("✗ Password cannot be empty")
        sys.exit(1)
    
    # Regenerate recovery
    success = regenerate_recovery_for_vault(vault_dir, master_password)
    
    if success:
        print("Next steps:")
        print("1. Your vault is now set up with recovery!")
        print("2. You can now use the recovery code to unlock your vault")
        print("3. Navigate to the login screen and click 'Use Recovery Code'")
        sys.exit(0)
    else:
        print("Recovery regeneration failed!")
        sys.exit(1)
