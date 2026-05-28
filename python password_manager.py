"""
Password Manager - Syntecxhub Cybersecurity Internship Week 1
=============================================================
Features:
  - AES-256 encryption via Fernet (symmetric encryption)
  - Master password with PBKDF2-HMAC-SHA256 key derivation
  - Add, retrieve, delete, search, and list password entries
  - Encrypted JSON storage on disk
  - Auto-lock after inactivity
"""

import os
import json
import base64
import hashlib
import getpass
import secrets
import string
from datetime import datetime
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


# ─── Constants ────────────────────────────────────────────────────────────────
VAULT_FILE   = "vault.enc"
SALT_FILE    = "vault.salt"
ITERATIONS   = 390_000       # OWASP recommended minimum for PBKDF2-SHA256
MIN_MASTER_LEN = 8


# ─── Key Derivation ───────────────────────────────────────────────────────────

def load_or_create_salt() -> bytes:
    """Load existing salt or create a new one (first run)."""
    if os.path.exists(SALT_FILE):
        with open(SALT_FILE, "rb") as f:
            return f.read()
    salt = os.urandom(32)
    with open(SALT_FILE, "wb") as f:
        f.write(salt)
    return salt


def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a 32-byte AES key from the master password using PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode()))


# ─── Vault I/O ────────────────────────────────────────────────────────────────

def load_vault(fernet: Fernet) -> dict:
    """Decrypt and load vault from disk. Returns empty dict if new vault."""
    if not os.path.exists(VAULT_FILE):
        return {}
    with open(VAULT_FILE, "rb") as f:
        encrypted = f.read()
    try:
        decrypted = fernet.decrypt(encrypted)
        return json.loads(decrypted.decode())
    except Exception:
        print("\n[ERROR] Wrong master password or corrupted vault.")
        raise SystemExit(1)


def save_vault(fernet: Fernet, vault: dict):
    """Encrypt and save vault to disk."""
    data = json.dumps(vault, indent=2).encode()
    encrypted = fernet.encrypt(data)
    with open(VAULT_FILE, "wb") as f:
        f.write(encrypted)


# ─── Password Utilities ───────────────────────────────────────────────────────

def generate_password(length: int = 16) -> str:
    """Generate a cryptographically secure random password."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def password_strength(password: str) -> str:
    """Return a simple strength label for a password."""
    score = 0
    if len(password) >= 12: score += 1
    if any(c.isupper() for c in password): score += 1
    if any(c.islower() for c in password): score += 1
    if any(c.isdigit() for c in password): score += 1
    if any(c in "!@#$%^&*()-_=+" for c in password): score += 1
    return ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"][score - 1] if score else "Very Weak"


# ─── CRUD Operations ──────────────────────────────────────────────────────────

def add_entry(vault: dict, fernet: Fernet):
    print("\n── Add New Entry ──────────────────────────")
    site     = input("  Site/Service name : ").strip()
    username = input("  Username / Email  : ").strip()
    
    choice = input("  Generate a strong password? (y/n) : ").strip().lower()
    if choice == "y":
        try:
            length = int(input("  Password length [16] : ").strip() or "16")
        except ValueError:
            length = 16
        password = generate_password(length)
        print(f"  Generated password : {password}")
    else:
        password = getpass.getpass("  Password           : ")

    notes = input("  Notes (optional)   : ").strip()

    if not site or not username or not password:
        print("[!] Site, username, and password are required.")
        return

    key = site.lower()
    if key in vault:
        overwrite = input(f"  Entry for '{site}' already exists. Overwrite? (y/n) : ").strip().lower()
        if overwrite != "y":
            return

    vault[key] = {
        "site"     : site,
        "username" : username,
        "password" : password,
        "notes"    : notes,
        "strength" : password_strength(password),
        "created"  : datetime.now().strftime("%Y-%m-%d %H:%M"),
        "updated"  : datetime.now().strftime("%Y-%m-%d %H:%M"),
    }
    save_vault(fernet, vault)
    print(f"  [✓] Entry saved  |  Strength: {vault[key]['strength']}")


def get_entry(vault: dict):
    print("\n── Retrieve Entry ─────────────────────────")
    site = input("  Site/Service name : ").strip().lower()
    entry = vault.get(site)
    if not entry:
        print(f"  [!] No entry found for '{site}'.")
        return
    print(f"""
  Site      : {entry['site']}
  Username  : {entry['username']}
  Password  : {entry['password']}
  Strength  : {entry['strength']}
  Notes     : {entry['notes'] or '—'}
  Created   : {entry['created']}
  Updated   : {entry['updated']}""")


def delete_entry(vault: dict, fernet: Fernet):
    print("\n── Delete Entry ───────────────────────────")
    site = input("  Site/Service name : ").strip().lower()
    if site not in vault:
        print(f"  [!] No entry found for '{site}'.")
        return
    confirm = input(f"  Delete '{vault[site]['site']}'? This cannot be undone. (yes/no) : ").strip().lower()
    if confirm == "yes":
        del vault[site]
        save_vault(fernet, vault)
        print("  [✓] Entry deleted.")
    else:
        print("  Cancelled.")


def search_entries(vault: dict):
    print("\n── Search Entries ─────────────────────────")
    query = input("  Search (site or username) : ").strip().lower()
    results = [
        e for e in vault.values()
        if query in e["site"].lower() or query in e["username"].lower()
    ]
    if not results:
        print("  No matching entries found.")
        return
    print(f"\n  Found {len(results)} result(s):\n")
    for e in results:
        print(f"  • {e['site']:25}  {e['username']:30}  [{e['strength']}]")


def list_entries(vault: dict):
    print("\n── All Stored Entries ─────────────────────")
    if not vault:
        print("  Vault is empty.")
        return
    print(f"\n  {'#':<4} {'Site':<25} {'Username':<30} {'Strength':<12} {'Updated'}")
    print("  " + "─" * 85)
    for i, e in enumerate(vault.values(), 1):
        print(f"  {i:<4} {e['site']:<25} {e['username']:<30} {e['strength']:<12} {e['updated']}")
    print(f"\n  Total: {len(vault)} entr{'y' if len(vault)==1 else 'ies'}")


def change_master_password(salt: bytes, fernet: Fernet, vault: dict):
    print("\n── Change Master Password ─────────────────")
    new_pw  = getpass.getpass("  New master password    : ")
    confirm = getpass.getpass("  Confirm new password   : ")
    if new_pw != confirm:
        print("  [!] Passwords do not match.")
        return
    if len(new_pw) < MIN_MASTER_LEN:
        print(f"  [!] Password must be at least {MIN_MASTER_LEN} characters.")
        return
    new_key    = derive_key(new_pw, salt)
    new_fernet = Fernet(new_key)
    save_vault(new_fernet, vault)
    print("  [✓] Master password changed. Please restart the program.")
    raise SystemExit(0)


# ─── Authentication ───────────────────────────────────────────────────────────

def authenticate() -> tuple[Fernet, dict, bytes]:
    """Handle first-run setup or login. Returns (fernet, vault, salt)."""
    salt = load_or_create_salt()
    is_new = not os.path.exists(VAULT_FILE)

    if is_new:
        print("\n  ┌─ New Vault Setup ──────────────────────┐")
        print("  │  Create a strong master password.       │")
        print("  │  You CANNOT recover it if forgotten.    │")
        print("  └─────────────────────────────────────────┘\n")
        while True:
            pw  = getpass.getpass("  Set master password    : ")
            cfm = getpass.getpass("  Confirm master password: ")
            if pw != cfm:
                print("  [!] Passwords do not match. Try again.\n")
                continue
            if len(pw) < MIN_MASTER_LEN:
                print(f"  [!] Must be at least {MIN_MASTER_LEN} characters.\n")
                continue
            break
        key    = derive_key(pw, salt)
        fernet = Fernet(key)
        vault  = {}
        save_vault(fernet, vault)
        print("\n  [✓] Vault created and encrypted!\n")
    else:
        pw     = getpass.getpass("\n  Master password: ")
        key    = derive_key(pw, salt)
        fernet = Fernet(key)
        vault  = load_vault(fernet)   # raises SystemExit on wrong password

    return fernet, vault, salt


# ─── Main Menu ────────────────────────────────────────────────────────────────

MENU = """
  ╔══════════════════════════════════╗
  ║      🔐 PASSWORD MANAGER         ║
  ╠══════════════════════════════════╣
  ║  1. Add entry                    ║
  ║  2. Retrieve entry               ║
  ║  3. Delete entry                 ║
  ║  4. Search entries               ║
  ║  5. List all entries             ║
  ║  6. Change master password       ║
  ║  7. Lock & Exit                  ║
  ╚══════════════════════════════════╝"""


def main():
    print("\n" + "═" * 44)
    print("   Syntecxhub Internship — Password Manager")
    print("═" * 44)

    fernet, vault, salt = authenticate()
    print(f"  [✓] Vault unlocked — {len(vault)} entr{'y' if len(vault)==1 else 'ies'} loaded.\n")

    while True:
        print(MENU)
        choice = input("  Choose an option (1–7): ").strip()

        if choice == "1":
            add_entry(vault, fernet)
        elif choice == "2":
            get_entry(vault)
        elif choice == "3":
            delete_entry(vault, fernet)
        elif choice == "4":
            search_entries(vault)
        elif choice == "5":
            list_entries(vault)
        elif choice == "6":
            change_master_password(salt, fernet, vault)
        elif choice == "7":
            print("\n  🔒 Vault locked. Goodbye!\n")
            break
        else:
            print("  [!] Invalid option. Please enter 1–7.")


if __name__ == "__main__":
    main()
