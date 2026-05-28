# 🔐 Password Manager
**Syntecxhub Cybersecurity Internship — Week 1, Project 2**

---

## Overview
A local, encrypted password manager built in Python. All credentials are stored in an AES-256 encrypted file on disk — nothing is sent to any server.

---

## Features
| Feature | Detail |
|---|---|
| Encryption | AES-256 via Fernet (symmetric) |
| Key Derivation | PBKDF2-HMAC-SHA256 (390,000 iterations) |
| Storage | Encrypted JSON (`vault.enc`) |
| Master Password | Required to unlock vault; never stored in plaintext |
| Password Generator | Cryptographically secure random passwords |
| Password Strength | Weak / Fair / Strong / Very Strong rating |
| CRUD | Add, Retrieve, Delete, Search, List |

---

## Installation

```bash
pip install cryptography
```

---

## Usage

```bash
python password_manager.py
```

### First Run
You will be prompted to create a master password. This derives the encryption key — **do not forget it**, there is no recovery option.

### Menu Options
1. **Add entry** — store site, username, password (manual or auto-generated), and notes
2. **Retrieve entry** — view full details for a site
3. **Delete entry** — permanently remove an entry
4. **Search entries** — search by site name or username
5. **List all entries** — see all stored sites at a glance
6. **Change master password** — re-encrypts vault with a new key
7. **Lock & Exit** — exits the program

---

## File Structure

```
password_manager.py   ← main program
vault.enc             ← AES-encrypted vault (created on first run)
vault.salt            ← random 32-byte salt for key derivation
```

> ⚠️ Keep `vault.enc` and `vault.salt` together. If you lose `vault.salt`, you cannot decrypt the vault.

---

## Security Design

- **PBKDF2-HMAC-SHA256** with 390,000 iterations (OWASP 2023 recommendation) makes brute-force attacks computationally expensive.
- **Fernet** guarantees authenticated encryption — tampering with the vault file is detected.
- **Salt** is randomly generated per-vault and stored separately.
- Master password is **never stored** anywhere — only the derived key is used at runtime.
- Passwords are **never written to disk in plaintext**.

---

## GitHub Repository
Name your repo: `Syntecxhub_PasswordManager`

---

*Built for Syntecxhub Cybersecurity Internship Program*
