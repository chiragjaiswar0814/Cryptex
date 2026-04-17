# Cryptex

A local file encryption demonstration tool using **Fernet symmetric encryption**
(AES-128-CBC + HMAC-SHA256 via the `cryptography` library).

---

## Safety Constraint

> **This tool will only operate inside a directory named `SAFE_TESTING`.**  
> Any path that does not contain a `SAFE_TESTING` segment is rejected at runtime.

---

## Setup

```bash
pip install -r requirements.txt
```

---

## Usage

### 1. Generate a Key
Creates `cryptex.key` in the current directory. **Back this up — loss = permanent data loss.**

```bash
python cryptex.py --generate-key
```

### 2. Encrypt the Sandbox
Recursively encrypts all targeted file types in `./SAFE_TESTING/`.  
Each file is replaced with a `.cryptex` copy; the original is securely deleted.

```bash
python cryptex.py --encrypt
```

You can also point at a specific path:

```bash
python cryptex.py "C:\path\to\SAFE_TESTING" --encrypt
```

### 3. Audit (non-destructive)
Lists locked vs. unlocked files without modifying anything.

```bash
python cryptex.py --audit
```

### 4. Decrypt / Recover
Restores all `.cryptex` files back to their originals using the key.

```bash
python cryptex.py --decrypt
```

Using a custom key path:

```bash
python cryptex.py --decrypt --key-file "C:\backups\cryptex.key"
```

---

## How It Works

| Step | Detail |
|------|--------|
| **Key generation** | `Fernet.generate_key()` — produces a 32-byte URL-safe base64 key |
| **Encryption** | AES-128-CBC with a random IV + HMAC-SHA256 authentication tag |
| **File naming** | `report.txt` → `report.txt.cryptex` (original removed) |
| **Decryption** | Reads `.cryptex`, verifies HMAC, decrypts, restores original name |
| **Wrong key** | `InvalidToken` raised — no partial decryption, no data corruption |

---

## Targeted Extensions

```
.txt  .pdf  .docx  .xlsx  .pptx  .csv  .json  .xml  .md  .log
.jpg  .jpeg .png   .gif   .bmp   .zip  .html  .htm  .py  .ini
```

Edit `TARGET_EXTENSIONS` in `cryptex.py` to add or remove extensions.

---

## Project Structure

```
Cryptex/
├── cryptex.py          # Main encryption engine
├── cryptex.key         # Generated key file (DO NOT COMMIT)
├── requirements.txt
├── README.md
└── SAFE_TESTING/       # Sandbox — only folder the tool will touch
    ├── documents/
    │   ├── report.txt
    │   └── notes.md
    ├── data/
    │   ├── records.csv
    │   └── config.json
    └── images/
        └── photo_info.txt
```

---

## Warning

This tool is intended **for educational and demonstration purposes only**.  
Never use it on production data or outside of the designated sandbox.
