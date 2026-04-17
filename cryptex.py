"""
Cryptex — Local File Encryption Demonstration Tool
Uses Fernet symmetric encryption (AES-128-CBC + HMAC-SHA256).

SAFETY: This script will ONLY operate inside a directory named SAFE_TESTING.
        Any attempt to target any other path will be rejected.
"""

import os
import sys
import argparse
import logging
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SAFE_DIRECTORY_NAME = "SAFE_TESTING"
KEY_FILE_NAME       = "cryptex.key"
ENCRYPTED_EXTENSION = ".cryptex"

# File extensions the encryptor will target (add/remove as needed)
TARGET_EXTENSIONS = {
    ".txt", ".pdf", ".docx", ".xlsx", ".pptx",
    ".csv", ".json", ".xml", ".md", ".log",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp",
    ".zip", ".html", ".htm", ".py", ".ini",
}

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    format="%(asctime)s  [%(levelname)s]  %(message)s",
    datefmt="%H:%M:%S",
    level=logging.INFO,
)
log = logging.getLogger("cryptex")

# ---------------------------------------------------------------------------
# Safety Gate
# ---------------------------------------------------------------------------

def _assert_safe_path(target: Path) -> None:
    """Raise RuntimeError if *target* is not inside a SAFE_TESTING folder."""
    resolved = target.resolve()
    parts = resolved.parts
    if SAFE_DIRECTORY_NAME not in parts:
        raise RuntimeError(
            f"[SAFETY BLOCK] Target path must contain a '{SAFE_DIRECTORY_NAME}' "
            f"directory segment.\n"
            f"  Resolved path : {resolved}\n"
            f"  This tool will NOT operate outside of '{SAFE_DIRECTORY_NAME}'."
        )

# ---------------------------------------------------------------------------
# Key Management
# ---------------------------------------------------------------------------

def generate_key(key_path: Path) -> None:
    """Generate a new Fernet key and write it to *key_path*."""
    if key_path.exists():
        log.warning("Key file already exists at '%s'. Delete it manually to regenerate.", key_path)
        return
    key = Fernet.generate_key()
    key_path.write_bytes(key)
    log.info("New key generated  →  %s", key_path)
    log.warning(
        "KEEP THIS KEY SAFE. Without it, encrypted files CANNOT be recovered."
    )


def load_key(key_path: Path) -> Fernet:
    """Load a Fernet instance from *key_path*."""
    if not key_path.exists():
        raise FileNotFoundError(
            f"Key file not found: '{key_path}'\n"
            f"  Run with --generate-key first."
        )
    key = key_path.read_bytes()
    return Fernet(key)

# ---------------------------------------------------------------------------
# Core Encryption / Decryption
# ---------------------------------------------------------------------------

def _collect_targets(folder: Path, *, for_encryption: bool) -> list[Path]:
    """Return all files in *folder* that should be processed."""
    targets: list[Path] = []
    for root, _dirs, files in os.walk(folder):
        for fname in files:
            fp = Path(root) / fname
            if for_encryption:
                # Skip already-encrypted files and the key file
                if fp.suffix == ENCRYPTED_EXTENSION:
                    continue
                if fp.name == KEY_FILE_NAME:
                    continue
                if fp.suffix.lower() in TARGET_EXTENSIONS:
                    targets.append(fp)
            else:
                # Only decrypt our own encrypted files
                if fp.suffix == ENCRYPTED_EXTENSION:
                    targets.append(fp)
    return targets


def encrypt_folder(folder: Path, fernet: Fernet) -> None:
    """Encrypt all targeted files inside *folder* in-place."""
    _assert_safe_path(folder)

    targets = _collect_targets(folder, for_encryption=True)
    if not targets:
        log.info("No eligible files found to encrypt in '%s'.", folder)
        return

    log.info("Encrypting %d file(s) in '%s' ...", len(targets), folder)
    ok = failed = 0

    for fp in targets:
        try:
            plaintext   = fp.read_bytes()
            ciphertext  = fernet.encrypt(plaintext)
            enc_path    = fp.with_suffix(fp.suffix + ENCRYPTED_EXTENSION)
            enc_path.write_bytes(ciphertext)
            fp.unlink()                        # remove original
            log.info("  [ENC]  %s  →  %s", fp.name, enc_path.name)
            ok += 1
        except Exception as exc:
            log.error("  [FAIL] %s  —  %s", fp.name, exc)
            failed += 1

    log.info("Done. Encrypted: %d  |  Failed: %d", ok, failed)


def decrypt_folder(folder: Path, fernet: Fernet) -> None:
    """Decrypt all .cryptex files inside *folder* in-place."""
    _assert_safe_path(folder)

    targets = _collect_targets(folder, for_encryption=False)
    if not targets:
        log.info("No encrypted files found in '%s'.", folder)
        return

    log.info("Decrypting %d file(s) in '%s' ...", len(targets), folder)
    ok = failed = 0

    for fp in targets:
        try:
            ciphertext  = fp.read_bytes()
            plaintext   = fernet.decrypt(ciphertext)
            # Strip the .cryptex suffix to restore the original filename
            original_path = fp.with_suffix("")
            original_path.write_bytes(plaintext)
            fp.unlink()                        # remove encrypted copy
            log.info("  [DEC]  %s  →  %s", fp.name, original_path.name)
            ok += 1
        except InvalidToken:
            log.error(
                "  [FAIL] %s  —  InvalidToken: wrong key or file is corrupt.", fp.name
            )
            failed += 1
        except Exception as exc:
            log.error("  [FAIL] %s  —  %s", fp.name, exc)
            failed += 1

    log.info("Done. Decrypted: %d  |  Failed: %d", ok, failed)

# ---------------------------------------------------------------------------
# Audit / Status
# ---------------------------------------------------------------------------

def audit_folder(folder: Path) -> None:
    """Print a status report of encrypted vs. plain files in *folder*."""
    _assert_safe_path(folder)
    plain = encrypted = 0
    for root, _dirs, files in os.walk(folder):
        for fname in files:
            fp = Path(root) / fname
            if fp.suffix == ENCRYPTED_EXTENSION:
                encrypted += 1
                log.info("  [LOCKED]   %s", fp.relative_to(folder))
            elif fp.name != KEY_FILE_NAME:
                plain += 1
                log.info("  [UNLOCKED] %s", fp.relative_to(folder))
    log.info("Summary: %d locked  |  %d unlocked", encrypted, plain)

# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cryptex",
        description=(
            "Cryptex — local file encryption demo.\n"
            "Operates ONLY inside a folder named SAFE_TESTING."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "folder",
        nargs="?",
        default=os.path.join(os.getcwd(), SAFE_DIRECTORY_NAME),
        help=f"Path to the {SAFE_DIRECTORY_NAME} folder (default: ./{SAFE_DIRECTORY_NAME})",
    )
    p.add_argument(
        "--key-file",
        default=KEY_FILE_NAME,
        metavar="PATH",
        help=f"Path to the key file (default: ./{KEY_FILE_NAME})",
    )

    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--generate-key",
        action="store_true",
        help="Generate a new encryption key and save it to --key-file.",
    )
    group.add_argument(
        "--encrypt",
        action="store_true",
        help="Encrypt all target files inside the SAFE_TESTING folder.",
    )
    group.add_argument(
        "--decrypt",
        action="store_true",
        help="Decrypt all .cryptex files inside the SAFE_TESTING folder.",
    )
    group.add_argument(
        "--audit",
        action="store_true",
        help="List locked/unlocked file status without modifying anything.",
    )
    return p


def main() -> int:
    parser = _build_parser()
    args   = parser.parse_args()

    folder   = Path(args.folder)
    key_path = Path(args.key_file)

    try:
        if args.generate_key:
            generate_key(key_path)
            return 0

        if args.audit:
            audit_folder(folder)
            return 0

        fernet = load_key(key_path)

        if args.encrypt:
            encrypt_folder(folder, fernet)
        elif args.decrypt:
            decrypt_folder(folder, fernet)

    except (RuntimeError, FileNotFoundError) as exc:
        log.error("%s", exc)
        return 1
    except KeyboardInterrupt:
        log.warning("Interrupted by user.")
        return 130

    return 0


if __name__ == "__main__":
    sys.exit(main())
