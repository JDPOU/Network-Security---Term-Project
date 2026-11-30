"""
nids_common.py - Shared helpers for the Mini NIDS (CYBS 4473, Track C / Idea 5)

Used by sensor.py, collector.py and verify_logs.py so that all three agree on
(1) how the shared HMAC key is loaded and (2) how a log record is hashed.
If these two things ever differ between scripts, HMAC checks or hash-chain
checks will fail, so they live in exactly one place.

Cryptographic primitives come from the Python standard library (hmac, hashlib);
no custom crypto is implemented here (requirement C2).
"""

import hashlib
import os
import sys

# The genesis "previous hash" used by the very first log record.
GENESIS_HASH = "0" * 64

# Default location of the shared secret: a file next to these scripts.
# Override with the NIDS_KEY_FILE environment variable if needed.
DEFAULT_KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nids.key")

KEY_HELP = (
    "Create one on the defender VM with:\n"
    "    python3 -c \"import secrets; print(secrets.token_hex(32))\" > nids.key\n"
    "    chmod 600 nids.key"
)


def load_secret_key(path=None):
    """Read the shared HMAC key from a file instead of hard-coding it in source.

    Keeping the key out of the code means it is never committed to GitHub
    (nids.key is listed in .gitignore) and can be rotated without editing code.
    """
    path = path or os.environ.get("NIDS_KEY_FILE", DEFAULT_KEY_FILE)
    try:
        with open(path, "rb") as f:
            key = f.read().strip()
    except FileNotFoundError:
        sys.exit(f"[ERROR] Shared key file not found: {path}\n{KEY_HELP}")
    if len(key) < 32:
        sys.exit(f"[ERROR] Shared key in {path} is too short (need 32+ characters).\n{KEY_HELP}")
    return key


def compute_record_hash(t_stamp, src_ip, event, reason, previous_hash):
    """SHA-256 over one alert record plus the previous record's hash.

    Fields are joined with '|' so that two different records can never produce
    the same input string (without a separator, "ab"+"c" and "a"+"bc" collide).
    """
    record = "|".join((t_stamp, src_ip, event, reason, previous_hash))
    return hashlib.sha256(record.encode("utf-8")).hexdigest()
