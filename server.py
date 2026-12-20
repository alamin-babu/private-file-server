#!/usr/bin/env python3
"""
Private file server - Python standard library only (no pip installs).

Serves the ``shared/`` folder behind a login.
Binds to 127.0.0.1 by default, so it is meant to be exposed through
Cloudflare Tunnel (see start-with-tunnel.bat) or Tailscale, NOT directly
to the public internet.

Security:
  - Passwords stored as PBKDF2-HMAC-SHA256 hashes (600k iterations, random salt)
  - Optional per-user TOTP two-factor login (authenticator app) + recovery codes
  - Multi-user accounts with roles: admin / user / viewer (read-only)
  - Server-side sessions, HttpOnly + SameSite=Lax cookies, Secure when behind HTTPS
  - Login rate-limiting per IP, account disable takes effect immediately
  - CSRF tokens on all state-changing requests (upload / delete / mkdir / logout)
  - Path-traversal protection (resolved path must stay inside shared/)
  - Dotfiles are never listed or served
  - Security headers on every response
  - Uploads are streamed to a temp file, size-capped, then atomically renamed
  - Local audit log + owner dashboard (no telemetry leaves this machine)

Enterprise/owner features (admin only, at /admin):
  - Live stats, recent activity and full audit-log export
  - Active-session list with remote revoke
  - User management (create / disable / delete / reset password / roles)
  - 2FA enrolment, storage usage, and one-click ZIP backups of shared/
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import html
import json
import mimetypes
import os
import re
import secrets
import shutil
import struct
import sys
import threading
import time
import urllib.parse
import zipfile
from collections import deque
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = BASE_DIR / "config.json"
DEFAULT_SHARED = BASE_DIR / "shared"
DEFAULT_DATA = BASE_DIR / "data"
SESSION_COOKIE = "session"
PENDING_COOKIE = "pending_2fa"
VERSION = "1.5.0"
CHUNK = 1024 * 1024  # 1 MiB streaming chunks
ROLES = ("admin", "user", "viewer")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,32}$")

INLINE_TYPES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".pdf": "application/pdf",
    ".txt": "text/plain; charset=utf-8",
    ".md": "text/plain; charset=utf-8",
    ".log": "text/plain; charset=utf-8",
}

RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL"} | {f"COM{i}" for i in range(1, 10)} | {
    f"LPT{i}" for i in range(1, 10)
}

# ---------------------------------------------------------------------------
# Password helpers
# ---------------------------------------------------------------------------

def hash_password(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def make_password_record(password: str, iterations: int = 600_000) -> dict:
    salt = secrets.token_bytes(16)
    return {
        "salt": salt.hex(),
        "password_hash": hash_password(password, salt, iterations).hex(),
        "iterations": iterations,
    }


def verify_password(password: str, record: dict) -> bool:
    try:
        expected = bytes.fromhex(record["password_hash"])
        salt = bytes.fromhex(record["salt"])
        iterations = int(record.get("iterations", 600_000))
    except Exception:
        return False
    actual = hash_password(password, salt, iterations)
    return hmac.compare_digest(actual, expected)


# ---------------------------------------------------------------------------
# Users, roles, TOTP 2FA, recovery codes
# ---------------------------------------------------------------------------

def make_user_record(username: str, password: str, role: str = "user") -> dict:
    rec = make_password_record(password)
    rec.update({
        "username": username,
        "role": role if role in ROLES else "user",
        "disabled": False,
        "totp_secret": None,
        "totp_enabled": False,
        "recovery_hashes": [],
        "created_at": int(time.time()),
    })
    return rec


def find_user(cfg: dict, username: str):
    for u in cfg.get("users", []):
        if u.get("username") == username:
            return u
    return None


def public_user(u: dict) -> dict:
    """Safe copy for display: no hashes, no TOTP secret."""
    return {
        "username": u.get("username", "?"),
        "role": u.get("role", "user"),
        "disabled": bool(u.get("disabled", False)),
        "totp_enabled": bool(u.get("totp_enabled") and u.get("totp_secret")),
        "created_at": u.get("created_at", 0),
    }


def save_config(path: Path, cfg: dict) -> None:
    path = Path(path)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _b32_decode(secret: str) -> bytes:
    s = re.sub(r"[^A-Z2-7]", "", secret.upper())
    s += "=" * (-len(s) % 8)
    return base64.b32decode(s)


def totp_secret_generate() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_code(secret_b32: str, at=None, digits: int = 6, period: int = 30) -> str:
    """RFC 6238 TOTP (SHA-1). `at` is a unix timestamp (float ok)."""
    if at is None:
        at = time.time()
    counter = int(at // period)
    key = _b32_decode(secret_b32)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def verify_totp(secret_b32: str, code: str, at=None) -> bool:
    code = re.sub(r"\D", "", code or "")
    if len(code) != 6 or not secret_b32:
        return False
    if at is None:
        at = time.time()
    for delta in (-30, 0, 30):  # tolerate one step of clock skew either way
        if hmac.compare_digest(totp_code(secret_b32, at + delta), code):
            return True
    return False


def make_recovery_codes(count: int = 8) -> list:
    return [secrets.token_hex(4).upper()[:4] + "-" + secrets.token_hex(4).upper()[:4]
            for _ in range(count)]


def recovery_hash(code: str) -> str:
    normalized = re.sub(r"[^A-Z0-9]", "", (code or "").upper())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Minimal QR Code generator (byte mode, EC levels L/M, versions 1-10).
# Pure standard library; used to show a scannable 2FA enrolment QR code
# without ever sending the TOTP secret to a third-party service.
# Algorithm follows the QR specification (mode/terminator/padding,
# Reed-Solomon over GF(256), masking + penalty evaluation, format/version
# BCH information). Verified against reference implementations in tests.
# ---------------------------------------------------------------------------

_QR_EC_TABLE = {
    # ec_per_block, [(blocks, data_codewords_per_block), ...] per version
    "L": [
        (7, [(1, 19)]), (10, [(1, 34)]), (15, [(1, 55)]), (20, [(1, 80)]),
        (26, [(1, 108)]), (18, [(2, 68)]), (20, [(2, 78)]), (24, [(2, 97)]),
        (30, [(2, 116)]), (18, [(2, 68), (2, 69)]),
    ],
    "M": [
        (10, [(1, 16)]), (16, [(1, 28)]), (26, [(1, 44)]), (18, [(2, 32)]),
        (24, [(2, 43)]), (16, [(4, 27)]), (18, [(4, 31)]), (22, [(2, 38), (2, 39)]),
        (22, [(3, 36), (2, 37)]), (26, [(4, 43), (1, 44)]),
    ],
}
_QR_ALIGNMENT = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
    7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50],
}
_QR_REMAINDER_BITS = {1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0}

_QR_EXP = [0] * 512
_QR_LOG = [0] * 256
_x = 1
for _i in range(255):
    _QR_EXP[_i] = _x
    _QR_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _QR_EXP[_i] = _QR_EXP[_i - 255]


def _qr_gf_mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _QR_EXP[_QR_LOG[a] + _QR_LOG[b]]


def _qr_rs_generator(degree):
    poly = [1]
    for i in range(degree):
        nxt = [0] * (len(poly) + 1)
        for j, coef in enumerate(poly):
            nxt[j] ^= _qr_gf_mul(coef, _QR_EXP[i])
            nxt[j + 1] ^= coef
        poly = nxt
    return list(reversed(poly))  # ascending internally -> descending [1, g1, ..., g_ec]


def _qr_rs_ecc(data, ec_len):
    gen = _qr_rs_generator(ec_len)  # [1, g1, ..., g_ec]
    rem = [0] * ec_len
    for byte in data:
        factor = byte ^ rem.pop(0)
        rem.append(0)
        if factor:
            for j in range(ec_len):
                rem[j] ^= _qr_gf_mul(gen[j + 1], factor)
    return rem


def _qr_format_bits(ec_level, mask):
    ec_bits = {"L": 0b01, "M": 0b00}[ec_level]
    data = (ec_bits << 3) | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ (0x537 if (rem >> 9) & 1 else 0)
    return ((data << 10) | (rem & 0x3FF)) ^ 0x5412


def _qr_version_bits(version):
    rem = version
    for _ in range(12):
        rem = (rem << 1) ^ (0x1F25 if (rem >> 11) & 1 else 0)
    return (version << 12) | (rem & 0xFFF)


def _qr_mask_applies(mask, y, x):
    if mask == 0:
        return (y + x) % 2 == 0
    if mask == 1:
        return y % 2 == 0
    if mask == 2:
        return x % 3 == 0
    if mask == 3:
        return (y + x) % 3 == 0
    if mask == 4:
        return (y // 2 + x // 3) % 2 == 0
    if mask == 5:
        return (y * x) % 2 + (y * x) % 3 == 0
    if mask == 6:
        return ((y * x) % 2 + (y * x) % 3) % 2 == 0
    return ((y + x) % 2 + (y * x) % 3) % 2 == 0


def _qr_penalty(matrix):
    size = len(matrix)
    score = 0
    lines = list(matrix) + [[matrix[y][x] for y in range(size)] for x in range(size)]
    for line in lines:  # rule 1: runs of >=5
        run_color, run_len = line[0], 1
        for cell in line[1:]:
            if cell == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    score += 3 + (run_len - 5)
                run_color, run_len = cell, 1
        if run_len >= 5:
            score += 3 + (run_len - 5)
    for y in range(size - 1):  # rule 2: 2x2 blocks
        for x in range(size - 1):
            c = matrix[y][x]
            if c == matrix[y][x + 1] == matrix[y + 1][x] == matrix[y + 1][x + 1]:
                score += 3
    pat1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0]
    pat2 = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1]
    for line in lines:  # rule 3: finder-like patterns
        s = "".join("1" if c else "0" for c in line)
        for pat in ("10111010000", "00001011101"):
            start = 0
            while True:
                idx = s.find(pat, start)
                if idx < 0:
                    break
                score += 40
                start = idx + 1
    dark = sum(sum(1 for c in row if c) for row in matrix)  # rule 4: balance
    total = size * size
    percent = dark * 100 // total
    score += (abs(percent - 50) // 5) * 10
    return score


def _qr_base_matrix(version):
    size = 4 * version + 17
    matrix = [[None] * size for _ in range(size)]
    function = [[False] * size for _ in range(size)]

    def set_module(x, y, dark):
        if 0 <= x < size and 0 <= y < size:
            matrix[y][x] = 1 if dark else 0
            function[y][x] = True

    def finder(ox, oy):
        for dy in range(-1, 8):
            for dx in range(-1, 8):
                if 0 <= dx <= 6 and dy in (0, 6):
                    dark = True
                elif 0 <= dy <= 6 and dx in (0, 6):
                    dark = True
                elif 2 <= dx <= 4 and 2 <= dy <= 4:
                    dark = True
                else:
                    dark = False
                set_module(ox + dx, oy + dy, dark)

    finder(0, 0)
    finder(size - 7, 0)
    finder(0, size - 7)

    for i in range(8, size - 8):  # timing patterns
        set_module(6, i, i % 2 == 0)
        set_module(i, 6, i % 2 == 0)

    finder_zones = [(0, 0), (size - 8, 0), (0, size - 8)]  # 8x8-ish corner areas (x,y)
    for cy in _QR_ALIGNMENT[version]:
        for cx in _QR_ALIGNMENT[version]:
            overlaps = any(cx - 2 < zx + 9 and cx + 2 >= zx and cy - 2 < zy + 9 and cy + 2 >= zy
                           for zx, zy in finder_zones)
            if overlaps:
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    set_module(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)

    # reserve format-info modules (filled per mask candidate)
    format_coords = ([(8, y) for y in range(9)] + [(x, 8) for x in range(9)] +
                     [(size - 1 - i, 8) for i in range(8)] + [(8, size - 7 + i) for i in range(7)])
    for x, y in format_coords:
        if not function[y][x]:
            matrix[y][x] = 0
            function[y][x] = True
    set_module(8, size - 8, True)  # dark module

    if version >= 7:  # reserve version-info areas
        for i in range(6):
            for j in range(3):
                set_module(i, size - 11 + j, False)
                set_module(size - 11 + j, i, False)
    return matrix, function


def _qr_place_format(matrix, version, ec_level, mask):
    size = len(matrix)
    bits = _qr_format_bits(ec_level, mask)
    b = [(bits >> i) & 1 for i in range(15)]  # LSB first along the placement path
    first = ([(8, y) for y in (0, 1, 2, 3, 4, 5, 7, 8)] +
             [(x, 8) for x in (7, 5, 4, 3, 2, 1, 0)])
    second = ([(size - 1 - i, 8) for i in range(8)] +
              [(8, size - 7 + i) for i in range(7)])
    for (x, y), bit in zip(first, b):
        matrix[y][x] = bit
    for (x, y), bit in zip(second, b):
        matrix[y][x] = bit
    matrix[size - 8][8] = 1  # dark module (x=8, y=size-8)
    if version >= 7:
        vbits = _qr_version_bits(version)
        for i in range(18):
            bit = (vbits >> i) & 1
            matrix[size - 11 + (i % 3)][i // 3] = bit
            matrix[i // 3][size - 11 + (i % 3)] = bit


def qr_matrix(data, ec_level="M", version=None, mask=None):
    """Return QR modules as list[list[int]] (1=dark), byte mode, versions 1-10."""
    ec_level = ec_level.upper()
    if ec_level not in _QR_EC_TABLE:
        raise ValueError("only EC levels L and M are supported")
    payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)

    def blocks_for(v):
        ec_len, groups = _QR_EC_TABLE[ec_level][v - 1]
        sizes = []
        for count, per in groups:
            sizes.extend([per] * count)
        return ec_len, sizes

    if version is None:
        for v in range(1, 11):
            _, sizes = blocks_for(v)
            header = 4 + (16 if v >= 10 else 8)
            if len(payload) * 8 + header <= sum(sizes) * 8:
                version = v
                break
        else:
            raise ValueError("data too long for QR versions 1-10 at this EC level")
    ec_len, block_sizes = blocks_for(version)
    capacity_bits = sum(block_sizes) * 8
    header_bits = 4 + (16 if version >= 10 else 8)
    if len(payload) * 8 + header_bits > capacity_bits:
        raise ValueError("data too long for requested QR version")

    bits = []

    def append(value, length):
        for i in range(length - 1, -1, -1):
            bits.append((value >> i) & 1)

    append(0b0100, 4)  # byte mode
    append(len(payload), 16 if version >= 10 else 8)
    for byte in payload:
        append(byte, 8)
    bits.extend([0] * min(4, capacity_bits - len(bits)))  # terminator
    while len(bits) % 8:
        bits.append(0)
    pad = 0xEC
    while len(bits) < capacity_bits:
        append(pad, 8)
        pad ^= 0xEC ^ 0x11
    data_cw = []
    for i in range(0, capacity_bits, 8):
        byte = 0
        for bit in bits[i:i + 8]:
            byte = (byte << 1) | bit
        data_cw.append(byte)

    data_blocks, ecc_blocks, offset = [], [], 0
    for size in block_sizes:
        block = data_cw[offset:offset + size]
        offset += size
        data_blocks.append(block)
        ecc_blocks.append(_qr_rs_ecc(block, ec_len))
    result = []
    for i in range(max(block_sizes)):
        for block in data_blocks:
            if i < len(block):
                result.append(block[i])
    for i in range(ec_len):
        for block in ecc_blocks:
            result.append(block[i])
    result_bits = []
    for byte in result:
        for i in range(7, -1, -1):
            result_bits.append((byte >> i) & 1)
    result_bits.extend([0] * _QR_REMAINDER_BITS[version])

    best = None
    masks = range(8) if mask is None else [mask]
    for m in masks:
        matrix, function = _qr_base_matrix(version)
        size = len(matrix)
        idx = 0
        upward = True
        x = size - 1
        while x > 0:
            if x == 6:
                x -= 1
            rows = range(size - 1, -1, -1) if upward else range(size)
            for y in rows:
                for dx in (0, -1):
                    xx = x + dx
                    if not function[y][xx]:
                        bit = result_bits[idx] if idx < len(result_bits) else 0
                        idx += 1
                        if _qr_mask_applies(m, y, xx):
                            bit ^= 1
                        matrix[y][xx] = bit
            upward = not upward
            x -= 2
        _qr_place_format(matrix, version, ec_level, m)
        score = _qr_penalty(matrix)
        if best is None or score < best[0]:
            best = (score, matrix)
    return best[1]


def qr_svg(data, ec_level="M") -> str:
    """Inline SVG QR code (quiet zone included). No external requests are made."""
    modules = qr_matrix(data, ec_level)
    size = len(modules)
    dim = size + 8
    path = []
    for y, row in enumerate(modules):
        x = 0
        while x < size:
            if row[x]:
                start = x
                while x < size and row[x]:
                    x += 1
                path.append(f"M{start + 4} {y + 4}h{x - start}v1h{-(x - start)}Z")
            else:
                x += 1
    d = "".join(path)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" '
            f'role="img" aria-label="QR code" style="width:min(240px,80%);height:auto;'
            f'background:#ffffff;border-radius:10px;display:block;margin:10px auto;">'
            f'<rect width="{dim}" height="{dim}" fill="#ffffff"/>'
            f'<path d="{d}" fill="#000000"/></svg>')


def valid_new_name(name: str) -> bool:
    """Validate a single file/folder name for upload/mkdir (not for reading)."""
    if not name or name in (".", "..") or name.startswith("."):
        return False
    if len(name) > 200:
        return False
    if any(ord(c) < 32 for c in name):
        return False
    if any(c in '<>:"/\\|?*' for c in name):
        return False
    stem = name.split(".")[0].upper()
    if stem in RESERVED_NAMES:
        return False
    return True


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def load_config(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    cfg.setdefault("host", "127.0.0.1")
    cfg.setdefault("port", 8000)
    cfg.setdefault("max_upload_mb", 2048)
    cfg.setdefault("max_storage_mb", 0)  # 0 = unlimited total size of shared/
    cfg.setdefault("session_hours", 168)
    cfg.setdefault("audit_log", "data/audit.log")

    if "users" not in cfg:
        # --- migrate v1 config (single username/password_hash) to v1.1 users[] ---
        if "password_hash" not in cfg or "salt" not in cfg:
            raise ValueError("config.json has no password hash - run: python server.py --setup")
        legacy = {
            "username": cfg.get("username", "admin"),
            "role": "admin",
            "disabled": False,
            "salt": cfg["salt"],
            "password_hash": cfg["password_hash"],
            "iterations": cfg.get("iterations", 600_000),
            "totp_secret": None,
            "totp_enabled": False,
            "recovery_hashes": [],
            "created_at": int(time.time()),
        }
        cfg["users"] = [legacy]

    for u in cfg["users"]:
        u.setdefault("role", "user")
        u.setdefault("disabled", False)
        u.setdefault("totp_secret", None)
        u.setdefault("totp_enabled", False)
        u.setdefault("recovery_hashes", [])
        u.setdefault("iterations", 600_000)
        u.setdefault("created_at", 0)
    if not cfg["users"]:
        raise ValueError("config.json has no users - run: python server.py --setup")
    return cfg


def run_setup(config_path: Path) -> int:
    print("=== Private File Server setup ===")
    interactive = "FILESERVER_SETUP_PASSWORD" not in os.environ
    try:
        username = input("Username [admin]: ").strip() or "admin"
    except EOFError:
        username = "admin"
    if not USERNAME_RE.match(username):
        print("Username must be 3-32 characters: letters, digits, _ . -", file=sys.stderr)
        return 1

    port = 8000
    if interactive:
        try:
            raw = input("Port [8000]: ").strip()
            if raw:
                port = int(raw)
                if not (1 <= port <= 65535):
                    raise ValueError
        except (EOFError, ValueError):
            port = 8000

    # FILESERVER_SETUP_PASSWORD exists only so automated tests can set up
    # without an interactive terminal. Do not use it in real deployments.
    password = os.environ.get("FILESERVER_SETUP_PASSWORD")
    if not password:
        password = getpass.getpass("Password (min 8 characters, 12+ recommended): ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Passwords do not match.", file=sys.stderr)
            return 1
        if len(password) < 12:
            print("Tip: 12+ characters is much stronger against online guessing.")
    if len(password) < 8:
        print("Password is too short (minimum 8 characters).", file=sys.stderr)
        return 1

    cfg = {"host": "127.0.0.1", "port": port,
           "max_upload_mb": 2048, "max_storage_mb": 0,
           "session_hours": 168, "audit_log": "data/audit.log",
           "users": [make_user_record(username, password, role="admin")]}
    save_config(Path(config_path), cfg)
    print(f"\nSaved {config_path}")
    print("Next: put files in the 'shared' folder, then start with")
    print("  start-permanent.bat   (permanent link, Windows)  or")
    print("  python server.py      (local / your own tunnel)")
    print("After starting, log in and open /admin to add users and enable 2FA.")
    return 0


def _prompt_password_twice(min_len: int = 8) -> str:
    while True:
        pw = getpass.getpass("Password: ")
        if len(pw) < min_len:
            print(f"Too short (minimum {min_len} characters).", file=sys.stderr)
            continue
        if pw != getpass.getpass("Confirm password: "):
            print("Passwords do not match.", file=sys.stderr)
            continue
        return pw


def cli_manage_users(config_path: Path, args) -> int:
    """--add-user / --list-users / --remove-user / --reset-password / --disable-user / --enable-user"""
    try:
        cfg = load_config(config_path)
    except Exception as e:
        print(f"Config error: {e}", file=sys.stderr)
        return 2

    if args.list_users:
        print(f"{'USERNAME':<20} {'ROLE':<8} {'STATUS':<10} 2FA")
        for u in cfg["users"]:
            p = public_user(u)
            print(f"{p['username']:<20} {p['role']:<8} "
                  f"{'disabled' if p['disabled'] else 'active':<10} "
                  f"{'on' if p['totp_enabled'] else 'off'}")
        return 0

    if args.add_user:
        name = args.add_user
        if not USERNAME_RE.match(name):
            print("Invalid username (3-32 chars: letters, digits, _ . -)", file=sys.stderr)
            return 1
        if find_user(cfg, name):
            print("User already exists.", file=sys.stderr)
            return 1
        role = args.user_role if args.user_role in ROLES else "user"
        cfg["users"].append(make_user_record(name, _prompt_password_twice(), role))
        save_config(config_path, cfg)
        print(f"Created user '{name}' with role '{role}'.")
        return 0

    def target(name):
        u = find_user(cfg, name)
        if not u:
            print(f"No such user: {name}", file=sys.stderr)
        return u

    if args.remove_user:
        u = target(args.remove_user)
        if not u:
            return 1
        if u.get("role") == "admin" and sum(
                1 for x in cfg["users"] if x.get("role") == "admin" and not x.get("disabled")) <= 1:
            print("Refusing: cannot remove the last admin.", file=sys.stderr)
            return 1
        cfg["users"] = [x for x in cfg["users"] if x["username"] != args.remove_user]
        save_config(config_path, cfg)
        print(f"Removed user '{args.remove_user}'.")
        return 0

    if args.reset_password:
        u = target(args.reset_password)
        if not u:
            return 1
        u.update(make_password_record(_prompt_password_twice()))
        save_config(config_path, cfg)
        print(f"Password updated for '{args.reset_password}'.")
        return 0

    if getattr(args, "disable_totp", None):
        # Physical-access recovery: PC owner sitting at the machine can
        # turn 2FA off for a locked-out account (never via the website).
        u = target(args.disable_totp)
        if not u:
            return 1
        u["totp_secret"] = None
        u["totp_enabled"] = False
        u["recovery_hashes"] = []
        save_config(config_path, cfg)
        print(f"2FA disabled for '{args.disable_totp}'. They can re-enrol from /admin.")
        return 0

    for name, disabled in ((args.disable_user, True), (args.enable_user, False)):
        if name:
            u = target(name)
            if not u:
                return 1
            u["disabled"] = disabled
            save_config(config_path, cfg)
            print(f"User '{name}' {'disabled' if disabled else 'enabled'}.")
            return 0
    return 0


# ---------------------------------------------------------------------------
# HTML pages
# ---------------------------------------------------------------------------

def page(title: str, body: str) -> bytes:
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
  :root {{
    --bg:#f4f6fb; --card:#ffffff; --ink:#17203a; --muted:#66738f; --line:#dde4f0;
    --brand:#4f46e5; --brand2:#2563eb; --ok:#16a34a; --warn:#d97706; --bad:#dc2626;
    --chip:#eef2ff; --shadow:0 10px 30px rgba(23,32,58,.10); color-scheme: light;
  }}
  body[data-theme="dark"] {{
    --bg:#0d1220; --card:#161e33; --ink:#e8ecf6; --muted:#93a0bd; --line:#263150;
    --chip:#1e2a4a; --shadow:0 10px 30px rgba(0,0,0,.45); color-scheme: dark;
  }}
  /* accent themes (user-selectable, remembered) */
  body[data-accent="emerald"] {{ --brand:#059669; --brand2:#0d9488; }}
  body[data-accent="sky"] {{ --brand:#0284c7; --brand2:#0891b2; }}
  body[data-accent="rose"] {{ --brand:#e11d48; --brand2:#ea580c; }}
  body[data-accent="amber"] {{ --brand:#d97706; --brand2:#ca8a04; }}
  body[data-accent="violet"] {{ --brand:#7c3aed; --brand2:#db2777; }}
  /* decorative vector backdrop: soft brand glows + dot/wave SVG pattern */
  body::before {{ content:""; position:fixed; inset:0; z-index:-1; pointer-events:none;
    background-image:
      radial-gradient(720px 420px at 88% -5%, color-mix(in srgb, var(--brand) 16%, transparent), transparent 65%),
      radial-gradient(640px 420px at -10% 105%, color-mix(in srgb, var(--brand2) 14%, transparent), transparent 65%),
      url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='132' height='132'%3E%3Ccircle cx='3' cy='3' r='1.6' fill='%236366f1' fill-opacity='0.13'/%3E%3Ccircle cx='69' cy='69' r='1.6' fill='%232563eb' fill-opacity='0.10'/%3E%3Cpath d='M0 96 Q 33 74 66 96 T 132 96' stroke='%236366f1' stroke-opacity='0.055' stroke-width='2.5' fill='none'/%3E%3Cpath d='M0 24 Q 33 44 66 24 T 132 24' stroke='%232563eb' stroke-opacity='0.045' stroke-width='2' fill='none'/%3E%3C/svg%3E");
    background-size:auto,auto,132px 132px; }}
  .admin-tabs {{ display:flex; gap:8px; flex-wrap:wrap; margin:14px 0 4px; }}
  .admin-tabs a {{ text-decoration:none; font-weight:700; color:var(--ink); background:var(--card);
    border:1px solid var(--line); padding:9px 16px; border-radius:999px; transition:.15s; }}
  .admin-tabs a:hover {{ border-color:var(--brand); transform:translateY(-1px); }}
  .admin-tabs a.active {{ background:linear-gradient(120deg,var(--brand),var(--brand2)); color:#fff; border:none; }}
  .accent-select {{ padding:7px 9px; border-radius:10px; font-weight:700; max-width:132px; }}
  /* ---- v1.5 file section: pagination, folder tree, card polish ---- */
  .pager {{ display:flex; gap:8px; align-items:center; justify-content:center; flex-wrap:wrap; margin:16px 0 6px; }}
  .pager .cur {{ background:linear-gradient(120deg,var(--brand),var(--brand2)); color:#fff; border:none; }}
  .pager button:disabled {{ opacity:.45; cursor:default; transform:none; }}
  .pager input[type="number"] {{ width:74px; padding:7px 9px; }}
  .sort-form {{ display:flex; gap:8px; align-items:center; flex-wrap:wrap; }}
  .side-tree {{ font-size:.9rem; }}
  .side-tree h4 {{ margin:2px 0 8px; font-size:.76rem; text-transform:uppercase; letter-spacing:.07em; opacity:.75; }}
  .side-tree a {{ display:block; color:#dbe4ff; text-decoration:none; padding:6px 9px; border-radius:9px;
    white-space:nowrap; overflow:hidden; text-overflow:ellipsis; transition:.13s; }}
  .side-tree a:hover {{ background:#ffffff1c; color:#fff; }}
  .side-tree a.active {{ background:#ffffff26; color:#fff; font-weight:700; }}
  .grid-view tbody tr {{ transition:transform .18s, border-color .18s, box-shadow .18s; }}
  .grid-view tbody tr:hover {{ transform:translateY(-3px); border-color:var(--brand); }}
  .grid-view td.namecell .icon {{ display:inline-flex; width:54px; height:54px; align-items:center; justify-content:center;
    border-radius:16px; background:var(--chip); font-size:1.65rem; margin:0 0 9px; }}
  .grid-view tr[data-type="folder"] .icon {{ background:#f59e0b26; }}
  .grid-view tr[data-type="image"] .icon {{ background:#38bdf826; }}
  .grid-view tr[data-type="pdf"] .icon {{ background:#ef444426; }}
  .grid-view tr[data-type="video"] .icon {{ background:#8b5cf626; }}
  .grid-view tr[data-type="audio"] .icon {{ background:#10b98126; }}
  .grid-view tr[data-type="archive"] .icon {{ background:#f59e0b30; }}
  .grid-view tr[data-type="code"] .icon {{ background:#6366f126; }}
  tbody tr.entry:hover {{ background:color-mix(in srgb, var(--brand) 6%, transparent); }}
  @media (max-width:860px) {{ .side-tree {{ display:none; }} }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
         background:var(--bg); color:var(--ink); }}
  header.topbar {{ position:sticky; top:0; z-index:10; display:flex; align-items:center; gap:14px;
    flex-wrap:wrap; padding:14px 22px; color:#fff;
    background:linear-gradient(120deg,var(--brand),var(--brand2)); box-shadow:var(--shadow); }}
  header.topbar a {{ color:#fff; text-decoration:none; }}
  .brand {{ font-weight:800; font-size:1.15rem; letter-spacing:.2px; }}
  .brand small {{ display:block; font-weight:500; font-size:.72rem; opacity:.85; }}
  main {{ max-width:1120px; margin:0 auto; padding:24px 18px 60px; }}
  a {{ color:var(--brand2); }}
  .card {{ background:var(--card); border:1px solid var(--line); border-radius:16px;
           box-shadow:var(--shadow); padding:20px; margin:18px 0; }}
  table {{ width:100%; border-collapse:collapse; }}
  th, td {{ text-align:left; padding:11px 10px; border-bottom:1px solid var(--line); vertical-align:middle; }}
  th {{ color:var(--muted); font-size:.82rem; text-transform:uppercase; letter-spacing:.06em; }}
  td.actions {{ white-space:nowrap; text-align:right; }}
  .meta {{ color:var(--muted); font-size:.9em; }}
  .icon {{ margin-right:9px; font-size:1.1em; }}
  button, .btn {{ cursor:pointer; border:1px solid var(--line); background:var(--card); color:var(--ink);
    padding:7px 13px; border-radius:10px; font-size:.93em; font-weight:600;
    text-decoration:none; display:inline-block; transition:.15s; }}
  button:hover, .btn:hover {{ border-color:var(--brand); transform:translateY(-1px); }}
  button.primary, .btn.primary {{ background:linear-gradient(120deg,var(--brand),var(--brand2)); color:#fff; border:none; }}
  button.danger:hover {{ background:#dc26261c; border-color:var(--bad); color:var(--bad); }}
  input, select {{ padding:10px 12px; border:1px solid var(--line); border-radius:10px;
    background:var(--card); color:var(--ink); font-size:.95rem; }}
  input:focus, select:focus {{ outline:2px solid var(--brand); outline-offset:1px; }}
  .login-box input {{ width:100%; margin:6px 0 14px; }}
  .auth-card label {{ display:block; font-weight:600; margin-top:12px; }}
  .auth-card label input {{ display:block; width:100%; margin-top:6px; }}
  /* ---- v1.2 app shell ---- */
  .shell {{ display:grid; grid-template-columns:258px minmax(0,1fr); min-height:100vh; }}
  .sidebar {{ padding:22px 18px; color:#eef1ff; display:flex; flex-direction:column; gap:18px;
    background:linear-gradient(180deg,#1e1b4b,#312e81 55%,#1d4ed8); position:sticky; top:0; height:100vh; }}
  .sidebar .brand {{ color:#fff; font-weight:800; font-size:1.2rem; text-decoration:none; line-height:1.25; }}
  .sidebar .brand small {{ display:block; font-weight:500; font-size:.74rem; opacity:.8; margin-top:3px; }}
  .snav {{ display:flex; flex-direction:column; gap:6px; }}
  .snav a {{ color:#dbe4ff; text-decoration:none; padding:11px 13px; border-radius:12px; font-weight:600;
             display:flex; gap:10px; align-items:center; transition:.15s; }}
  .snav a:hover {{ background:#ffffff1c; color:#fff; }}
  .snav a.active {{ background:#ffffff26; color:#fff; box-shadow:inset 3px 0 0 #fff; }}
  .side-card {{ background:#ffffff14; border:1px solid #ffffff24; border-radius:16px; padding:14px; font-size:.88rem; }}
  .meter {{ height:8px; background:#ffffff2a; border-radius:99px; overflow:hidden; margin:9px 0 6px; }}
  .meter > div {{ height:100%; background:linear-gradient(90deg,#818cf8,#38bdf8); }}
  .avatar {{ width:42px; height:42px; border-radius:50%; display:inline-flex; align-items:center; justify-content:center;
    background:linear-gradient(135deg,#818cf8,#38bdf8); color:#fff; font-weight:800; font-size:1.05rem; flex:none; }}
  .content {{ min-width:0; }}
  .topbar.slim {{ position:sticky; }}
  .topbar .search-form {{ display:flex; gap:8px; flex:1; min-width:180px; max-width:520px; }}
  .topbar .search-form input {{ flex:1; min-width:0; border:none; border-radius:999px; padding:10px 16px; }}
  .topbar .search-form button {{ flex:none; }}
  .topbar .kbd {{ flex:none; }}
  .grid-view td.actions {{ white-space:normal; display:flex; flex-wrap:wrap; gap:6px; padding-top:8px; }}
  .iconbtn {{ padding:7px 10px; }}
  .iconbtn.starred {{ color:#d97706; border-color:#d97706; background:#d977061c; }}
  .grid-view td.namecell {{ font-weight:600; word-break:break-word; }}
  .grid-view .icon {{ font-size:2rem; display:block; margin:2px 0 6px; }}
  .kbd {{ font-size:.72rem; border:1px solid var(--line); border-bottom-width:2px; border-radius:6px; padding:1px 6px; color:var(--muted); background:var(--card); }}
  @media (max-width:860px) {{
    .shell {{ grid-template-columns:1fr; }}
    .sidebar {{ position:static; height:auto; padding:14px 16px; gap:10px; }}
    .snav {{ flex-direction:row; overflow-x:auto; }}
    .snav a {{ flex:none; padding:9px 12px; }}
    .side-card.storage, .side-user {{ display:none; }}
  }}
  .error {{ color:var(--bad); background:#dc262614; border:1px solid #dc262655;
            padding:10px 12px; border-radius:10px; }}
  .okmsg {{ color:var(--ok); background:#16a34a14; border:1px solid #16a34a55;
            padding:10px 12px; border-radius:10px; }}
  .spacer {{ flex:1; }}
  .badge {{ display:inline-block; padding:2px 9px; border-radius:999px; background:var(--chip);
            font-size:.8rem; font-weight:700; }}
  .badge.warn {{ background:#d977061f; color:var(--warn); }}
  .badge.bad {{ background:#dc26261f; color:var(--bad); }}
  .badge.good {{ background:#16a34a1f; color:var(--ok); }}
  .stats {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:14px; margin:18px 0; }}
  .stat {{ background:var(--card); border:1px solid var(--line); border-radius:16px;
           box-shadow:var(--shadow); padding:18px; }}
  .stat .n {{ font-size:1.7rem; font-weight:800; }}
  .stat .l {{ color:var(--muted); font-size:.85rem; text-transform:uppercase; letter-spacing:.05em; }}
  .auth-wrap {{ min-height:100vh; display:flex; align-items:center; justify-content:center; padding:20px;
    background:radial-gradient(900px 500px at 15% 10%, #6366f155, transparent 60%),
               radial-gradient(800px 500px at 85% 90%, #2563eb44, transparent 60%),
               url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='132' height='132'%3E%3Ccircle cx='3' cy='3' r='1.6' fill='%236366f1' fill-opacity='0.13'/%3E%3Cpath d='M0 96 Q 33 74 66 96 T 132 96' stroke='%236366f1' stroke-opacity='0.06' stroke-width='2.5' fill='none'/%3E%3C/svg%3E"),
               var(--bg); background-size:auto,auto,132px 132px; }}
  .auth-card {{ width:min(420px,100%); background:var(--card); border:1px solid var(--line);
    border-radius:22px; box-shadow:var(--shadow); padding:32px 28px; }}
  .auth-card h1 {{ margin:.2em 0; font-size:1.6rem; }}
  .auth-logo {{ font-size:2.2rem; }}
  .crumbs {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin:6px 0 4px; }}
  .crumbs a {{ background:var(--card); border:1px solid var(--line); border-radius:999px;
    padding:6px 13px; text-decoration:none; font-weight:600; color:var(--ink); }}
  .crumbs a:hover {{ border-color:var(--brand); }}
  .toolbar {{ display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin:16px 0; }}
  .toolbar input[type="search"] {{ flex:1; min-width:180px; }}
  #drop {{ border:2px dashed var(--line); border-radius:16px; padding:26px; text-align:center;
           margin:16px 0; background:var(--card); transition:.15s; }}
  #drop.drag {{ border-color:var(--brand); background:var(--chip); }}
  #progress-wrap {{ height:10px; background:var(--line); border-radius:99px; overflow:hidden; margin:10px 0; display:none; }}
  #progress-bar {{ height:100%; width:0%; background:linear-gradient(90deg,var(--brand),var(--brand2)); transition:width .15s; }}
  #drag-overlay {{ position:fixed; inset:14px; z-index:50; display:none; align-items:center; justify-content:center;
    border:3px dashed var(--brand); border-radius:22px; background:color-mix(in srgb, var(--brand) 12%, transparent);
    font-size:1.4rem; font-weight:800; pointer-events:none; }}
  .empty {{ text-align:center; padding:48px 10px; color:var(--muted); }}
  .empty .big {{ font-size:3rem; }}
  .grid-view tbody {{ display:grid; grid-template-columns:repeat(auto-fill,minmax(190px,1fr)); gap:14px; padding:14px 0; }}
  .grid-view thead {{ display:none; }}
  .grid-view tbody tr {{ display:flex; flex-direction:column; gap:6px; background:var(--card);
    border:1px solid var(--line); border-radius:16px; padding:16px; box-shadow:var(--shadow); }}
  .grid-view td {{ border:none; padding:2px 0; }}
  .grid-view td.actions {{ text-align:left; margin-top:auto; }}
  .modal {{ position:fixed; inset:0; z-index:60; display:none; align-items:center; justify-content:center;
    background:rgba(5,8,20,.72); padding:18px; }}
  .modal.open {{ display:flex; }}
  .modal-box {{ background:var(--card); color:var(--ink); border-radius:18px; max-width:min(920px,100%);
    width:100%; max-height:88vh; overflow:auto; padding:16px; box-shadow:var(--shadow); }}
  .modal-box iframe, .modal-box img {{ width:100%; min-height:55vh; border:0; border-radius:10px; background:#fff; }}
  .modal-box pre {{ white-space:pre-wrap; word-break:break-word; }}
  #toast {{ position:fixed; bottom:18px; left:50%; transform:translateX(-50%); z-index:70; display:none;
    background:var(--ink); color:var(--card); padding:12px 20px; border-radius:12px; font-weight:600;
    box-shadow:var(--shadow); max-width:90vw; }}
  .secret {{ font-family:ui-monospace,Consolas,monospace; background:var(--chip); padding:12px;
             border-radius:10px; word-break:break-all; }}
  .cols {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:0 18px; }}
  .row-form {{ display:flex; gap:8px; flex-wrap:wrap; align-items:center; }}
  @media (max-width:640px) {{ td.hide-sm, th.hide-sm {{ display:none; }} .actions .btn, .actions button {{ padding:6px 9px; }} }}
</style>
<script>
  try {{ const t = localStorage.getItem('theme');
    if (t === 'dark' || (!t && matchMedia('(prefers-color-scheme: dark)').matches))
      document.documentElement.setAttribute('data-theme-init','dark');
    const a = localStorage.getItem('accent');
    if (a) document.documentElement.setAttribute('data-accent-init', a); }} catch(e) {{}}
  document.addEventListener('DOMContentLoaded', () => {{
    if (document.documentElement.getAttribute('data-theme-init') === 'dark')
      document.body.setAttribute('data-theme','dark');
    const ai = document.documentElement.getAttribute('data-accent-init');
    if (ai) {{ document.body.setAttribute('data-accent', ai);
      const sel = document.getElementById('accent-select'); if (sel) sel.value = ai; }}
  }});
  document.addEventListener('change', e => {{
    if (e.target && e.target.id === 'accent-select') {{
      document.body.setAttribute('data-accent', e.target.value);
      try {{ localStorage.setItem('accent', e.target.value); }} catch(err) {{}}
    }}
  }});
  function toggleTheme() {{
    const dark = document.body.getAttribute('data-theme') !== 'dark';
    document.body.setAttribute('data-theme', dark ? 'dark' : 'light');
    try {{ localStorage.setItem('theme', dark ? 'dark' : 'light'); }} catch(e) {{}}
  }}
</script></head><body>
{body}
</body></html>""".encode("utf-8")


def login_page(error: str = "", next_path: str = "/") -> bytes:
    err = f'<p class="error">{html.escape(error)}</p>' if error else ""
    body = f"""
<div class="auth-wrap"><main class="auth-card">
  <div class="auth-logo">🔒</div>
  <h1>Private Files</h1>
  <p class="meta">Sign in to access your files — from anywhere, securely.</p>
  {err}
  <form method="post" action="/login">
    <input type="hidden" name="next" value="{html.escape(next_path, quote=True)}">
    <label>Username<input name="username" autocomplete="username" required autofocus></label>
    <label>Password<input type="password" id="pw" name="password" autocomplete="current-password" required></label>
    <button type="button" class="btn" onclick="const p=document.getElementById('pw');p.type=p.type==='password'?'text':'password'">👁 Show password</button>
    <button type="submit" class="primary" style="width:100%; margin-top:14px; padding:12px;">Sign in →</button>
  </form>
  <p style="margin-top:14px;"><button type="button" onclick="toggleTheme()">🌓 Theme</button></p>
  <p class="meta" style="margin-top:10px;">🛡️ Encrypted connection · Passwords hashed · Activity logged locally</p>
</main></div>"""
    return page("Sign in - Private Files", body)


def totp_page(error: str = "") -> bytes:
    err = f'<p class="error">{html.escape(error)}</p>' if error else ""
    body = f"""
<div class="auth-wrap"><main class="auth-card">
  <div class="auth-logo">📱</div>
  <h1>Two-factor check</h1>
  <p class="meta">Enter the 6-digit code from your authenticator app — or one of your recovery codes.</p>
  {err}
  <form method="post" action="/login/2fa">
    <label>Code<input name="code" inputmode="text" autocomplete="one-time-code" required autofocus
      placeholder="123456 or recovery code" style="width:100%; letter-spacing:.08em;"></label>
    <button type="submit" class="primary" style="width:100%; margin-top:10px; padding:12px;">Verify →</button>
  </form>
  <form method="post" action="/logout" style="margin-top:10px;">
    <button type="submit" style="width:100%;">Cancel and sign out</button>
  </form>
  <p style="margin-top:12px;text-align:center;"><button type="button" onclick="toggleTheme()">🌓 Theme</button></p>
</main></div>"""
    return page("Two-factor check - Private Files", body)


def file_type(name: str, is_dir: bool) -> str:
    if is_dir:
        return "folder"
    ext = Path(name).suffix.lower()
    if ext in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".bmp", ".ico"):
        return "image"
    if ext == ".pdf":
        return "pdf"
    if ext in (".mp4", ".mkv", ".mov", ".webm", ".avi"):
        return "video"
    if ext in (".mp3", ".wav", ".flac", ".ogg", ".m4a"):
        return "audio"
    if ext in (".zip", ".rar", ".7z", ".tar", ".gz"):
        return "archive"
    if ext in (".py", ".js", ".ts", ".html", ".css", ".json", ".yml", ".yaml", ".sh", ".ps1"):
        return "code"
    if ext in (".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx"):
        return "doc"
    if ext in (".txt", ".md", ".log", ".csv"):
        return "text"
    return "file"


def file_icon(name: str, is_dir: bool) -> str:
    if is_dir:
        return "📁"
    ext = Path(name).suffix.lower()
    if ext in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".bmp", ".ico"):
        return "🖼️"
    if ext == ".pdf":
        return "📕"
    if ext in (".mp4", ".mkv", ".mov", ".webm", ".avi"):
        return "🎬"
    if ext in (".mp3", ".wav", ".flac", ".ogg", ".m4a"):
        return "🎵"
    if ext in (".zip", ".rar", ".7z", ".tar", ".gz"):
        return "🗜️"
    if ext in (".py", ".js", ".ts", ".html", ".css", ".json", ".yml", ".yaml", ".sh", ".ps1"):
        return "💻"
    if ext in (".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx"):
        return "📑"
    if ext in (".txt", ".md", ".log"):
        return "📄"
    return "📄"


def format_duration(seconds) -> str:
    seconds = int(seconds or 0)
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60}s"
    if seconds < 86400:
        return f"{seconds // 3600}h {(seconds % 3600) // 60}m"
    return f"{seconds // 86400}d {(seconds % 86400) // 3600}h"


def app_sidebar(username, role, active="", storage=None, csrf_token="", tree_html="") -> str:
    """Shared left-sidebar for every app page (Files/Recent/Starred/Trash/Admin/Profile)."""
    def nav(href, icon, label, key):
        cls = ' class="active"' if active == key else ""
        return f'<a href="{href}"{cls}><span>{icon}</span>{label}</a>'

    storage_html = ""
    if storage:
        s_total, s_count, s_max = storage
        if s_max and s_max > 0:
            pct = min(100, round(100 * s_total / (s_max * 1024 * 1024)))
            storage_html = f"""<div class="side-card storage">💾 Storage<div class="meter"><div style="width:{pct}%"></div></div>
              <span>{human_size(s_total)} of {human_size(s_max * 1024 * 1024)} · {s_count} files</span></div>"""
        else:
            storage_html = f"""<div class="side-card storage">💾 Storage<div class="meter"><div style="width:100%"></div></div>
              <span>{human_size(s_total)} used · {s_count} files · no quota</span></div>"""
    trash_link = nav("/trash", "🗑️", "Trash", "trash") if role != "viewer" else ""
    admin_link = nav("/admin", "⚙️", "Admin", "admin") if role == "admin" else ""
    logout_form = ""
    if csrf_token:
        logout_form = (f'<form method="post" action="/logout">'
                       f'<input type="hidden" name="csrf_token" value="{html.escape(csrf_token, quote=True)}">'
                       f'<button type="submit" style="width:100%;">Log out</button></form>')
    return f"""
  <aside class="sidebar">
    <a class="brand" href="/browse/">🔒 Private Files<small>personal cloud</small></a>
    <nav class="snav">
      {nav("/browse/", "📁", "Files", "files")}
      {nav("/recent", "🕐", "Recent", "recent")}
      {nav("/starred", "⭐", "Starred", "starred")}
      {trash_link}
      {admin_link}
      {nav("/profile", "👤", "Profile", "profile")}
    </nav>
    {tree_html}
    {storage_html}
    <div class="spacer"></div>
    <a class="side-card side-user" href="/profile" style="display:flex; gap:11px; align-items:center; text-decoration:none; color:inherit;" title="Your profile & security">
      <span class="avatar">{html.escape((username[:1] or "?").upper())}</span>
      <span style="min-width:0;"><strong style="display:block; overflow:hidden; text-overflow:ellipsis;">{html.escape(username)}</strong><span style="opacity:.8;">{html.escape(role)} · profile ›</span></span>
    </a>
    {logout_form}
  </aside>"""


def app_topbar(username, role, csrf_token, query="") -> str:
    return f"""
    <header class="topbar slim">
      <form class="search-form" method="get" action="/search">
        <input id="global-search" name="q" type="search" placeholder="🔎 Search all files..." value="{html.escape(query, quote=True)}">
        <button type="submit" class="primary">Search</button>
      </form>
      <span class="kbd hide-sm">Ctrl K</span>
      <span class="spacer"></span>
      <select id="accent-select" class="accent-select" title="Theme colour" aria-label="Theme colour">
        <option value="indigo">● Indigo</option>
        <option value="violet">● Violet</option>
        <option value="emerald">● Emerald</option>
        <option value="sky">● Sky</option>
        <option value="rose">● Rose</option>
        <option value="amber">● Amber</option>
      </select>
      <button id="theme-btn" type="button" title="Dark / light">🌓</button>
      <form method="post" action="/logout" style="display:inline">
        <input type="hidden" name="csrf_token" value="{html.escape(csrf_token, quote=True)}">
        <button type="submit">Log out</button></form>
    </header>"""


def shell_page(title, username, role, active, storage, csrf_token, content_html, query="") -> bytes:
    body = f"""
<div class="shell">
  {app_sidebar(username, role, active, storage, csrf_token)}
  <div class="content">
    {app_topbar(username, role, csrf_token, query)}
    <main>{content_html}</main>
  </div>
</div>
<div id="drag-overlay">⬆️ Drop to upload</div>
<div id="toast"></div>
<script>
document.getElementById('theme-btn').addEventListener('click', toggleTheme);
const gsearch = document.getElementById('global-search');
document.addEventListener('keydown', e => {{
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {{ e.preventDefault(); gsearch.focus(); gsearch.select(); }}
}});
</script>"""
    return page(title, body)


def listing_page(rel_parts, entries, csrf_token, username, role="user", mode="files",
                 heading="", favorites=frozenset(), storage=None, query="",
                 pagination=None, stats_line_override="", tree_html="") -> bytes:
    can_write = role != "viewer"
    is_folder_mode = mode == "files"
    show_write_ui = can_write and is_folder_mode

    crumbs = ['<a href="/browse/">🏠 Home</a>']
    if not is_folder_mode:
        crumbs.append('<span class="meta">›</span>')
        crumbs.append(f'<span class="badge">{html.escape(heading or mode)}</span>')
    else:
        acc = ""
        for part in rel_parts:
            acc += "/" + urllib.parse.quote(part)
            crumbs.append('<span class="meta">›</span>')
            crumbs.append(f'<a href="/browse{acc}">{html.escape(part)}</a>')

    rows = ""
    n_files = n_folders = total_size = 0
    for e in entries:
        name, is_dir, size, mtime = e["name"], e["is_dir"], e["size"], e["mtime"]
        rel = e.get("rel_full") or ("/".join(rel_parts + [name]) if rel_parts else name)
        quoted = "/".join(urllib.parse.quote(p) for p in rel.split("/"))
        icon = file_icon(name, is_dir)
        date = time.strftime("%Y-%m-%d %H:%M", time.localtime(mtime)) if mtime else ""
        if is_dir:
            n_folders += 1
            download_btn = f'<a class="btn iconbtn" title="Download folder as ZIP" href="/download-zip/{quoted}">⬇ ZIP</a>'
            name_html = f'<a href="/browse/{quoted}"><span class="icon">{icon}</span>{html.escape(name)}</a>'
        else:
            n_files += 1
            total_size += size
            download_btn = f'<a class="btn iconbtn" title="Download" href="/download/{quoted}">⬇</a>'
            name_html = f'<span class="icon">{icon}</span>{html.escape(name)}'
        size_txt = "—" if is_dir else human_size(size)

        preview = ""
        if not is_dir and Path(name).suffix.lower() in INLINE_TYPES:
            ext = Path(name).suffix.lower()
            kind = "img" if ext in (".png", ".jpg", ".jpeg", ".gif", ".webp") else ("pdf" if ext == ".pdf" else "text")
            preview = (f'<button class="iconbtn" data-preview="/download/{quoted}?inline=1" data-kind="{kind}" '
                       f'data-title="{html.escape(name, quote=True)}" title="Preview">👁</button> ')

        starred = rel in favorites
        star_btn = (f'<button class="iconbtn{" starred" if starred else ""}" data-star="{html.escape(rel, quote=True)}" '
                    f'title="{"Remove from favorites" if starred else "Add to favorites"}">{"★" if starred else "☆"}</button> ')

        info_btn = (f'<button class="iconbtn" data-info-name="{html.escape(name, quote=True)}" '
                    f'data-info-path="{html.escape(rel, quote=True)}" data-info-size="{html.escape(size_txt, quote=True)}" '
                    f'data-info-date="{html.escape(date, quote=True)}" '
                    f'data-info-type="{"Folder" if is_dir else (Path(name).suffix.lower().lstrip(".").upper() or "File")}" '
                    f'title="Details">ⓘ</button> ')

        rename_btn = ""
        share_btn = ""
        delete_btn = ""
        if show_write_ui:
            share_btn = (f'<button class="iconbtn" data-share="{html.escape(rel, quote=True)}" '
                         f'title="Create share link">🔗</button> ')
        if show_write_ui:
            rename_btn = f'<button class="iconbtn" data-rename="{html.escape(rel, quote=True)}" title="Rename">✏️</button> '
            delete_btn = f'<button class="iconbtn danger" data-delete="{html.escape(rel, quote=True)}" title="Move to trash">🗑</button>'
        rows += f"""<tr class="entry" data-type="{file_type(name, is_dir)}" data-name="{html.escape(name.lower(), quote=True)}" data-size="{size}" data-mtime="{int(mtime)}" data-dir="{1 if is_dir else 0}">
          <td class="namecell">{name_html}</td><td class="meta hide-sm">{size_txt}</td><td class="meta hide-sm">{date}</td>
          <td class="actions">{preview}{star_btn}{info_btn}{download_btn} {rename_btn}{share_btn}{delete_btn}</td></tr>\n"""

    parent_row = ""
    if is_folder_mode and rel_parts:
        parent = "/".join(urllib.parse.quote(p) for p in rel_parts[:-1])
        parent_href = f"/browse/{parent}" if parent else "/browse/"
        parent_row = f'<tr class="parent-row" data-name=""><td colspan="4"><a href="{parent_href}">⬆️ Up one level</a></td></tr>\n'

    def nav_item(href, icon, label, key):
        active = ' class="active"' if mode == key else ""
        return f'<a href="{href}"{active}><span>{icon}</span>{label}</a>'

    trash_link = nav_item("/trash", "🗑️", "Trash", "trash") if can_write else ""
    admin_link = nav_item("/admin", "⚙️", "Admin", "admin") if role == "admin" else ""
    storage_html = ""
    if storage:
        s_total, s_count, s_max = storage
        if s_max and s_max > 0:
            pct = min(100, round(100 * s_total / (s_max * 1024 * 1024)))
            storage_html = f"""<div class="side-card storage">💾 Storage<div class="meter"><div style="width:{pct}%"></div></div>
              <span>{human_size(s_total)} of {human_size(s_max * 1024 * 1024)} · {s_count} files</span></div>"""
        else:
            storage_html = f"""<div class="side-card storage">💾 Storage<div class="meter"><div style="width:100%"></div></div>
              <span>{human_size(s_total)} used · {s_count} files · no quota</span></div>"""

    upload_zone = ""
    if is_folder_mode:
        if can_write:
            upload_zone = """<div id="drop">⬆️ <strong>Drag &amp; drop files here</strong> to upload — or
              <label class="btn primary" for="file-input">Choose files</label>
              <input id="file-input" type="file" multiple hidden>
              <p class="meta">Uploads never overwrite existing files. Deleted files go to Trash, not gone forever.</p></div>
            <div id="progress-wrap"><div id="progress-bar"></div></div>
            <p id="status" class="meta"></p>"""
        else:
            upload_zone = '<p><span class="badge warn">👁 Read-only account</span> <span class="meta">You can browse, preview and download. Uploads are disabled for your role.</span></p>'

    empty_text = {
        "files": "This folder is empty.",
        "recent": "Nothing here yet — files you download or preview will show up in Recent.",
        "starred": "No favorites yet — tap ☆ on any file to pin it here.",
        "search": "No files match your search.",
    }.get(mode, "Nothing here yet.")
    empty_row = f'<tr class="empty-row"><td colspan="4" class="empty"><div class="big">📂</div>{html.escape(empty_text)}</td></tr>'

    if stats_line_override:
        stats_line = stats_line_override
    elif is_folder_mode:
        stats_line = f"{n_folders} folder(s) · {n_files} file(s) · {human_size(total_size)} in this folder"
    else:
        stats_line = f"{len(entries)} item(s)"

    # ---- pagination bar (server-side; folders may hold 10,000s of files) ----
    pager_html = ""
    browse_action = pagination.get("base_url", "/browse/") if pagination else "/browse/"
    if pagination:
        p_page, p_total_pages = pagination["page"], pagination["total_pages"]
        p_per, p_sort, p_total = pagination["per"], pagination.get("sort", ""), pagination["total"]

        def page_url(pnum):
            params = {"page": pnum, "per": p_per}
            if p_sort:
                params["sort"] = p_sort
            if mode == "search" and query:
                params["q"] = query
            return browse_action + "?" + urllib.parse.urlencode(params)

        def page_link(pnum, label, cls=""):
            return f'<a class="btn {cls}" href="{page_url(pnum)}">{label}</a>'

        nums = []
        wanted = sorted({1, p_total_pages, p_page - 1, p_page, p_page + 1} & set(range(1, p_total_pages + 1)))
        last_shown = 0
        for n in wanted:
            if n - last_shown > 1:
                nums.append('<span class="meta">…</span>')
            cls = "cur" if n == p_page else ""
            nums.append(f'<button class="cur" disabled>{n}</button>' if n == p_page else page_link(n, str(n)))
            last_shown = n
        prev_html = page_link(p_page - 1, "← Prev") if p_page > 1 else '<button disabled>← Prev</button>'
        next_html = page_link(p_page + 1, "Next →") if p_page < p_total_pages else '<button disabled>Next →</button>'
        hidden = "".join(
            f'<input type="hidden" name="{k}" value="{html.escape(str(v), quote=True)}">'
            for k, v in ({"per": p_per, "sort": p_sort} if p_sort else {"per": p_per}).items()
            if v != "")
        if mode == "search" and query:
            hidden += f'<input type="hidden" name="q" value="{html.escape(query, quote=True)}">'
        pager_html = f"""<nav class="pager">{prev_html}{''.join(nums)}{next_html}
          <span class="meta">Page {p_page} of {p_total_pages} · {p_total} total</span>
          <form method="get" action="{html.escape(browse_action, quote=True)}" class="row-form">{hidden}
            <input type="number" name="page" min="1" max="{p_total_pages}" value="{p_page}" aria-label="Go to page">
            <button type="submit">Go</button></form></nav>"""

    cur_sort = (pagination or {}).get("sort", "name") or "name"
    cur_per = (pagination or {}).get("per", 48)
    sort_opts = "".join(
        f'<option value="{v}"{" selected" if v == cur_sort else ""}>{label}</option>'
        for v, label in [("name", "Sort: Name"), ("newest", "Newest first"), ("oldest", "Oldest first"),
                         ("largest", "Largest first"), ("smallest", "Smallest first")])
    per_opts = "".join(
        f'<option value="{n}"{" selected" if n == cur_per else ""}>{n} / page</option>'
        for n in (24, 48, 96, 200))

    body_html = f"""
<div class="shell">
  {app_sidebar(username, role, mode, storage, csrf_token, tree_html=tree_html)}
  <div class="content">
    {app_topbar(username, role, csrf_token, query)}
    <main>
      <nav class="crumbs">{''.join(crumbs)}</nav>
      <p class="meta">{stats_line}</p>
      {upload_zone}
      <div class="toolbar">
        <span class="spacer"></span>
        <form class="sort-form" method="get" action="{html.escape(browse_action, quote=True)}">
          <input type="hidden" name="page" value="1">
          {f'<input type="hidden" name="q" value="{html.escape(query, quote=True)}">' if mode == "search" and query else ""}
          {f'<select name="sort" title="Sort (server-side)" onchange="this.form.submit()">{sort_opts}</select>' if is_folder_mode else ""}
          <select name="per" title="Items per page" onchange="this.form.submit()">{per_opts}</select>
        </form>
        <button id="view-list" type="button">☰ List</button>
        <button id="view-grid" type="button">▦ Grid</button>
        {'<button id="new-folder" type="button" class="primary">📁 New folder</button>' if show_write_ui else ''}
      </div>
      <div class="card" style="padding:6px 16px;">
      <div id="table-wrap">
      <table id="files"><thead><tr><th>Name</th><th class="hide-sm">Size</th><th class="hide-sm">Modified</th><th></th></tr></thead>
      <tbody id="files-body">{parent_row}{rows if rows else empty_row}</tbody></table>
      </div></div>
      {pager_html}
      <p class="meta" style="text-align:center;">🔒 Served from your own PC over an encrypted tunnel · No third-party storage</p>
    </main>
  </div>
</div>
<div id="drag-overlay">⬆️ Drop to upload</div>
<div class="modal" id="preview-modal"><div class="modal-box">
  <div style="display:flex; align-items:center; gap:10px;">
    <strong id="preview-title" style="flex:1; word-break:break-all;"></strong>
    <button id="preview-close" type="button">✕ Close</button></div>
  <div id="preview-content" style="margin-top:12px;"></div>
</div></div>
<div id="toast"></div>
<script>
const CSRF = {json.dumps(csrf_token)};
const HERE = {json.dumps("/".join(urllib.parse.quote(p) for p in rel_parts))};
const statusEl = document.getElementById('status');
const toastEl = document.getElementById('toast');
function toast(msg, ms) {{ toastEl.textContent = msg; toastEl.style.display = 'block';
  clearTimeout(toastEl._t); toastEl._t = setTimeout(() => toastEl.style.display = 'none', ms || 3500); }}
function esc(s) {{ const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }}

document.getElementById('theme-btn').addEventListener('click', toggleTheme);
const gsearch = document.getElementById('global-search');
document.addEventListener('keydown', e => {{
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {{ e.preventDefault(); gsearch.focus(); gsearch.select(); }}
  else if (e.key === '/' && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) {{
    e.preventDefault(); gsearch.focus(); }}
}});

// ---- sorting is server-side (works correctly across pages) ----------------

// ---- list / grid view (grid first-run default) ------------------------------
const wrap = document.getElementById('table-wrap');
function setView(v) {{ wrap.classList.toggle('grid-view', v === 'grid');
  try {{ localStorage.setItem('view', v); }} catch(e) {{}} }}
document.getElementById('view-list').addEventListener('click', () => setView('list'));
document.getElementById('view-grid').addEventListener('click', () => setView('grid'));
try {{ setView(localStorage.getItem('view') || 'grid'); }} catch(e) {{ setView('grid'); }}

// ---- favorites ---------------------------------------------------------------
document.querySelectorAll('[data-star]').forEach(btn => {{
  btn.addEventListener('click', async () => {{
    const res = await fetch('/star', {{method:'POST',
      headers:{{'X-CSRF-Token': CSRF, 'Content-Type':'application/json'}},
      body: JSON.stringify({{path: btn.dataset.star}})}});
    if (!res.ok) {{ toast('Failed: ' + await res.text(), 6000); return; }}
    const data = await res.json();
    btn.classList.toggle('starred', data.starred);
    btn.textContent = data.starred ? '★' : '☆';
    btn.title = data.starred ? 'Remove from favorites' : 'Add to favorites';
    toast(data.starred ? '⭐ Added to Starred' : 'Removed from Starred');
  }});
}});

// ---- rename ------------------------------------------------------------------
document.querySelectorAll('[data-rename]').forEach(btn => {{
  btn.addEventListener('click', async () => {{
    const rel = btn.dataset.rename;
    const current = rel.split('/').pop();
    const name = prompt('Rename to:', current);
    if (!name || name === current) return;
    const res = await fetch('/rename', {{method:'POST',
      headers:{{'X-CSRF-Token': CSRF, 'Content-Type':'application/json'}},
      body: JSON.stringify({{path: rel, name}})}});
    if (res.ok) {{ toast('✅ Renamed'); location.reload(); }}
    else toast('Rename failed: ' + await res.text(), 6000);
  }});
}});

// ---- share link ---------------------------------------------------------------
document.querySelectorAll('[data-share]').forEach(btn => {{
  btn.addEventListener('click', async () => {{
    const rel = btn.dataset.share;
    const hours = prompt('Share link valid for how many hours? (1-720)', '168');
    if (!hours) return;
    const res = await fetch('/share/' + rel.split('/').map(encodeURIComponent).join('/'), {{
      method:'POST', headers:{{'X-CSRF-Token': CSRF, 'Content-Type':'application/json'}},
      body: JSON.stringify({{hours: parseInt(hours, 10) || 168}})}});
    if (!res.ok) {{ toast('Share failed: ' + await res.text(), 6000); return; }}
    const data = await res.json();
    try {{ await navigator.clipboard.writeText(data.url); toast('🔗 Link copied — anyone with it can download (no login) until it expires'); }}
    catch(e) {{ prompt('Copy your share link:', data.url); }}
  }});
}});

// ---- upload with progress ------------------------------------------------------
function uploadFile(file) {{
  return new Promise((resolve, reject) => {{
    const xhr = new XMLHttpRequest();
    xhr.open('PUT', '/upload/' + HERE);
    xhr.setRequestHeader('X-CSRF-Token', CSRF);
    xhr.setRequestHeader('X-File-Name', encodeURIComponent(file.name));
    const bar = document.getElementById('progress-bar');
    const pwrap = document.getElementById('progress-wrap');
    if (bar && pwrap) {{ pwrap.style.display = 'block'; bar.style.width = '0%'; }}
    xhr.upload.onprogress = ev => {{ if (ev.lengthComputable && bar)
      bar.style.width = Math.round(100 * ev.loaded / ev.total) + '%'; }};
    xhr.onload = () => {{ if (xhr.status >= 200 && xhr.status < 300) resolve();
      else reject(new Error(file.name + ': ' + xhr.responseText)); }};
    xhr.onerror = () => reject(new Error(file.name + ': network error'));
    xhr.send(file);
  }});
}}
async function uploadAll(files) {{
  if (!files.length) return;
  if (statusEl) statusEl.textContent = 'Uploading ' + files.length + ' file(s)...';
  try {{
    for (const f of files) {{ if (statusEl) statusEl.textContent = '⬆️ ' + f.name;
      await uploadFile(f); }}
    toast('✅ Upload complete');
    setTimeout(() => location.reload(), 400);
  }} catch (e) {{ toast('Upload failed: ' + e.message, 6000);
    if (statusEl) statusEl.textContent = 'Upload failed: ' + e.message; }}
}}
const drop = document.getElementById('drop');
if (drop) {{
  drop.addEventListener('dragover', e => {{ e.preventDefault(); drop.classList.add('drag'); }});
  drop.addEventListener('dragleave', () => drop.classList.remove('drag'));
  drop.addEventListener('drop', e => {{ e.preventDefault(); drop.classList.remove('drag');
    uploadAll([...e.dataTransfer.files]); }});
  document.getElementById('file-input').addEventListener('change', e => uploadAll([...e.target.files]));
}}
const overlay = document.getElementById('drag-overlay');
let dragDepth = 0;
window.addEventListener('dragenter', e => {{ if (e.dataTransfer && [...e.dataTransfer.types].includes('Files')) {{
  dragDepth++; overlay.style.display = 'flex'; }} }});
window.addEventListener('dragleave', () => {{ dragDepth--;
  if (dragDepth <= 0) {{ dragDepth = 0; overlay.style.display = 'none'; }} }});
window.addEventListener('dragover', e => e.preventDefault());
window.addEventListener('drop', e => {{ e.preventDefault(); dragDepth = 0;
  overlay.style.display = 'none';
  if (drop && e.dataTransfer.files.length) uploadAll([...e.dataTransfer.files]); }});

const nf = document.getElementById('new-folder');
if (nf) nf.addEventListener('click', async () => {{
  const name = prompt('Folder name:');
  if (!name) return;
  const res = await fetch('/mkdir', {{method:'POST',
    headers:{{'X-CSRF-Token': CSRF, 'Content-Type':'application/json'}},
    body: JSON.stringify({{parent: HERE, name}})}});
  if (res.ok) {{ toast('✅ Folder created'); location.reload(); }}
  else toast('Failed: ' + await res.text(), 6000);
}});

document.querySelectorAll('[data-delete]').forEach(btn => {{
  btn.addEventListener('click', async () => {{
    const rel = btn.getAttribute('data-delete');
    if (!confirm('Move "' + rel + '" to Trash? You can restore it later.')) return;
    const url = '/delete/' + rel.split('/').map(encodeURIComponent).join('/');
    const res = await fetch(url, {{method:'DELETE', headers:{{'X-CSRF-Token': CSRF}}}});
    if (res.ok) {{ toast('🗑 Moved to Trash'); location.reload(); }}
    else toast('Delete failed: ' + await res.text(), 6000);
  }});
}});

// ---- preview + details modal -----------------------------------------------------
const modal = document.getElementById('preview-modal');
const modalContent = document.getElementById('preview-content');
const modalTitle = document.getElementById('preview-title');
function closeModal() {{ modal.classList.remove('open'); modalContent.innerHTML = ''; }}
document.querySelectorAll('[data-preview]').forEach(btn => {{
  btn.addEventListener('click', async () => {{
    modalTitle.textContent = btn.dataset.title;
    modalContent.innerHTML = '<p class="meta">Loading preview...</p>';
    modal.classList.add('open');
    const url = btn.dataset.preview, kind = btn.dataset.kind;
    if (kind === 'img') modalContent.innerHTML = '<img src="' + url + '" alt="">';
    else if (kind === 'pdf') modalContent.innerHTML = '<iframe src="' + url + '"></iframe>';
    else {{ try {{ const r = await fetch(url); const t = await r.text();
      const pre = document.createElement('pre'); pre.textContent = t;
      modalContent.innerHTML = ''; modalContent.appendChild(pre); }}
      catch (e) {{ modalContent.textContent = 'Preview failed.'; }} }}
  }});
}});
document.querySelectorAll('[data-info-name]').forEach(btn => {{
  btn.addEventListener('click', () => {{
    modalTitle.textContent = btn.dataset.infoName;
    modalContent.innerHTML =
      '<table>' +
      '<tr><th style="width:130px;">Path</th><td>' + esc(btn.dataset.infoPath) + '</td></tr>' +
      '<tr><th>Type</th><td>' + esc(btn.dataset.infoType) + '</td></tr>' +
      '<tr><th>Size</th><td>' + esc(btn.dataset.infoSize) + '</td></tr>' +
      '<tr><th>Modified</th><td>' + esc(btn.dataset.infoDate) + '</td></tr></table>';
    modal.classList.add('open');
  }});
}});
document.getElementById('preview-close').addEventListener('click', closeModal);
modal.addEventListener('click', e => {{ if (e.target === modal) closeModal(); }});
document.addEventListener('keydown', e => {{ if (e.key === 'Escape') closeModal(); }});
</script>"""
    return page("Private Files", body_html)


def _admin_tabs(active="overview") -> str:
    tabs = [
        ("overview", "/admin", "📊 Overview"),
        ("users", "/admin/users", "👥 Users"),
        ("sessions", "/admin/sessions", "🖥️ Sessions"),
        ("shares", "/admin/shares", "🔗 Shares"),
        ("backups", "/admin/backups", "🗄️ Backups"),
        ("audit", "/admin/audit", "📜 Audit log"),
    ]
    parts = []
    for key, href, label in tabs:
        cls = ' class="active"' if key == active else ""
        parts.append(f'<a href="{href}"{cls}>{label}</a>')
    links = "".join(parts)
    return f'<nav class="admin-tabs">{links}</nav>'


def _admin_security_block(me, csrf_field, pending_secret=None, pending_uri="", recovery_codes=None) -> str:
    block = ""
    if recovery_codes:
        codes = "".join(f"<div class='secret' style='margin:4px 0;'>{html.escape(c)}</div>" for c in recovery_codes)
        block += f"""<div class="okmsg"><strong>🎉 2FA enabled!</strong> Save these one-time recovery codes somewhere safe NOW — each works once if you lose your authenticator, and they will not be shown again.{codes}</div>"""
    if pending_secret:
        block += f"""
        <p><strong>Step 1:</strong> Scan this QR code with your authenticator app (Google/Microsoft Authenticator, Authy…):</p>
        <div style="text-align:center;">{qr_svg(pending_uri)}</div>
        <p class="meta">No camera? Add the account manually with this key:</p>
        <div class="secret">{html.escape(pending_secret)}</div>
        <p class="meta">Or open this link on your phone:<br>{html.escape(pending_uri)}</p>
        <form method="post" class="row-form" action="/admin/totp/confirm">{csrf_field()}
          <input name="code" required placeholder="6-digit code from the app" inputmode="numeric" autocomplete="one-time-code">
          <button type="submit" class="primary">Step 2: Confirm &amp; enable 2FA</button></form>"""
    elif me and me["totp_enabled"]:
        block += f"""
        <form method="post" class="row-form" action="/admin/totp/disable">{csrf_field()}
          <input type="password" name="password" placeholder="Your current password" required>
          <button type="submit" class="danger">Disable my 2FA</button></form>
        <p class="meta">Disabling also deletes your recovery codes. You can also manage this from your <a href="/profile">profile</a>.</p>"""
    else:
        block += """
        <form method="post" action="/admin/totp/start">""" + csrf_field() + """
          <button type="submit" class="primary">🔐 Enable 2FA for my account</button></form>
        <p class="meta">You'll scan a QR code with an authenticator app, then confirm a code.
        From then on, login needs password + that app (great if your link is ever shared).</p>"""
    return block


def _admin_user_rows(users, csrf_field) -> str:
    rows = ""
    for u in users:
        uname = html.escape(u["username"])
        role_opts = "".join(
            f'<option value="{r}"{" selected" if r == u["role"] else ""}>{r}</option>' for r in ROLES)
        status = ('<span class="badge bad">disabled</span>' if u["disabled"]
                  else '<span class="badge good">active</span>')
        tfa = ('<span class="badge good">on</span>' if u["totp_enabled"]
               else '<span class="badge">off</span>')
        created = time.strftime("%Y-%m-%d", time.localtime(u["created_at"])) if u["created_at"] else "—"
        toggle = ('<form method="post" action="/admin/users/' + urllib.parse.quote(u["username"]) + '/enable">' + csrf_field() +
                  '<button type="submit">Enable</button></form>') if u["disabled"] else \
                 ('<form method="post" action="/admin/users/' + urllib.parse.quote(u["username"]) + '/disable">' + csrf_field() +
                  '<button type="submit">Disable</button></form>')
        rows += f"""<tr class="user-row" data-name="{html.escape(u['username'].lower(), quote=True)}">
          <td><strong>{uname}</strong></td>
          <td><form method="post" class="row-form" action="/admin/users/{urllib.parse.quote(u['username'])}/role">{csrf_field()}
            <select name="role">{role_opts}</select><button type="submit">Set role</button></form></td>
          <td>{status}</td><td>{tfa}</td><td class="meta hide-sm">{created}</td>
          <td class="actions">
            <form method="post" class="row-form" style="justify-content:flex-end"
                  action="/admin/users/{urllib.parse.quote(u['username'])}/reset-password">{csrf_field()}
              <input type="password" name="new_password" placeholder="New password" required style="width:130px;">
              <button type="submit">Reset PW</button></form>
            <div class="row-form" style="justify-content:flex-end; margin-top:6px;">{toggle}
            <form method="post" action="/admin/users/{urllib.parse.quote(u['username'])}/delete"
                  onsubmit="return confirm('Delete user {uname}? Their sessions end immediately.')">{csrf_field()}
              <button type="submit" class="danger">Delete</button></form></div>
          </td></tr>\n"""
    return rows


def _admin_session_rows(sessions, csrf_field) -> str:
    rows = ""
    for s in sessions:
        token_disp = html.escape((s["token"][:8] + "…") if s.get("token") else "?")
        created = time.strftime("%m-%d %H:%M", time.localtime(s["created"])) if s.get("created") else "—"
        rows += f"""<tr><td><strong>{html.escape(s.get('user', '?'))}</strong></td>
          <td class="meta">{html.escape(s.get('ip', '?'))}</td>
          <td class="meta hide-sm" title="{html.escape(s.get('ua', ''), quote=True)}">{html.escape((s.get('ua') or '')[:48])}</td>
          <td class="meta hide-sm">{created}</td><td class="meta">{token_disp}</td>
          <td class="actions"><form method="post" action="/admin/sessions/revoke">{csrf_field()}
            <input type="hidden" name="token" value="{html.escape(s.get('token', ''), quote=True)}">
            <button type="submit" class="danger">Revoke</button></form></td></tr>\n"""
    if not sessions:
        rows = '<tr><td colspan="6" class="empty">No active sessions right now besides this page load.</td></tr>'
    return rows


def _admin_event_rows(events) -> str:
    rows = ""
    for ev in events:
        badge_cls = {"login_success": "good", "totp_success": "good", "upload": "good", "backup_created": "good"}.get(ev.get("event"), "")
        if str(ev.get("event", "")).endswith(("_failure", "_failed")) or ev.get("event") in ("login_failure",):
            badge_cls = "bad"
        rows += f"""<tr><td class="meta">{html.escape(str(ev.get('ts', ''))[5:16].replace('T', ' '))}</td>
          <td><span class="badge {badge_cls}">{html.escape(str(ev.get('event', '?')))}</span></td>
          <td>{html.escape(str(ev.get('user') or '—'))}</td>
          <td class="meta hide-sm">{html.escape(str(ev.get('ip') or '—'))}</td>
          <td class="meta">{html.escape(str(ev.get('detail') or '')[:110])}</td></tr>\n"""
    if not events:
        rows = '<tr><td colspan="5" class="empty">No activity logged yet. Downloads, uploads and logins will appear here.</td></tr>'
    return rows


def _admin_backup_rows(backups, csrf_field) -> str:
    rows = ""
    for b in backups:
        bdate = time.strftime("%Y-%m-%d %H:%M", time.localtime(b["mtime"]))
        rows += f"""<tr><td>{html.escape(b['name'])}</td>
          <td class="meta">{human_size(b['size'])}</td><td class="meta hide-sm">{bdate}</td>
          <td class="actions"><a class="btn" href="/admin/backup/download/{urllib.parse.quote(b['name'])}">⬇ Download</a>
          <form method="post" style="display:inline" action="/admin/backup/delete"
                onsubmit="return confirm('Delete this backup?')">{csrf_field()}
            <input type="hidden" name="name" value="{html.escape(b['name'], quote=True)}">
            <button type="submit" class="danger">Delete</button></form></td></tr>\n"""
    if not backups:
        rows = '<tr><td colspan="4" class="empty">No backups yet. Create one below — it zips your whole shared folder.</td></tr>'
    return rows


def _admin_share_rows(shares, csrf_field) -> str:
    rows = ""
    for s in (shares or []):
        exp_date = time.strftime("%Y-%m-%d %H:%M", time.localtime(s.get("exp", 0))) if s.get("exp") else "—"
        rows += f"""<tr><td><strong>{html.escape(s.get('path', '?'))}</strong>
          <div class="meta">/s/{html.escape((s.get('token') or '')[:10])}…</div></td>
          <td>{html.escape(s.get('created_by', '?'))}</td>
          <td class="meta">{exp_date}</td><td class="meta">{s.get('downloads', 0)}</td>
          <td class="actions"><form method="post" action="/admin/shares/revoke">{csrf_field()}
            <input type="hidden" name="token" value="{html.escape(s.get('token', ''), quote=True)}">
            <button type="submit" class="danger">Revoke</button></form></td></tr>\n"""
    if not shares:
        rows = '<tr><td colspan="5" class="empty">No active share links. Use 🔗 on any file to create one.</td></tr>'
    return rows


def _admin_storage(stats):
    return (stats.get("storage_bytes", 0), stats.get("file_count", 0), stats.get("max_storage_mb", 0))


def admin_page(stats, users, sessions, events, backups, csrf_token, username,
               pending_secret=None, pending_uri="", recovery_codes=None, message="", shares=None) -> bytes:
    """Admin Overview tab (stats + my 2FA + latest activity + quick links)."""
    def csrf_field():
        return f'<input type="hidden" name="csrf_token" value="{html.escape(csrf_token, quote=True)}">'

    me = next((u for u in users if u["username"] == username), None)
    my_tfa = "—"
    if me:
        my_tfa = '<span class="badge good">Enabled ✅</span>' if me["totp_enabled"] else '<span class="badge warn">Not enabled</span>'
    security_block = _admin_security_block(me, csrf_field, pending_secret, pending_uri, recovery_codes)
    msg_html = f'<p class="okmsg">{html.escape(message)}</p>' if message else ""
    content = f"""
  {_admin_tabs("overview")}
  <h1>⚙️ Owner Dashboard</h1>
  {msg_html}
  <div class="stats">
    <div class="stat"><div class="n">{format_duration(stats.get('uptime_sec', 0))}</div><div class="l">Server uptime</div></div>
    <div class="stat"><div class="n">{stats.get('total_requests', 0)}</div><div class="l">Requests</div></div>
    <div class="stat"><div class="n">{human_size(stats.get('storage_bytes', 0))}</div><div class="l">Files stored ({stats.get('file_count', 0)})</div></div>
    <div class="stat"><div class="n">{human_size(stats.get('disk_free', 0))}</div><div class="l">Disk free</div></div>
    <div class="stat"><div class="n">{stats.get('downloads', 0)}</div><div class="l">Downloads · {human_size(stats.get('download_bytes', 0))}</div></div>
    <div class="stat"><div class="n">{stats.get('uploads', 0)}</div><div class="l">Uploads · {human_size(stats.get('upload_bytes', 0))}</div></div>
    <div class="stat"><div class="n">{stats.get('login_success', 0)} <span class="meta">/ {stats.get('login_failure', 0)} failed</span></div><div class="l">Logins OK / failed</div></div>
    <a class="stat" href="/admin/users" style="text-decoration:none;color:inherit;"><div class="n">{stats.get('users_count', 0)}</div><div class="l">User accounts →</div></a>
  </div>
  <p class="meta">📡 All telemetry on this page is computed &amp; stored <strong>locally on this PC</strong> (audit log in <code>data/audit.log</code>). Nothing is sent to any third party.</p>
  <div class="cols">
    <section class="card"><h2>🔐 My security (2FA)</h2>
      <p>Status: {my_tfa}</p>{security_block}</section>
    <section class="card"><h2>🧭 Manage</h2>
      <p><a class="btn" href="/admin/users">👥 Users ({stats.get('users_count', 0)})</a>
         <a class="btn" href="/admin/sessions">🖥️ Sessions ({len(sessions)})</a></p>
      <p><a class="btn" href="/admin/shares">🔗 Share links ({len(shares or [])})</a>
         <a class="btn" href="/admin/backups">🗄️ Backups ({len(backups)})</a></p>
      <p><a class="btn" href="/admin/audit">📜 Full audit log</a>
         <a class="btn" href="/profile">👤 My profile</a></p>
      <p class="meta">Tip: each section also lives in the tabs above — logins, downloads and uploads appear in the audit log within a second.</p>
    </section>
  </div>
  <section class="card"><h2>📜 Recent activity</h2>
    <p><a class="btn" href="/admin/audit">📄 View full log (paginated)</a>
    <a class="btn" href="/admin/audit/export">⬇ Export full audit log</a>
    <span class="meta">Latest 10 — most recent first.</span></p>
    <div style="overflow-x:auto;"><table><thead><tr><th>Time</th><th>Event</th><th>User</th><th class="hide-sm">IP</th><th>Detail</th></tr></thead>
    <tbody>{_admin_event_rows(events)}</tbody></table></div></section>"""
    return shell_page("Owner Dashboard - Private Files", username, "admin", "admin",
                      _admin_storage(stats), csrf_token, content)


def admin_users_page(users, csrf_token, username, storage=None, message="") -> bytes:
    def csrf_field():
        return f'<input type="hidden" name="csrf_token" value="{html.escape(csrf_token, quote=True)}">'

    msg_html = f'<p class="okmsg">{html.escape(message)}</p>' if message else ""
    content = f"""
  {_admin_tabs("users")}
  <h1>👥 Users</h1>
  {msg_html}
  <section class="card"><h2>➕ Create user</h2>
    <form method="post" action="/admin/users/create">{csrf_field()}
      <div class="row-form">
        <input name="username" required placeholder="Username, e.g. sara">
        <input type="password" name="password" required placeholder="Password (12+ recommended)">
        <select name="role">
          <option value="user">user — browse, upload, download</option>
          <option value="viewer">viewer — read-only (no upload/delete)</option>
          <option value="admin">admin — full control incl. dashboard</option>
        </select>
        <button type="submit" class="primary">Create user</button>
      </div></form></section>
  <section class="card"><h2>All accounts ({len(users)})</h2>
    <div class="toolbar" style="margin-top:4px;"><input type="search" id="user-filter" placeholder="🔎 Filter users..."></div>
    <div style="overflow-x:auto;"><table><thead><tr><th>User</th><th>Role</th><th>Status</th><th>2FA</th><th class="hide-sm">Created</th><th></th></tr></thead>
    <tbody id="users-body">{_admin_user_rows(users, csrf_field)}</tbody></table></div></section>
  <script>
  const uf = document.getElementById('user-filter');
  if (uf) uf.addEventListener('input', () => {{
    const q = uf.value.trim().toLowerCase();
    document.querySelectorAll('.user-row').forEach(r => {{
      r.style.display = (!q || r.dataset.name.includes(q)) ? '' : 'none'; }});
  }});
  </script>"""
    return shell_page("Users - Admin", username, "admin", "admin", storage, csrf_token, content)


def admin_sessions_page(sessions, csrf_token, username, storage=None, message="") -> bytes:
    def csrf_field():
        return f'<input type="hidden" name="csrf_token" value="{html.escape(csrf_token, quote=True)}">'

    msg_html = f'<p class="okmsg">{html.escape(message)}</p>' if message else ""
    content = f"""
  {_admin_tabs("sessions")}
  <h1>🖥️ Active sessions</h1>
  {msg_html}
  <p class="meta">Everyone currently signed in. Revoking a session signs that device out immediately.</p>
  <section class="card"><div style="overflow-x:auto;"><table>
    <thead><tr><th>User</th><th>IP</th><th class="hide-sm">Device</th><th class="hide-sm">Signed in</th><th>Token</th><th></th></tr></thead>
    <tbody>{_admin_session_rows(sessions, csrf_field)}</tbody></table></div></section>"""
    return shell_page("Sessions - Admin", username, "admin", "admin", storage, csrf_token, content)


def admin_shares_page(shares, csrf_token, username, storage=None, message="") -> bytes:
    def csrf_field():
        return f'<input type="hidden" name="csrf_token" value="{html.escape(csrf_token, quote=True)}">'

    msg_html = f'<p class="okmsg">{html.escape(message)}</p>' if message else ""
    content = f"""
  {_admin_tabs("shares")}
  <h1>🔗 Share links</h1>
  {msg_html}
  <p class="meta">Anyone with a share link can download that one file (or folder as ZIP) — no login — until it expires. Revoke any link instantly.</p>
  <section class="card"><div style="overflow-x:auto;"><table>
    <thead><tr><th>File</th><th>By</th><th>Expires</th><th>Downloads</th><th></th></tr></thead>
    <tbody>{_admin_share_rows(shares, csrf_field)}</tbody></table></div></section>"""
    return shell_page("Shares - Admin", username, "admin", "admin", storage, csrf_token, content)


def admin_backups_page(backups, csrf_token, username, storage=None, message="") -> bytes:
    def csrf_field():
        return f'<input type="hidden" name="csrf_token" value="{html.escape(csrf_token, quote=True)}">'

    msg_html = f'<p class="okmsg">{html.escape(message)}</p>' if message else ""
    content = f"""
  {_admin_tabs("backups")}
  <h1>🗄️ Backups of shared/</h1>
  {msg_html}
  <section class="card">
    <form method="post" action="/admin/backup/create">{csrf_field()}
      <button type="submit" class="primary">🗄️ Create backup ZIP now</button></form>
    <div style="overflow-x:auto; margin-top:10px;"><table>
    <thead><tr><th>File</th><th>Size</th><th class="hide-sm">Created</th><th></th></tr></thead>
    <tbody>{_admin_backup_rows(backups, csrf_field)}</tbody></table></div></section>"""
    return shell_page("Backups - Admin", username, "admin", "admin", storage, csrf_token, content)


def trash_page(items, csrf_token, username, role, storage=None) -> bytes:
    def csrf_field():
        return f'<input type="hidden" name="csrf_token" value="{html.escape(csrf_token, quote=True)}">'

    rows = ""
    for it in items:
        date = time.strftime("%Y-%m-%d %H:%M", time.localtime(it["ts"])) if it.get("ts") else "—"
        icon = "📁" if it.get("is_dir") else file_icon(it.get("name", ""), False)
        item_id = urllib.parse.quote(it["id"])
        rows += f"""<tr>
          <td><span class="icon">{icon}</span><strong>{html.escape(it.get('name', '?'))}</strong>
              <div class="meta">was: {html.escape(it.get('original_rel', '?'))} · by {html.escape(it.get('deleted_by', '?'))}</div></td>
          <td class="meta">{human_size(it.get('size', 0))}</td>
          <td class="meta hide-sm">{date}</td>
          <td class="actions">
            <form method="post" style="display:inline" action="/trash/{item_id}/restore">{csrf_field()}
              <button type="submit" class="primary">↩️ Restore</button></form>
            <form method="post" style="display:inline" action="/trash/{item_id}/delete-permanent"
                  onsubmit="return confirm('Delete forever? This cannot be undone.')">{csrf_field()}
              <button type="submit" class="danger">Delete forever</button></form>
          </td></tr>\n"""
    if not items:
        rows = '<tr><td colspan="4" class="empty"><div class="big">🗑️</div>Trash is empty.<br><span class="meta">Deleted files land here first — restore them anytime.</span></td></tr>'

    empty_form = ""
    if items:
        empty_form = f"""<form method="post" action="/trash/empty" style="display:inline"
          onsubmit="return confirm('Permanently delete EVERYTHING in Trash?')">{csrf_field()}
          <button type="submit" class="danger">Empty trash</button></form>"""

    body = f"""
<div class="shell">
  {app_sidebar(username, role, "trash", storage, csrf_token)}
  <div class="content">
  {app_topbar(username, role, csrf_token)}
<main>
  <h1>🗑️ Trash</h1>
  <p class="meta">Deleted files wait here — restore them to their original place, or delete forever. {empty_form}</p>
  <section class="card"><div style="overflow-x:auto;"><table>
    <thead><tr><th>Item</th><th>Size</th><th class="hide-sm">Deleted</th><th></th></tr></thead>
    <tbody>{rows}</tbody></table></div></section>
</main>
  </div>
</div>
<script>
document.getElementById('theme-btn').addEventListener('click', toggleTheme);
const gs = document.getElementById('global-search');
if (gs) document.addEventListener('keydown', e => {{ if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {{ e.preventDefault(); gs.focus(); gs.select(); }} }});
</script>"""
    return page("Trash - Private Files", body)


def audit_page(events, total, page_no, per, query, csrf_token, username, storage=None) -> bytes:
    def csrf_field():
        return f'<input type="hidden" name="csrf_token" value="{html.escape(csrf_token, quote=True)}">'

    rows = ""
    for ev in events:
        badge_cls = "good" if ev.get("event") in ("login_success", "totp_success", "upload", "backup_created") else ""
        if str(ev.get("event", "")).endswith(("_failure", "_failed")) or ev.get("event") == "login_failure":
            badge_cls = "bad"
        rows += f"""<tr><td class="meta">{html.escape(str(ev.get('ts', ''))[:19].replace('T', ' '))}</td>
          <td><span class="badge {badge_cls}">{html.escape(str(ev.get('event', '?')))}</span></td>
          <td>{html.escape(str(ev.get('user') or '—'))}</td>
          <td class="meta hide-sm">{html.escape(str(ev.get('ip') or '—'))}</td>
          <td class="meta hide-sm" title="{html.escape(str(ev.get('ua') or ''), quote=True)}">{html.escape(str(ev.get('ua') or '—')[:36])}</td>
          <td class="meta">{html.escape(str(ev.get('detail') or '')[:140])}</td></tr>\n"""
    if not events:
        rows = '<tr><td colspan="6" class="empty">No audit events match this filter.</td></tr>'

    total_pages = max(1, -(-total // per)) if per else 1

    def page_url(p):
        params = {"page": p, "per": per}
        if query:
            params["q"] = query
        return "/admin/audit?" + urllib.parse.urlencode(params)

    prev_link = f'<a class="btn" href="{page_url(page_no - 1)}">← Prev</a>' if page_no > 1 else '<button disabled>← Prev</button>'
    next_link = f'<a class="btn" href="{page_url(page_no + 1)}">Next →</a>' if page_no < total_pages else '<button disabled>Next →</button>'
    pager = f'<div class="row-form" style="justify-content:center; margin:14px 0;">{prev_link} <span class="meta">Page {page_no} of {total_pages} · {total} event(s)</span> {next_link}</div>'

    per_opts = "".join(f'<option value="{n}"{" selected" if n == per else ""}>{n} / page</option>' for n in (25, 50, 100))
    content = f"""
  {_admin_tabs("audit")}
  <h1>📜 Audit log</h1>
  <p class="meta">Every security-relevant event on this server, newest first. Stored locally in <code>data/audit.log</code> — nothing leaves this PC.</p>
  <form method="get" action="/admin/audit" class="toolbar">
    <input type="search" name="q" placeholder="🔎 Filter by event, user, IP, detail..." value="{html.escape(query, quote=True)}">
    <select name="per">{per_opts}</select>
    <button type="submit" class="primary">Filter</button>
    <a class="btn" href="/admin/audit">Clear</a>
    <span class="spacer"></span>
    <a class="btn" href="/admin/audit/export">⬇ Export full log</a>
    <a class="btn" href="/admin">← Dashboard</a>
  </form>
  {pager}
  <section class="card"><div style="overflow-x:auto;"><table>
    <thead><tr><th>Time (UTC)</th><th>Event</th><th>User</th><th class="hide-sm">IP</th><th class="hide-sm">Device</th><th>Detail</th></tr></thead>
    <tbody>{rows}</tbody></table>{pager}</div></section>"""
    return shell_page("Audit log - Private Files", username, "admin", "admin", storage, csrf_token, content)


def profile_page(user, sess_info, csrf_token, storage=None, pending_secret=None,
                 pending_uri="", recovery_codes=None, message="") -> bytes:
    username = user["username"]
    role = user["role"]

    def csrf_field():
        return f'<input type="hidden" name="csrf_token" value="{html.escape(csrf_token, quote=True)}">'

    msg_html = f'<p class="okmsg">{html.escape(message)}</p>' if message else ""
    created = time.strftime("%Y-%m-%d", time.localtime(user["created_at"])) if user.get("created_at") else "—"
    status = '<span class="badge bad">disabled</span>' if user["disabled"] else '<span class="badge good">active</span>'
    tfa_badge = '<span class="badge good">Enabled ✅</span>' if user["totp_enabled"] else '<span class="badge warn">Not enabled</span>'
    signed_in = time.strftime("%Y-%m-%d %H:%M", time.localtime(sess_info.get("created", 0))) if sess_info.get("created") else "—"
    expires = time.strftime("%Y-%m-%d %H:%M", time.localtime(sess_info.get("exp", 0))) if sess_info.get("exp") else "—"

    security_block = ""
    if recovery_codes:
        codes = "".join(f"<div class='secret' style='margin:4px 0;'>{html.escape(c)}</div>" for c in recovery_codes)
        security_block += f"""<div class="okmsg"><strong>🎉 2FA enabled!</strong> Save these one-time recovery codes somewhere safe NOW — each works once if you lose your authenticator, and they will not be shown again.{codes}</div>"""
    if pending_secret:
        security_block += f"""
        <p><strong>Step 1:</strong> Scan this QR code with your authenticator app (Google/Microsoft Authenticator, Authy…):</p>
        <div style="text-align:center;">{qr_svg(pending_uri)}</div>
        <p class="meta">No camera? Add the account manually with this key:</p>
        <div class="secret">{html.escape(pending_secret)}</div>
        <form method="post" class="row-form" action="/profile/totp/confirm">{csrf_field()}
          <input name="code" required placeholder="6-digit code from the app" inputmode="numeric" autocomplete="one-time-code">
          <button type="submit" class="primary">Step 2: Confirm &amp; enable 2FA</button></form>"""
    elif user["totp_enabled"]:
        security_block += f"""
        <form method="post" class="row-form" action="/profile/totp/disable">{csrf_field()}
          <input type="password" name="password" placeholder="Your current password" required>
          <button type="submit" class="danger">Disable my 2FA</button></form>
        <p class="meta">Disabling also deletes your recovery codes.</p>"""
    else:
        security_block += """
        <form method="post" action="/profile/totp/start">""" + csrf_field() + """
          <button type="submit" class="primary">🔐 Enable 2FA for my account</button></form>
        <p class="meta">You'll scan a QR code with an authenticator app, then confirm a code.
        From then on, login needs password + that app.</p>"""

    content = f"""
  <h1>👤 Profile &amp; security</h1>
  {msg_html}
  <div class="cols">
    <section class="card">
      <div style="display:flex; gap:14px; align-items:center;">
        <span class="avatar" style="width:58px;height:58px;font-size:1.4rem;">{html.escape((username[:1] or "?").upper())}</span>
        <div><div style="font-size:1.3rem;font-weight:800;">{html.escape(username)}</div>
        <div class="meta">{html.escape(role)} · member since {created}</div></div>
      </div>
      <table style="margin-top:14px;">
        <tr><th style="width:140px;">Role</th><td><span class="badge">{html.escape(role)}</span></td></tr>
        <tr><th>Status</th><td>{status}</td></tr>
        <tr><th>Two-factor</th><td>{tfa_badge}</td></tr>
      </table>
      <h3 style="margin-bottom:4px;">🖥️ This session</h3>
      <table>
        <tr><th style="width:140px;">Signed in</th><td>{signed_in}</td></tr>
        <tr><th>IP</th><td>{html.escape(sess_info.get('ip') or '—')}</td></tr>
        <tr><th>Device</th><td class="meta">{html.escape((sess_info.get('ua') or '—')[:80])}</td></tr>
        <tr><th>Expires</th><td>{expires}</td></tr>
      </table>
    </section>

    <section class="card"><h2>🔐 My security (2FA)</h2>
      <p>Status: {tfa_badge}</p>{security_block}</section>

    <section class="card"><h2>🔑 Change password</h2>
      <form method="post" action="/profile/password">{csrf_field()}
        <label style="display:block; font-weight:600;">Current password
          <input type="password" name="current_password" required autocomplete="current-password" style="width:100%; margin:6px 0 12px;"></label>
        <label style="display:block; font-weight:600;">New password
          <input type="password" name="new_password" required autocomplete="new-password" placeholder="12+ characters recommended" style="width:100%; margin:6px 0 12px;"></label>
        <label style="display:block; font-weight:600;">Confirm new password
          <input type="password" name="confirm_password" required autocomplete="new-password" style="width:100%; margin:6px 0 12px;"></label>
        <button type="submit" class="primary">Change password</button>
        <span class="meta">Other signed-in devices are signed out.</span>
      </form></section>
  </div>"""
    return shell_page("Profile - Private Files", username, role, "profile", storage, csrf_token, content)


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"PrivateFiles/{VERSION}"

    # class-level shared state (set in main)
    config = {}
    config_path: Path = DEFAULT_CONFIG
    shared_root: Path = DEFAULT_SHARED
    data_dir: Path = DEFAULT_DATA
    audit_path: Path = DEFAULT_DATA / "audit.log"
    started_at: float = time.time()
    sessions: dict = {}
    sessions_lock = threading.Lock()
    pending_logins: dict = {}
    pending_lock = threading.Lock()
    login_failures: dict = {}
    failures_lock = threading.Lock()
    audit_lock = threading.Lock()
    state_lock = threading.RLock()
    counters: dict = {}
    _cache_lock = threading.Lock()
    _stats_cache = (0.0, 0, 0)   # (timestamp, total_bytes, file_count) for shared/
    _tree_cache_ts = 0.0
    _tree_nodes = []             # [(rel_path, depth, name), ...] folder tree
    _tree_truncated = False
    counters_lock = threading.Lock()

    # -- plumbing ----------------------------------------------------------
    def log_message(self, fmt, *args):  # concise access log, no cookies/query secrets
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))
        sys.stderr.flush()

    def handle_expect_100(self):
        self.send_response_only(100)
        self.end_headers()
        return True

    def client_ip(self):
        # Cloudflare Tunnel connects from localhost and sets CF-Connecting-IP.
        cf = self.headers.get("CF-Connecting-IP")
        if cf and self.address_string() in ("127.0.0.1", "::1"):
            return cf.strip()
        return self.address_string()

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'unsafe-inline'; "
                         "script-src 'unsafe-inline'; img-src 'self' data:; "
                         "object-src 'none'; base-uri 'none'; form-action 'self'")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        super().end_headers()

    def send_bytes(self, code, body: bytes, content_type="text/html; charset=utf-8",
                   extra_headers=None, cache="no-store"):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_text(self, code, text, content_type="text/plain; charset=utf-8"):
        self.send_bytes(code, text.encode("utf-8"), content_type)

    def redirect(self, location):
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def read_body(self, limit):
        length = self.headers.get("Content-Length")
        if length is None:
            return b""
        n = int(length)
        if n < 0 or n > limit:
            raise ValueError("request body too large")
        return self.rfile.read(n) if n else b""

    # -- sessions ----------------------------------------------------------
    def is_https(self):
        if self.headers.get("X-Forwarded-Proto", "").lower() == "https":
            return True
        return self.headers.get("X-Forwarded-Ssl", "").lower() == "on"

    def current_session(self):
        raw = self.headers.get("Cookie", "")
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            return None, None
        morsel = cookie.get(SESSION_COOKIE)
        if not morsel:
            return None, None
        token = morsel.value
        with self.sessions_lock:
            sess = self.sessions.get(token)
            if sess and sess["exp"] <= time.time():
                del self.sessions[token]
                sess = None
        if sess is None:
            return None, None
        # Account deleted/disabled since login? Session dies immediately.
        if self.live_user(sess) is None:
            with self.sessions_lock:
                self.sessions.pop(token, None)
            return None, None
        return token, sess

    def set_session_cookie(self, token):
        max_age = int(self.config.get("session_hours", 168)) * 3600
        parts = [f"{SESSION_COOKIE}={token}", "Path=/", f"Max-Age={max_age}",
                 "HttpOnly", "SameSite=Lax"]
        if self.is_https():
            parts.append("Secure")
        self.send_header("Set-Cookie", "; ".join(parts))

    def clear_session_cookie(self):
        parts = [f"{SESSION_COOKIE}=; Path=/; Max-Age=0", "HttpOnly", "SameSite=Lax"]
        if self.is_https():
            parts.append("Secure")
        self.send_header("Set-Cookie", "; ".join(parts))

    def require_auth(self, next_path="/"):
        """Returns session or sends a redirect/401 and returns None."""
        _, sess = self.current_session()
        if sess:
            return sess
        if self.command in ("PUT", "DELETE", "POST") and not self.path.startswith(("/login", "/logout")):
            # fetch() callers get a clean JSON error
            if self.headers.get("X-CSRF-Token") is not None or self.command in ("PUT", "DELETE"):
                self.send_json(401, {"error": "not signed in"})
                return None
        nxt = urllib.parse.quote(next_path, safe="/")
        self.redirect(f"/login?next={nxt}")
        return None

    def check_csrf(self, sess, form=None):
        token = self.headers.get("X-CSRF-Token")
        if not token and form:
            token = form.get("csrf_token", [None])[0]
        return bool(token) and hmac.compare_digest(token, sess["csrf"])

    def send_json(self, code, obj):
        self.send_bytes(code, json.dumps(obj).encode("utf-8"), "application/json")

    # -- login rate limiting ----------------------------------------------
    def login_blocked(self, ip):
        now = time.time()
        with self.failures_lock:
            fails = [t for t in self.login_failures.get(ip, []) if now - t < 300]
            self.login_failures[ip] = fails
            return len(fails) >= 8

    def record_login_failure(self, ip):
        with self.failures_lock:
            self.login_failures.setdefault(ip, []).append(time.time())

    def clear_login_failures(self, ip):
        with self.failures_lock:
            self.login_failures.pop(ip, None)

    # -- path safety --------------------------------------------------------
    def resolve_inside(self, rel: str):
        """Resolve rel inside shared_root or return None. Blocks dotfiles."""
        rel = rel.strip("/")
        parts = [p for p in rel.split("/") if p not in ("", ".")]
        if any(p == ".." or p.startswith(".") for p in parts):
            return None
        candidate = self.shared_root.joinpath(*parts) if parts else self.shared_root
        try:
            resolved = candidate.resolve()
        except (OSError, RuntimeError):
            return None
        root = self.shared_root.resolve()
        if resolved != root and not resolved.is_relative_to(root):
            return None
        return resolved

    # -- routing ------------------------------------------------------------
    def do_GET(self):
        self.route()

    def do_HEAD(self):
        self.route()

    def do_POST(self):
        self.route()

    def do_PUT(self):
        self.route()

    def do_DELETE(self):
        self.route()

    def route(self):
        try:
            self._route()
        except BrokenPipeError:
            pass
        except ConnectionResetError:
            pass
        except ValueError as e:
            try:
                self.send_text(400, str(e))
            except Exception:
                pass
        except Exception as e:  # never leak tracebacks to clients
            sys.stderr.write(f"error handling {self.path}: {e!r}\n")
            try:
                self.send_text(500, "Internal server error")
            except Exception:
                pass

    def _route(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)
        query = urllib.parse.parse_qs(parsed.query)
        parts = [p for p in path.split("/") if p not in ("", ".")]
        method = self.command

        # health check (no info beyond "ok")
        if path == "/health" and method in ("GET", "HEAD"):
            return self.send_text(200, "ok")

        if path == "/favicon.ico" and method == "GET":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        self.count("total_requests")

        # ---- login ----
        if path == "/login":
            if method == "GET":
                _, sess = self.current_session()
                if sess:
                    return self.redirect("/")
                nxt = query.get("next", ["/"])[0]
                if not nxt.startswith("/") or nxt.startswith("//"):
                    nxt = "/"
                return self.send_bytes(200, login_page(next_path=nxt))
            if method == "POST":
                return self.handle_login()
            return self.send_text(405, "Method not allowed")

        # ---- two-factor second step ----
        if path == "/login/2fa":
            if method == "GET":
                _, pend = self.get_pending()
                if pend is None:
                    return self.redirect("/login")
                return self.send_bytes(200, totp_page())
            if method == "POST":
                return self.handle_totp_login()
            return self.send_text(405, "Method not allowed")

        # ---- public share links (token is the credential; expiry enforced) ----
        if method == "GET" and path.startswith("/s/"):
            token = path[len("/s/"):].strip("/")
            if token and "/" not in token:
                return self.handle_share_download(token)
            return self.send_text(404, "Share link not found")

        if path == "/logout":
            if method != "POST":
                return self.send_text(405, "Method not allowed")
            token, sess = self.current_session()
            if sess:
                form = urllib.parse.parse_qs(
                    self.read_body(10_000).decode("utf-8", "replace"))
                if not self.check_csrf(sess, form):
                    return self.send_text(403, "Invalid CSRF token")
                with self.sessions_lock:
                    self.sessions.pop(token, None)
                self.audit("logout", user=sess.get("user"))
            # also abandon any half-finished 2FA login
            p_token, _pend = self.get_pending()
            if p_token:
                with self.pending_lock:
                    self.pending_logins.pop(p_token, None)
            self.send_response(HTTPStatus.SEE_OTHER)
            self.send_header("Location", "/login")
            self.send_header("Content-Length", "0")
            self.clear_session_cookie()
            self.clear_pending_cookie()
            self.end_headers()
            return

        # everything below requires auth
        sess = self.require_auth(path)
        if sess is None:
            return

        # ---- profile (every account) ----
        if method == "GET" and path == "/profile":
            return self.handle_profile(sess, query.get("msg", [""])[0])
        if method == "POST" and path == "/profile/password":
            return self.handle_profile_password(sess)
        if method == "POST" and path == "/profile/totp/start":
            return self.handle_profile_totp_start(sess)
        if method == "POST" and path == "/profile/totp/confirm":
            return self.handle_profile_totp_confirm(sess)
        if method == "POST" and path == "/profile/totp/disable":
            return self.handle_profile_totp_disable(sess)

        # ---- owner dashboard / admin ----
        if path == "/admin" and method == "GET":
            return self.handle_admin_dashboard(sess, query.get("msg", [""])[0])
        if path.startswith("/admin/"):
            if method == "GET" and path.startswith("/admin/backup/download/"):
                if not self.require_admin(sess):
                    return
                name = Path(path[len("/admin/backup/download/"):]).name
                target = self.backups_dir() / name
                if not name.lower().endswith(".zip") or not target.is_file():
                    return self.send_text(404, "Not found")
                self.audit("backup_downloaded", name, user=sess.get("user"))
                return self.send_file_path(target, name, "application/zip")
            if method == "GET" and path in ("/admin/users", "/admin/sessions", "/admin/shares", "/admin/backups"):
                section = path.rsplit("/", 1)[-1]
                return self.render_admin_section(sess, section, query.get("msg", [""])[0])
            if method == "GET" and path == "/admin/audit":
                return self.handle_audit_page(sess, query)
            if method == "GET" and path == "/admin/audit/export":
                if not self.require_admin(sess):
                    return
                if not self.audit_path.is_file():
                    return self.send_text(404, "No audit log yet")
                self.audit("audit_exported", "", user=sess.get("user"))
                return self.send_file_path(self.audit_path, "audit.log", "text/plain; charset=utf-8")
            if method == "POST":
                return self.handle_admin_post(path, sess)
            return self.send_text(405, "Method not allowed")

        # ---- v1.2 special pages & actions ----
        if method == "GET" and path == "/recent":
            return self.handle_special("recent", sess, params=query)
        if method == "GET" and path == "/starred":
            return self.handle_special("starred", sess, params=query)
        if method == "GET" and path == "/search":
            return self.handle_special("search", sess, query.get("q", [""])[0], params=query)
        if method == "GET" and path == "/trash":
            return self.handle_trash_page(sess)
        if method == "POST" and (path == "/trash/empty" or re.fullmatch(r"/trash/[^/]+/(restore|delete-permanent)", path)):
            return self.handle_trash_post(path, sess)
        if method == "POST" and path == "/star":
            return self.handle_star(sess)
        if method == "POST" and path == "/rename":
            return self.handle_rename(sess)
        if method == "POST" and path.startswith("/share/"):
            return self.handle_share_create(path[len("/share/"):], sess)
        if method in ("GET", "HEAD") and path.startswith("/download-zip/"):
            return self.handle_zip_download(path[len("/download-zip/"):], sess)

        # ---- browse ----
        if method in ("GET", "HEAD") and (path in ("/", "/browse") or path.startswith("/browse/")):
            rel = path[len("/browse"):] if path.startswith("/browse") else ""
            return self.handle_browse(rel.strip("/"), sess, query)

        # ---- download / preview ----
        if method in ("GET", "HEAD") and path.startswith("/download/"):
            rel = path[len("/download/"):]
            inline = query.get("inline", [""])[0] == "1"
            return self.handle_download(rel, inline, sess)

        # ---- upload ----
        if method == "PUT" and (path == "/upload" or path.startswith("/upload/")):
            rel_dir = path[len("/upload"):].strip("/")
            return self.handle_upload(rel_dir, sess)

        # ---- delete ----
        if method == "DELETE" and path.startswith("/delete/"):
            return self.handle_delete(path[len("/delete/"):], sess)

        # ---- create folder ----
        if method == "POST" and path == "/mkdir":
            return self.handle_mkdir(sess)

        return self.send_text(404, "Not found")

    # -- handlers -----------------------------------------------------------
    # -- audit log, counters, storage stats (owner telemetry, all local) -----
    def audit(self, event, detail="", user=None):
        try:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            record = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "event": event,
                "user": user if user is not None else (self.current_session()[1] or {}).get("user"),
                "ip": self.client_ip(),
                "ua": (self.headers.get("User-Agent") or "")[:160],
                "detail": str(detail)[:200],
            }
            with self.audit_lock:
                with open(self.audit_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(record) + "\n")
        except Exception as e:  # never let logging break a request
            sys.stderr.write(f"audit log failed: {e!r}\n")

    def count(self, key, n=1):
        with self.counters_lock:
            self.counters[key] = self.counters.get(key, 0) + n

    def tail_audit(self, limit=30):
        events = []
        try:
            with open(self.audit_path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                block = 65536
                data = b""
                while size > 0 and data.count(b"\n") <= limit:
                    read = min(block, size)
                    size -= read
                    f.seek(size)
                    data = f.read(read) + data
            lines = data.decode("utf-8", "replace").splitlines()[-limit:]
        except OSError:
            return []
        for line in lines:
            try:
                events.append(json.loads(line))
            except Exception:
                continue
        events.reverse()
        return events

    def shared_stats(self):
        total = 0
        count_files = 0
        for dirpath, dirnames, filenames in os.walk(self.shared_root):
            dirnames[:] = [d for d in dirnames if not d.startswith(".")]
            for name in filenames:
                if name.startswith("."):
                    continue
                try:
                    total += os.path.getsize(os.path.join(dirpath, name))
                    count_files += 1
                except OSError:
                    continue
        return total, count_files

    def live_user(self, sess):
        """Return the current config record for a session user (refreshes role).

        Returns None if the user was deleted/disabled -> session is purged,
        so disabling an account kicks it out immediately.
        """
        user = find_user(self.config, sess.get("user", ""))
        if user is None or user.get("disabled"):
            return None
        sess["role"] = user.get("role", "user")
        return user

    def create_session(self, user):
        token = secrets.token_urlsafe(48)
        with self.sessions_lock:
            self.sessions[token] = {
                "user": user["username"],
                "role": user.get("role", "user"),
                "csrf": secrets.token_urlsafe(32),
                "created": time.time(),
                "exp": time.time() + int(self.config.get("session_hours", 168)) * 3600,
                "ip": self.client_ip(),
                "ua": (self.headers.get("User-Agent") or "")[:160],
                "pending_totp_secret": None,
                "pending_totp_uri": "",
            }
        return token

    def purge_user_sessions(self, username, except_token=None):
        with self.sessions_lock:
            doomed = [t for t, s in self.sessions.items()
                      if s.get("user") == username and t != except_token]
            for t in doomed:
                del self.sessions[t]
        return len(doomed)

    # -- 2FA pending logins ----------------------------------------------------
    def get_pending(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:
            return None, None
        morsel = cookie.get(PENDING_COOKIE)
        if not morsel:
            return None, None
        token = morsel.value
        with self.pending_lock:
            pend = self.pending_logins.get(token)
            if pend and pend["exp"] > time.time():
                return token, pend
            if pend:
                del self.pending_logins[token]
        return None, None

    def set_pending_cookie(self, token):
        parts = [f"{PENDING_COOKIE}={token}", "Path=/", "Max-Age=300",
                 "HttpOnly", "SameSite=Strict"]
        if self.is_https():
            parts.append("Secure")
        self.send_header("Set-Cookie", "; ".join(parts))

    def clear_pending_cookie(self):
        self.send_header("Set-Cookie",
                         f"{PENDING_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")

    # -- local app state: favorites, recent, shares, trash (data/state.json) --
    def state_file(self):
        return Path(self.data_dir) / "state.json"

    @staticmethod
    def _state_defaults():
        return {"favorites": {}, "recent": {}, "shares": [], "trash": []}

    def load_state(self):
        state = self._state_defaults()
        try:
            with open(self.state_file(), "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                for k, v in loaded.items():
                    state[k] = v
        except (OSError, ValueError):
            pass
        if not isinstance(state.get("favorites"), dict):
            state["favorites"] = {}
        if not isinstance(state.get("recent"), dict):
            state["recent"] = {}
        if not isinstance(state.get("shares"), list):
            state["shares"] = []
        if not isinstance(state.get("trash"), list):
            state["trash"] = []
        return state

    def save_state(self, state):
        p = self.state_file()
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, p)

    def get_state(self):
        with self.state_lock:
            return self.load_state()

    def modify_state(self, fn):
        with self.state_lock:
            state = self.load_state()
            result = fn(state)
            self.save_state(state)
            return result

    def record_recent(self, user, rel):
        rel = (rel or "").strip("/")
        if not user or not rel:
            return

        def _add(state):
            lst = state["recent"].setdefault(user, [])
            lst[:] = [x for x in lst if x.get("path") != rel]
            lst.insert(0, {"path": rel, "ts": int(time.time())})
            del lst[50:]

        try:
            self.modify_state(_add)
        except Exception as e:
            sys.stderr.write(f"recent save failed: {e!r}\n")

    def favorites_for(self, user):
        return set(self.get_state().get("favorites", {}).get(user, []))

    @staticmethod
    def _prune_shares(state):
        now = time.time()
        state["shares"] = [s for s in state.get("shares", []) if s.get("exp", 0) > now]

    def active_shares(self):
        def _go(state):
            self._prune_shares(state)
            return sorted((dict(s) for s in state["shares"]),
                          key=lambda s: s.get("created", 0), reverse=True)
        return self.modify_state(_go)

    @staticmethod
    def dir_size(path: Path) -> int:
        total = 0
        for dirpath, _dirnames, filenames in os.walk(path):
            for name in filenames:
                try:
                    total += os.path.getsize(os.path.join(dirpath, name))
                except OSError:
                    continue
        return total

    @staticmethod
    def unique_dest(dest: Path) -> Path:
        if not dest.exists():
            return dest
        stem, suffix = dest.stem, dest.suffix
        n = 1
        while True:
            candidate = dest.parent / f"{stem} ({n}){suffix}"
            if not candidate.exists():
                return candidate
            n += 1

    def handle_login(self):
        ip = self.client_ip()
        if self.login_blocked(ip):
            self.audit("login_failure", "rate limited")
            return self.send_bytes(429, login_page(
                "Too many failed attempts. Wait a few minutes and try again."))
        try:
            body = self.read_body(10_000).decode("utf-8", "replace")
        except Exception:
            return self.send_bytes(400, login_page("Bad request"))
        form = urllib.parse.parse_qs(body)
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]
        nxt = form.get("next", ["/"])[0]
        if not nxt.startswith("/") or nxt.startswith("//"):
            nxt = "/"

        user = find_user(self.config, username)
        if user is None:
            # Same expensive work either way: timing must not reveal usernames.
            hash_password(password, b"\x00" * 16, 600_000)
            pw_ok, reason = False, "invalid username"
        elif not verify_password(password, user):
            pw_ok, reason = False, "invalid password"
        elif user.get("disabled"):
            pw_ok, reason = False, "account disabled"
        else:
            pw_ok, reason = True, ""

        if not pw_ok:
            self.record_login_failure(ip)
            self.count("login_failure")
            self.audit("login_failure", reason, user=username or None)
            time.sleep(0.5)  # slow down guessing
            return self.send_bytes(401, login_page("Invalid username or password.", nxt))

        self.clear_login_failures(ip)

        if user.get("totp_enabled") and user.get("totp_secret"):
            token = secrets.token_urlsafe(32)
            with self.pending_lock:
                self.pending_logins[token] = {
                    "user": username, "next": nxt,
                    "exp": time.time() + 300, "attempts": 0,
                }
            self.audit("login_password_ok", "2FA required", user=username)
            self.send_response(HTTPStatus.SEE_OTHER)
            self.send_header("Location", "/login/2fa")
            self.send_header("Content-Length", "0")
            self.set_pending_cookie(token)
            self.end_headers()
            return

        token = self.create_session(user)
        self.count("login_success")
        self.audit("login_success", f"role={user.get('role', 'user')}", user=username)
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", nxt)
        self.send_header("Content-Length", "0")
        self.set_session_cookie(token)
        self.end_headers()

    def handle_totp_login(self):
        token, pend = self.get_pending()
        if pend is None:
            return self.redirect("/login")
        if pend.get("attempts", 0) >= 5:
            with self.pending_lock:
                self.pending_logins.pop(token, None)
            self.audit("totp_failure", "too many attempts", user=pend["user"])
            self.send_response(HTTPStatus.SEE_OTHER)
            self.send_header("Location", "/login")
            self.send_header("Content-Length", "0")
            self.clear_pending_cookie()
            self.end_headers()
            return
        try:
            body = self.read_body(10_000).decode("utf-8", "replace")
        except Exception:
            return self.send_bytes(400, totp_page("Bad request"))
        code = urllib.parse.parse_qs(body).get("code", [""])[0]
        user = find_user(self.config, pend["user"])
        ok = False
        method = ""
        if user is not None and not user.get("disabled") and user.get("totp_enabled"):
            if verify_totp(user.get("totp_secret") or "", code):
                ok, method = True, "totp"
            else:
                digest = recovery_hash(code)
                hashes = user.get("recovery_hashes", [])
                if digest in hashes:
                    hashes.remove(digest)  # recovery codes are single-use
                    try:
                        save_config(self.config_path, self.config)
                    except Exception as e:
                        sys.stderr.write(f"config save failed: {e!r}\n")
                    ok, method = True, "recovery code"

        if not ok:
            pend["attempts"] = pend.get("attempts", 0) + 1
            self.count("login_failure")
            self.audit("totp_failure", f"attempt {pend['attempts']}/5", user=pend["user"])
            time.sleep(0.3)
            return self.send_bytes(401, totp_page("Incorrect code. Try again."))

        with self.pending_lock:
            self.pending_logins.pop(token, None)
        sess_token = self.create_session(user)
        self.count("login_success")
        self.audit("login_success", f"via {method}", user=user["username"])
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", pend.get("next") or "/")
        self.send_header("Content-Length", "0")
        self.set_session_cookie(sess_token)
        self.clear_pending_cookie()
        self.end_headers()

    # -- admin / owner dashboard ------------------------------------------------
    def require_admin(self, sess):
        if sess.get("role") != "admin":
            self.send_bytes(403, page(
                "Admin only - Private Files",
                '<main style="max-width:520px;margin:12vh auto;" class="card">'
                '<h1>⚙️ Admin access only</h1>'
                '<p class="meta">This page is for admin accounts. Your files are in the file browser.</p>'
                '<a class="btn primary" href="/browse/">← Back to files</a></main>'))
            return False
        return True

    def dashboard_stats(self):
        with self.counters_lock:
            stats = dict(self.counters)
        total, n_files = self.cached_shared_stats()
        try:
            usage = shutil.disk_usage(self.shared_root)
            disk_free, disk_total = usage.free, usage.total
        except OSError:
            disk_free = disk_total = 0
        stats.update({
            "uptime_sec": int(time.time() - self.started_at),
            "storage_bytes": total,
            "file_count": n_files,
            "disk_free": disk_free,
            "disk_total": disk_total,
            "users_count": len(self.config.get("users", [])),
            "max_storage_mb": int(self.config.get("max_storage_mb", 0) or 0),
        })
        return stats

    def backups_dir(self):
        return Path(self.data_dir) / "backups"

    def list_backups(self):
        out = []
        d = self.backups_dir()
        if d.is_dir():
            for p in d.iterdir():
                if p.is_file() and p.suffix.lower() == ".zip" and not p.name.startswith("."):
                    try:
                        st = p.stat()
                    except OSError:
                        continue
                    out.append({"name": p.name, "size": st.st_size, "mtime": st.st_mtime})
        out.sort(key=lambda b: b["mtime"], reverse=True)
        return out

    def create_backup(self):
        d = self.backups_dir()
        d.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        final = d / f"backup-{stamp}.zip"
        tmp = d / f".{final.name}.tmp"
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
            for dirpath, dirnames, filenames in os.walk(self.shared_root):
                dirnames[:] = [x for x in dirnames if not x.startswith(".")]
                for name in filenames:
                    if name.startswith("."):
                        continue
                    full = Path(dirpath) / name
                    zf.write(full, arcname=str(full.relative_to(self.shared_root)))
        os.replace(tmp, final)
        return final

    def _admin_data(self):
        with self.sessions_lock:
            for t in [t for t, s in self.sessions.items() if s.get("exp", 0) <= time.time()]:
                del self.sessions[t]
            sessions = [{"token": t, **s} for t, s in self.sessions.items()]
        sessions.sort(key=lambda s: s.get("created", 0), reverse=True)
        return {
            "stats": self.dashboard_stats(),
            "users": [public_user(u) for u in self.config.get("users", [])],
            "sessions": sessions,
            "events": self.tail_audit(10),
            "backups": self.list_backups(),
            "shares": self.active_shares(),
        }

    def render_admin(self, sess, pending_secret=None, pending_uri="", recovery_codes=None, message=""):
        d = self._admin_data()
        body = admin_page(
            d["stats"], d["users"], d["sessions"], d["events"], d["backups"],
            sess["csrf"], sess["user"],
            pending_secret=pending_secret, pending_uri=pending_uri,
            recovery_codes=recovery_codes, message=message,
            shares=d["shares"],
        )
        return self.send_bytes(200, body)

    def render_admin_section(self, sess, section, message=""):
        """Tabbed admin sub-pages: overview | users | sessions | shares | backups."""
        if not self.require_admin(sess):
            return
        d = self._admin_data()
        csrf, username = sess["csrf"], sess["user"]
        storage = _admin_storage(d["stats"])
        if section == "users":
            body = admin_users_page(d["users"], csrf, username, storage=storage, message=message)
        elif section == "sessions":
            body = admin_sessions_page(d["sessions"], csrf, username, storage=storage, message=message)
        elif section == "shares":
            body = admin_shares_page(d["shares"], csrf, username, storage=storage, message=message)
        elif section == "backups":
            body = admin_backups_page(d["backups"], csrf, username, storage=storage, message=message)
        else:
            return self.render_admin(
                sess,
                pending_secret=sess.get("pending_totp_secret"),
                pending_uri=sess.get("pending_totp_uri", ""),
                message=message)
        return self.send_bytes(200, body)

    def handle_admin_dashboard(self, sess, message=""):
        if not self.require_admin(sess):
            return
        return self.render_admin(
            sess,
            pending_secret=sess.get("pending_totp_secret"),
            pending_uri=sess.get("pending_totp_uri", ""),
            message=message,
        )

    def admin_redirect(self, message, section="overview"):
        base = "/admin" if section in ("", "overview") else f"/admin/{section}"
        return self.redirect(base + "?msg=" + urllib.parse.quote_plus(message))

    def handle_admin_post(self, path, sess):
        if not self.require_admin(sess):
            return
        try:
            form = urllib.parse.parse_qs(self.read_body(10_000).decode("utf-8", "replace"))
        except Exception:
            form = {}
        if not self.check_csrf(sess, form):
            return self.send_text(403, "Invalid CSRF token")
        cfg = self.config
        parts = [p for p in path.split("/") if p]
        _cur_token, _ = self.current_session()

        def field(name):
            return form.get(name, [""])[0]

        # ---- create user ----
        if path == "/admin/users/create":
            name, pw, role = field("username").strip(), field("password"), field("role")
            if not USERNAME_RE.match(name):
                return self.admin_redirect("Invalid username (3-32 chars: letters, digits, _ . -).", "users")
            if len(pw) < 8:
                return self.admin_redirect("Password too short (minimum 8 characters).", "users")
            if find_user(cfg, name):
                return self.admin_redirect(f"User '{name}' already exists.", "users")
            if role not in ROLES:
                role = "user"
            cfg["users"].append(make_user_record(name, pw, role))
            save_config(self.config_path, cfg)
            self.audit("user_created", f"role={role}", user=sess["user"])
            return self.admin_redirect(f"Created user '{name}' ({role}).", "users")

        # ---- per-user actions ----
        if len(parts) == 4 and parts[0] == "admin" and parts[1] == "users":
            target_name, action = parts[2], parts[3]
            target = find_user(cfg, target_name)
            if target is None:
                return self.admin_redirect(f"No such user: {target_name}", "users")
            active_admins = sum(1 for u in cfg["users"]
                                if u.get("role") == "admin" and not u.get("disabled"))
            if action == "disable":
                if target_name == sess["user"]:
                    return self.admin_redirect("You cannot disable your own account.", "users")
                if target.get("role") == "admin" and active_admins <= 1:
                    return self.admin_redirect("Cannot disable the last active admin.", "users")
                target["disabled"] = True
                self.purge_user_sessions(target_name)
                save_config(self.config_path, cfg)
                self.audit("user_disabled", target_name, user=sess["user"])
                return self.admin_redirect(f"Disabled '{target_name}' (signed out everywhere).", "users")
            if action == "enable":
                target["disabled"] = False
                save_config(self.config_path, cfg)
                self.audit("user_enabled", target_name, user=sess["user"])
                return self.admin_redirect(f"Enabled '{target_name}'.", "users")
            if action == "delete":
                if target_name == sess["user"]:
                    return self.admin_redirect("You cannot delete your own account.", "users")
                if target.get("role") == "admin" and active_admins <= 1:
                    return self.admin_redirect("Cannot delete the last active admin.", "users")
                cfg["users"] = [u for u in cfg["users"] if u["username"] != target_name]
                self.purge_user_sessions(target_name)
                save_config(self.config_path, cfg)
                self.audit("user_deleted", target_name, user=sess["user"])
                return self.admin_redirect(f"Deleted user '{target_name}'.", "users")
            if action == "role":
                new_role = field("role")
                if new_role not in ROLES:
                    return self.admin_redirect("Invalid role.", "users")
                if target_name == sess["user"] and new_role != "admin":
                    return self.admin_redirect("You cannot demote yourself. Ask another admin.", "users")
                if (target.get("role") == "admin" and new_role != "admin" and active_admins <= 1):
                    return self.admin_redirect("Cannot demote the last active admin.", "users")
                target["role"] = new_role
                save_config(self.config_path, cfg)
                self.audit("user_role_changed", f"{target_name} -> {new_role}", user=sess["user"])
                return self.admin_redirect(f"'{target_name}' is now {new_role}.", "users")
            if action == "reset-password":
                pw = field("new_password")
                if len(pw) < 8:
                    return self.admin_redirect("Password too short (minimum 8 characters).", "users")
                target.update(make_password_record(pw))
                save_config(self.config_path, cfg)
                self.purge_user_sessions(target_name, except_token=_cur_token)
                self.audit("password_reset", target_name, user=sess["user"])
                return self.admin_redirect(f"Password reset for '{target_name}'.", "users")
            return self.send_text(404, "Not found")

        # ---- revoke session ----
        if path == "/admin/sessions/revoke":
            token = field("token")
            with self.sessions_lock:
                victim = self.sessions.pop(token, None)
            self.audit("session_revoked", (victim or {}).get("user", "?"), user=sess["user"])
            if token == _cur_token:
                self.send_response(HTTPStatus.SEE_OTHER)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.clear_session_cookie()
                self.end_headers()
                return
            return self.admin_redirect("Session revoked.", "sessions")

        # ---- my 2FA ----
        if path == "/admin/totp/start":
            me = find_user(cfg, sess["user"])
            if me is None:
                return self.admin_redirect("Account not found.")
            if me.get("totp_enabled"):
                return self.admin_redirect("2FA is already enabled for your account.")
            secret = totp_secret_generate()
            uri = ("otpauth://totp/PrivateFiles:" +
                   urllib.parse.quote(sess["user"]) +
                   f"?secret={secret}&issuer=PrivateFiles")
            sess["pending_totp_secret"] = secret
            sess["pending_totp_uri"] = uri
            self.audit("totp_enrolment_started", "", user=sess["user"])
            return self.render_admin(sess, pending_secret=secret, pending_uri=uri)

        if path == "/admin/totp/confirm":
            me = find_user(cfg, sess["user"])
            secret = sess.get("pending_totp_secret")
            if not secret:
                return self.admin_redirect("Start 2FA enrolment first.")
            if not verify_totp(secret, field("code")):
                self.audit("totp_enrolment_failed", "wrong code", user=sess["user"])
                time.sleep(0.3)
                return self.render_admin(sess, pending_secret=secret,
                                         pending_uri=sess.get("pending_totp_uri", ""),
                                         message="Incorrect code — check the app and try again.")
            codes = make_recovery_codes(8)
            me["totp_secret"] = secret
            me["totp_enabled"] = True
            me["recovery_hashes"] = [recovery_hash(c) for c in codes]
            save_config(self.config_path, cfg)
            sess["pending_totp_secret"] = None
            sess["pending_totp_uri"] = ""
            self.audit("totp_enabled", "", user=sess["user"])
            return self.render_admin(sess, recovery_codes=codes)

        if path == "/admin/totp/disable":
            me = find_user(cfg, sess["user"])
            if me is None or not verify_password(field("password"), me):
                return self.admin_redirect("Incorrect password — 2FA unchanged.")
            me["totp_secret"] = None
            me["totp_enabled"] = False
            me["recovery_hashes"] = []
            sess["pending_totp_secret"] = None
            sess["pending_totp_uri"] = ""
            save_config(self.config_path, cfg)
            self.audit("totp_disabled", "", user=sess["user"])
            return self.admin_redirect("2FA disabled. Login is password-only again.")

        # ---- share links ----
        if path == "/admin/shares/revoke":
            token = field("token")

            def _revoke(st):
                st["shares"] = [s for s in st["shares"] if s.get("token") != token]

            self.modify_state(_revoke)
            self.audit("share_revoked", token[:8] + "…", user=sess["user"])
            return self.admin_redirect("Share link revoked.", "shares")

        # ---- backups ----
        if path == "/admin/backup/create":
            try:
                made = self.create_backup()
            except Exception as e:
                return self.admin_redirect(f"Backup failed: {e}", "backups")
            self.audit("backup_created", f"{made.name} ({made.stat().st_size} bytes)", user=sess["user"])
            return self.admin_redirect(f"Backup created: {made.name}", "backups")

        if path == "/admin/backup/delete":
            name = Path(field("name")).name
            target = self.backups_dir() / name
            if target.is_file() and name.lower().endswith(".zip"):
                target.unlink()
                self.audit("backup_deleted", name, user=sess["user"])
                return self.admin_redirect("Backup deleted.", "backups")
            return self.admin_redirect("Backup not found.", "backups")

        return self.send_text(404, "Not found")

    def send_file_path(self, target: Path, download_name: str, content_type: str, inline: bool = False):
        """Stream a file with Range support (used for downloads, backups, audit export)."""
        size = target.stat().st_size
        disposition = "inline" if inline else "attachment"
        quoted_name = urllib.parse.quote(download_name)
        cd = f"{disposition}; filename*=UTF-8''{quoted_name}"

        start, end, status = 0, size - 1, 200
        range_header = self.headers.get("Range", "")
        m = re.match(r"bytes=(\d*)-(\d*)$", range_header.strip()) if range_header else None
        if m and size > 0:
            s, e = m.groups()
            if s == "" and e != "":
                start = max(0, size - int(e))
                end = size - 1
            elif s != "":
                start = int(s)
                end = int(e) if e else size - 1
            if start > end or start >= size:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            end = min(end, size - 1)
            status = 206

        length = (end - start + 1) if size else 0
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", cd)
        self.send_header("Content-Length", str(length))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Cache-Control", "private, no-store")
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        if self.command == "HEAD" or length == 0:
            return
        with open(target, "rb") as f:
            f.seek(start)
            remaining = length
            while remaining > 0:
                data = f.read(min(CHUNK, remaining))
                if not data:
                    break
                self.wfile.write(data)
                remaining -= len(data)

    # -- v1.2 features: recent / starred / search / trash / share / zip -------
    def entries_from_paths(self, rel_paths):
        entries = []
        for rel in rel_paths:
            target = self.resolve_inside(rel)
            if target is None or not target.exists():
                continue
            try:
                st = target.stat()
            except OSError:
                continue
            entries.append({
                "name": target.name,
                "rel_full": rel.strip("/"),
                "is_dir": target.is_dir(),
                "size": st.st_size,
                "mtime": st.st_mtime,
            })
        return entries

    def render_special(self, sess, mode, heading, entries, query="", params=None):
        page, per = self._pagination_params(params)
        page_entries, page, total_pages, total = self._paginate(entries, page, per)
        base_url = {"search": "/search", "recent": "/recent", "starred": "/starred"}.get(mode, "/browse/")
        return self.send_bytes(200, listing_page(
            [], page_entries, sess["csrf"], sess["user"], sess.get("role", "user"),
            mode=mode, heading=heading,
            favorites=self.favorites_for(sess["user"]),
            storage=self.storage_tuple(),
            query=query,
            pagination={"page": page, "total_pages": total_pages, "per": per,
                        "sort": "", "total": total, "base_url": base_url},
            stats_line_override=f"{total} item(s) · Page {page} of {total_pages}",
            tree_html=self.folder_tree_html(""),
        ))

    def handle_special(self, mode, sess, query="", params=None):
        user = sess["user"]
        if mode == "recent":
            paths = [x.get("path", "") for x in self.get_state().get("recent", {}).get(user, [])]
            return self.render_special(sess, "recent", "🕐 Recent", self.entries_from_paths(paths), params=params)
        if mode == "starred":
            paths = list(self.get_state().get("favorites", {}).get(user, []))
            return self.render_special(sess, "starred", "⭐ Starred", self.entries_from_paths(paths), params=params)
        if mode == "search":
            q = (query or "").strip().lower()
            heading = f"🔎 Results for “{query}”" if q else "🔎 Search all files"
            entries = []
            if q:
                for dirpath, dirnames, filenames in os.walk(self.shared_root):
                    dirnames[:] = [d for d in dirnames if not d.startswith(".")]
                    for dname in list(dirnames):  # folders match too, not just files
                        full_d = Path(dirpath) / dname
                        rel_d = full_d.relative_to(self.shared_root).as_posix()
                        if q in dname.lower() or q in rel_d.lower():
                            try:
                                st_d = full_d.stat()
                            except OSError:
                                continue
                            entries.append({
                                "name": dname, "rel_full": rel_d, "is_dir": True,
                                "size": st_d.st_size, "mtime": st_d.st_mtime,
                            })
                    for name in filenames:
                        if name.startswith("."):
                            continue
                        full = Path(dirpath) / name
                        rel = full.relative_to(self.shared_root).as_posix()
                        if q in name.lower() or q in rel.lower():
                            try:
                                st = full.stat()
                            except OSError:
                                continue
                            entries.append({
                                "name": name, "rel_full": rel, "is_dir": False,
                                "size": st.st_size, "mtime": st.st_mtime,
                            })
                    if len(entries) >= 200:
                        break
                entries.sort(key=lambda e: e["rel_full"].lower())
                if len(entries) >= 200:
                    heading += " (first 200 matches)"
            return self.render_special(sess, "search", heading, entries, query=query, params=params)
        return self.send_text(404, "Not found")

    def handle_star(self, sess):
        try:
            data = json.loads(self.read_body(10_000).decode("utf-8"))
        except Exception:
            return self.send_json(400, {"error": "bad request"})
        if not self.check_csrf(sess):
            return self.send_json(403, {"error": "invalid CSRF token"})
        rel = str(data.get("path", "")).strip("/")
        target = self.resolve_inside(rel)
        if target is None or not target.exists():
            return self.send_json(404, {"error": "not found"})
        holder = {}

        def _toggle(state):
            lst = state["favorites"].setdefault(sess["user"], [])
            if rel in lst:
                lst.remove(rel)
                holder["starred"] = False
            else:
                lst.append(rel)
                holder["starred"] = True

        self.modify_state(_toggle)
        return self.send_json(200, {"ok": True, "starred": holder.get("starred", False)})

    def handle_rename(self, sess):
        if sess.get("role") == "viewer":
            return self.send_json(403, {"error": "read-only account"})
        if not self.check_csrf(sess):
            return self.send_json(403, {"error": "invalid CSRF token"})
        try:
            data = json.loads(self.read_body(10_000).decode("utf-8"))
        except Exception:
            return self.send_json(400, {"error": "bad request"})
        rel = str(data.get("path", "")).strip("/")
        new_name = str(data.get("name", "")).strip()
        if not valid_new_name(new_name):
            return self.send_json(400, {"error": "invalid name"})
        target = self.resolve_inside(rel)
        if target is None or target == self.shared_root.resolve() or not target.exists():
            return self.send_json(404, {"error": "not found"})
        dest = target.parent / new_name
        if dest.exists():
            return self.send_json(409, {"error": "already exists"})
        try:
            os.replace(target, dest)
        except OSError as e:
            return self.send_json(500, {"error": str(e)})
        self.invalidate_caches()
        self.audit("rename", f"{rel} -> {dest.relative_to(self.shared_root)}", user=sess.get("user"))
        return self.send_json(200, {"ok": True, "name": new_name})

    def handle_share_create(self, rel, sess):
        if sess.get("role") == "viewer":
            return self.send_json(403, {"error": "read-only account"})
        if not self.check_csrf(sess):
            return self.send_json(403, {"error": "invalid CSRF token"})
        try:
            data = json.loads(self.read_body(10_000).decode("utf-8") or "{}")
            hours = int(data.get("hours", 168))
        except Exception:
            hours = 168
        hours = max(1, min(720, hours))
        target = self.resolve_inside(rel)
        if target is None or not target.exists():
            return self.send_json(404, {"error": "not found"})
        token = secrets.token_urlsafe(24)
        share = {
            "token": token,
            "path": rel.strip("/"),
            "created_by": sess["user"],
            "created": int(time.time()),
            "exp": int(time.time()) + hours * 3600,
            "downloads": 0,
        }

        def _add(state):
            self._prune_shares(state)
            state["shares"].append(share)

        self.modify_state(_add)
        scheme = "https" if self.is_https() else "http"
        host = self.headers.get("Host") or "127.0.0.1"
        url = f"{scheme}://{host}/s/{token}"
        self.audit("share_created", f"{rel.strip('/')} ({hours}h)", user=sess.get("user"))
        return self.send_json(201, {"ok": True, "url": url, "expires_in_hours": hours})

    def handle_share_download(self, token):
        state = self.get_state()
        share = next((s for s in state.get("shares", []) if s.get("token") == token), None)
        if share is None:
            return self.send_text(404, "Share link not found")
        if share.get("exp", 0) <= time.time():
            return self.send_text(410, "This share link has expired")
        target = self.resolve_inside(share.get("path", ""))
        if target is None or not target.is_file():
            return self.send_text(404, "File no longer exists")

        def _inc(st):
            self._prune_shares(st)
            for s in st["shares"]:
                if s.get("token") == token:
                    s["downloads"] = s.get("downloads", 0) + 1

        self.modify_state(_inc)
        self.audit("share_downloaded", share.get("path", ""), user=share.get("created_by"))
        self.count("downloads")
        if target.is_dir():  # shared folder -> stream a ZIP of it
            zip_path = self.make_folder_zip(target)
            try:
                return self.send_file_path(zip_path, (target.name or "folder") + ".zip", "application/zip")
            finally:
                try:
                    zip_path.unlink(missing_ok=True)
                except Exception:
                    pass
        content_type = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        return self.send_file_path(target, target.name, content_type)

    def make_folder_zip(self, source_dir: Path) -> Path:
        tmp_dir = Path(self.data_dir) / "tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        out = tmp_dir / f"folder-{secrets.token_hex(6)}.zip"
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
            for dirpath, dirnames, filenames in os.walk(source_dir):
                dirnames[:] = [d for d in dirnames if not d.startswith(".")]
                for name in filenames:
                    if name.startswith("."):
                        continue
                    full = Path(dirpath) / name
                    zf.write(full, arcname=str(full.relative_to(source_dir)))
        return out

    def handle_zip_download(self, rel, sess):
        target = self.resolve_inside(rel)
        if target is None or not target.is_dir():
            return self.send_text(404, "Not found")
        zip_path = self.make_folder_zip(target)
        try:
            self.audit("download", rel.strip("/") + "/ (ZIP)", user=(sess or {}).get("user"))
            if self.command == "GET":
                self.count("downloads")
                self.count("download_bytes", zip_path.stat().st_size)
            return self.send_file_path(zip_path, (target.name or "folder") + ".zip", "application/zip")
        finally:
            try:
                zip_path.unlink(missing_ok=True)
            except Exception:
                pass

    # -- trash -------------------------------------------------------------------
    def trash_store_dir(self):
        return Path(self.data_dir) / "trash-store"

    def handle_trash_page(self, sess):
        if sess.get("role") == "viewer":
            return self.send_text(403, "Trash is not available for viewer accounts")
        items = sorted(self.get_state().get("trash", []),
                       key=lambda x: x.get("ts", 0), reverse=True)
        return self.send_bytes(200, trash_page(
            items, sess["csrf"], sess["user"], sess.get("role", "user"),
            storage=self.storage_tuple()))

    def _trash_src(self, item_id):
        store = self.trash_store_dir().resolve()
        candidate = (store / item_id).resolve()
        if candidate.parent != store:
            return None
        return candidate

    def handle_trash_post(self, path, sess):
        if sess.get("role") == "viewer":
            return self.send_text(403, "Read-only account")
        try:
            form = urllib.parse.parse_qs(self.read_body(10_000).decode("utf-8", "replace"))
        except Exception:
            form = {}
        if not self.check_csrf(sess, form):
            return self.send_text(403, "Invalid CSRF token")
        store = self.trash_store_dir()
        store.mkdir(parents=True, exist_ok=True)

        def redirect_trash():
            return self.redirect("/trash")

        if path == "/trash/empty":
            items = list(self.get_state().get("trash", []))
            for it in items:
                src = self._trash_src(it.get("id", ""))
                if src is not None and src.exists():
                    if src.is_dir():
                        shutil.rmtree(src)
                    else:
                        src.unlink()
            self.modify_state(lambda st: st.__setitem__("trash", []))
            self.invalidate_caches()
            self.audit("trash_emptied", f"{len(items)} item(s)", user=sess.get("user"))
            return redirect_trash()

        parts = [p for p in path.split("/") if p]
        if len(parts) != 3 or parts[0] != "trash":
            return self.send_text(404, "Not found")
        item_id, action = parts[1], parts[2]
        if not re.fullmatch(r"[0-9]+-[A-Za-z0-9_-]+", item_id):
            return self.send_text(400, "Bad trash id")
        item = next((x for x in self.get_state().get("trash", []) if x.get("id") == item_id), None)
        if item is None:
            return self.send_text(404, "Not found")
        src = self._trash_src(item_id)
        if src is None or not src.exists():
            return self.send_text(404, "Trash item is missing")

        if action == "restore":
            rel = item.get("original_rel", "")
            dest = self.resolve_inside(rel)
            if dest is None:
                return self.send_text(400, "Invalid original path")
            parent_rel = "/".join(rel.strip("/").split("/")[:-1])
            parent = self.resolve_inside(parent_rel)
            if parent is None:
                return self.send_text(400, "Invalid original path")
            parent.mkdir(parents=True, exist_ok=True)
            dest = self.unique_dest(parent / Path(rel).name) if rel.strip("/") else dest
            shutil.move(str(src), str(dest))
            self.modify_state(lambda st: st.__setitem__(
                "trash", [x for x in st["trash"] if x.get("id") != item_id]))
            self.invalidate_caches()
            self.audit("trash_restored", rel, user=sess.get("user"))
            return redirect_trash()

        if action == "delete-permanent":
            if src.is_dir():
                shutil.rmtree(src)
            else:
                src.unlink()
            self.modify_state(lambda st: st.__setitem__(
                "trash", [x for x in st["trash"] if x.get("id") != item_id]))
            self.invalidate_caches()
            self.audit("trash_deleted_forever", item.get("original_rel", ""), user=sess.get("user"))
            return redirect_trash()

        return self.send_text(404, "Not found")

    # -- profile (all roles) -----------------------------------------------------
    def storage_tuple(self):
        return (*self.cached_shared_stats(), int(self.config.get("max_storage_mb", 0) or 0))

    def render_profile(self, sess, pending_secret=None, pending_uri="", recovery_codes=None, message=""):
        user = find_user(self.config, sess["user"])
        if user is None:
            return self.send_text(404, "Account not found")
        return self.send_bytes(200, profile_page(
            public_user(user), sess, sess["csrf"], storage=self.storage_tuple(),
            pending_secret=pending_secret, pending_uri=pending_uri,
            recovery_codes=recovery_codes, message=message))

    def profile_redirect(self, message):
        return self.redirect("/profile?msg=" + urllib.parse.quote_plus(message))

    def handle_profile(self, sess, message=""):
        return self.render_profile(
            sess,
            pending_secret=sess.get("pending_totp_secret"),
            pending_uri=sess.get("pending_totp_uri", ""),
            message=message)

    def _profile_form(self):
        try:
            return urllib.parse.parse_qs(self.read_body(10_000).decode("utf-8", "replace"))
        except Exception:
            return {}

    def handle_profile_password(self, sess):
        form = self._profile_form()
        if not self.check_csrf(sess, form):
            return self.send_text(403, "Invalid CSRF token")
        user = find_user(self.config, sess["user"])
        current = form.get("current_password", [""])[0]
        new_pw = form.get("new_password", [""])[0]
        confirm = form.get("confirm_password", [""])[0]
        if user is None or not verify_password(current, user):
            self.audit("password_change_failed", "wrong current password", user=sess["user"])
            return self.profile_redirect("Current password is incorrect — password unchanged.")
        if len(new_pw) < 8:
            return self.profile_redirect("New password too short (minimum 8 characters).")
        if new_pw != confirm:
            return self.profile_redirect("New passwords do not match.")
        user.update(make_password_record(new_pw))
        save_config(self.config_path, self.config)
        _tok, _ = self.current_session()
        self.purge_user_sessions(sess["user"], except_token=_tok)
        self.audit("password_changed", "", user=sess["user"])
        return self.profile_redirect("Password changed. Other devices have been signed out.")

    def handle_profile_totp_start(self, sess):
        form = self._profile_form()
        if not self.check_csrf(sess, form):
            return self.send_text(403, "Invalid CSRF token")
        me = find_user(self.config, sess["user"])
        if me is None:
            return self.profile_redirect("Account not found.")
        if me.get("totp_enabled"):
            return self.profile_redirect("2FA is already enabled for your account.")
        secret = totp_secret_generate()
        uri = ("otpauth://totp/PrivateFiles:" + urllib.parse.quote(sess["user"]) +
               f"?secret={secret}&issuer=PrivateFiles")
        sess["pending_totp_secret"] = secret
        sess["pending_totp_uri"] = uri
        self.audit("totp_enrolment_started", "via profile", user=sess["user"])
        return self.render_profile(sess, pending_secret=secret, pending_uri=uri)

    def handle_profile_totp_confirm(self, sess):
        form = self._profile_form()
        if not self.check_csrf(sess, form):
            return self.send_text(403, "Invalid CSRF token")
        me = find_user(self.config, sess["user"])
        secret = sess.get("pending_totp_secret")
        if not secret:
            return self.profile_redirect("Start 2FA enrolment first.")
        if not verify_totp(secret, form.get("code", [""])[0]):
            self.audit("totp_enrolment_failed", "wrong code (profile)", user=sess["user"])
            time.sleep(0.3)
            return self.render_profile(
                sess, pending_secret=secret, pending_uri=sess.get("pending_totp_uri", ""),
                message="Incorrect code — check the app and try again.")
        codes = make_recovery_codes(8)
        me["totp_secret"] = secret
        me["totp_enabled"] = True
        me["recovery_hashes"] = [recovery_hash(c) for c in codes]
        save_config(self.config_path, self.config)
        sess["pending_totp_secret"] = None
        sess["pending_totp_uri"] = ""
        self.audit("totp_enabled", "", user=sess["user"])
        return self.render_profile(sess, recovery_codes=codes)

    def handle_profile_totp_disable(self, sess):
        form = self._profile_form()
        if not self.check_csrf(sess, form):
            return self.send_text(403, "Invalid CSRF token")
        me = find_user(self.config, sess["user"])
        if me is None or not verify_password(form.get("password", [""])[0], me):
            return self.profile_redirect("Incorrect password — 2FA unchanged.")
        me["totp_secret"] = None
        me["totp_enabled"] = False
        me["recovery_hashes"] = []
        sess["pending_totp_secret"] = None
        sess["pending_totp_uri"] = ""
        save_config(self.config_path, self.config)
        self.audit("totp_disabled", "", user=sess["user"])
        return self.profile_redirect("2FA disabled. Login is password-only again.")

    # -- paginated audit log -------------------------------------------------------
    def _tail_events(self, count):
        """Last `count` parsed audit events, chronological order."""
        if count <= 0 or not self.audit_path.is_file():
            return []
        events = []
        with open(self.audit_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            remaining = f.tell()
            data = b""
            while remaining > 0 and data.count(b"\n") <= count:
                read = min(65536, remaining)
                remaining -= read
                f.seek(remaining)
                data = f.read(read) + data
        for line in data.decode("utf-8", "replace").splitlines()[-count:]:
            try:
                events.append(json.loads(line))
            except Exception:
                continue
        return events

    def _audit_line_count(self):
        if not self.audit_path.is_file():
            return 0
        total = 0
        last_byte = b""
        with open(self.audit_path, "rb") as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                total += chunk.count(b"\n")
                last_byte = chunk[-1:]
        if last_byte and last_byte != b"\n":
            total += 1
        return total

    def read_audit_page(self, page_no, per, query):
        q = (query or "").strip().lower()
        if not q:
            total = self._audit_line_count()
            needed = self._tail_events(page_no * per)  # newest `needed`, chronological
            newest = needed[::-1]
            start = (page_no - 1) * per
            return newest[start:start + per], total
        matched = deque(maxlen=page_no * per)
        total = 0
        if self.audit_path.is_file():
            with open(self.audit_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if q in line.lower():
                        total += 1
                        try:
                            matched.append(json.loads(line))
                        except Exception:
                            continue
        newest = list(matched)[::-1]
        start = (page_no - 1) * per
        return newest[start:start + per], total

    def handle_audit_page(self, sess, params):
        if not self.require_admin(sess):
            return
        try:
            page_no = max(1, int(params.get("page", ["1"])[0]))
        except ValueError:
            page_no = 1
        try:
            per = int(params.get("per", ["50"])[0])
        except ValueError:
            per = 50
        per = per if per in (25, 50, 100) else 50
        if page_no > 10000:
            page_no = 10000
        query = params.get("q", [""])[0]
        events, total = self.read_audit_page(page_no, per, query)
        return self.send_bytes(200, audit_page(
            events, total, page_no, per, query, sess["csrf"], sess["user"],
            storage=self.storage_tuple()))

    # -- v1.5 scaling helpers: cached stats/tree + pagination params -------------
    def cached_shared_stats(self, ttl=15.0):
        now = time.time()
        with self._cache_lock:
            ts, total, count = self._stats_cache
            if now - ts < ttl:
                return total, count
        total, count = self.shared_stats()
        with self._cache_lock:
            type(self)._stats_cache = (now, total, count)
        return total, count

    def invalidate_caches(self):
        with self._cache_lock:
            type(self)._stats_cache = (0.0, 0, 0)
            type(self)._tree_cache_ts = 0.0
            type(self)._tree_nodes = []

    @staticmethod
    def _pagination_params(params):
        params = params or {}
        try:
            page = int(params.get("page", ["1"])[0])
        except (ValueError, TypeError):
            page = 1
        try:
            per = int(params.get("per", ["48"])[0])
        except (ValueError, TypeError):
            per = 48
        per = max(1, min(200, per))
        return max(1, page), per

    @staticmethod
    def _paginate(entries, page, per):
        total = len(entries)
        total_pages = max(1, -(-total // per))
        page = min(page, total_pages)
        start = (page - 1) * per
        return entries[start:start + per], page, total_pages, total

    def folder_tree_html(self, current_rel=""):
        """Sidebar folder tree (dirs only, depth<=3, capped + cached 15s)."""
        now = time.time()
        with self._cache_lock:
            fresh = now - self._tree_cache_ts < 15.0 and self._tree_nodes is not None
            nodes = list(self._tree_nodes) if fresh else None
        if nodes is None:
            nodes = []
            truncated = False

            def walk(dir_path, rel_prefix, depth):
                nonlocal truncated
                if truncated or depth > 2:
                    return
                try:
                    children = sorted((c for c in dir_path.iterdir() if not c.name.startswith(".")),
                                        key=lambda c: c.name.lower())
                except OSError:
                    return
                for child in children:
                    if truncated:
                        return
                    try:
                        if not child.is_dir():
                            continue
                    except OSError:
                        continue
                    rel = f"{rel_prefix}{child.name}"
                    nodes.append((rel, depth, child.name))
                    if len(nodes) >= 80:
                        truncated = True
                        return
                    walk(child, rel + "/", depth + 1)

            walk(self.shared_root, "", 0)
            with self._cache_lock:
                type(self)._tree_cache_ts = now
                type(self)._tree_nodes = list(nodes)
                type(self)._tree_truncated = truncated
        with self._cache_lock:
            truncated = getattr(type(self), "_tree_truncated", False)
        current = (current_rel or "").strip("/")
        parts = ['<div class="side-tree"><h4>📁 Folders</h4>']
        home_cls = ' class="active"' if not current else ""
        parts.append(f'<a href="/browse/"{home_cls} style="padding-left:12px;">🏠 Root</a>')
        for rel, depth, name in nodes:
            cls = ' class="active"' if rel == current else ""
            indent = 12 + depth * 16
            quoted = "/".join(urllib.parse.quote(p) for p in rel.split("/"))
            parts.append(f'<a href="/browse/{quoted}"{cls} style="padding-left:{indent}px;" title="{html.escape(rel, quote=True)}">📁 {html.escape(name)}</a>')
        if truncated:
            parts.append('<div style="padding:6px 12px; opacity:.75;">… many folders — use 🔎 search</div>')
        parts.append("</div>")
        return "".join(parts)

    def handle_browse(self, rel, sess, params=None):
        params = params or {}
        sort = params.get("sort", ["name"])[0]
        if sort not in ("name", "newest", "oldest", "largest", "smallest"):
            sort = "name"
        page, per = self._pagination_params(params)

        target = self.resolve_inside(rel)
        if target is None or not target.exists():
            return self.send_text(404, "Not found")
        if target.is_file():
            self.record_recent(sess.get("user"), rel)
            return self.redirect("/download/" + "/".join(
                urllib.parse.quote(p) for p in rel.split("/") if p))
        if not target.is_dir():
            return self.send_text(404, "Not found")

        # Light listing first: names + types only (no stat per file yet), so
        # the default name-sorted view stays fast even with 10k+ files and
        # we only stat the ~48 rows actually shown on this page.
        light = []
        try:
            with os.scandir(target) as it:
                for entry in it:
                    if entry.name.startswith("."):
                        continue
                    try:
                        is_dir = entry.is_dir()
                    except OSError:
                        continue
                    light.append({"name": entry.name, "is_dir": is_dir})
        except OSError:
            return self.send_text(500, "Cannot read folder")

        n_folders = sum(1 for x in light if x["is_dir"])
        n_files = len(light) - n_folders
        total_size = None

        if sort == "name":
            light.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
            page_entries, page, total_pages, total = self._paginate(light, page, per)
            entries = []
            for item in page_entries:
                child = target / item["name"]
                try:
                    st = child.stat()
                except OSError:
                    continue
                entries.append({"name": item["name"], "is_dir": item["is_dir"],
                                "size": st.st_size, "mtime": st.st_mtime})
        else:
            # date/size sorts inherently need metadata for every entry.
            enriched = []
            for item in light:
                child = target / item["name"]
                try:
                    st = child.stat()
                except OSError:
                    continue
                enriched.append({"name": item["name"], "is_dir": item["is_dir"],
                                  "size": st.st_size, "mtime": st.st_mtime})
            total_size = sum(e["size"] for e in enriched if not e["is_dir"])
            dirs = [e for e in enriched if e["is_dir"]]
            files = [e for e in enriched if not e["is_dir"]]
            if sort == "newest":
                key = lambda e: e["mtime"]
                reverse = True
            elif sort == "oldest":
                key = lambda e: e["mtime"]
                reverse = False
            elif sort == "largest":
                key = lambda e: e["size"]
                reverse = True
            else:  # smallest
                key = lambda e: e["size"]
                reverse = False
            dirs.sort(key=key, reverse=reverse)
            files.sort(key=key, reverse=reverse)
            ordered = dirs + files
            entries, page, total_pages, total = self._paginate(ordered, page, per)

        rel_parts = [p for p in rel.split("/") if p]
        quoted_rel = "/".join(urllib.parse.quote(p) for p in rel_parts)
        base_url = f"/browse/{quoted_rel}" if quoted_rel else "/browse/"
        stats_line = f"{n_folders} folder(s) · {n_files} file(s) · Page {page} of {total_pages}"
        if total_size is not None:
            stats_line += f" · {human_size(total_size)} total"
        body = listing_page(
            rel_parts, entries, sess["csrf"], sess["user"], sess.get("role", "user"),
            favorites=self.favorites_for(sess["user"]),
            storage=self.storage_tuple(),
            pagination={"page": page, "total_pages": total_pages, "per": per,
                        "sort": sort, "total": total, "base_url": base_url},
            stats_line_override=stats_line,
            tree_html=self.folder_tree_html(rel),
        )
        return self.send_bytes(200, body)

    def handle_download(self, rel, inline, sess=None):
        target = self.resolve_inside(rel)
        if target is None or not target.is_file():
            return self.send_text(404, "Not found")
        suffix = target.suffix.lower()
        use_inline = inline and suffix in INLINE_TYPES
        content_type = INLINE_TYPES.get(suffix) if use_inline else (
            mimetypes.guess_type(target.name)[0] or "application/octet-stream")
        if use_inline and suffix == ".txt":
            content_type = "text/plain; charset=utf-8"
        if self.command == "GET":
            user = (sess or {}).get("user")
            self.record_recent(user, rel)
            self.audit("preview" if use_inline else "download", rel.strip("/"), user=user)
            if not use_inline:
                self.count("downloads")
                try:
                    self.count("download_bytes", target.stat().st_size)
                except OSError:
                    pass
        return self.send_file_path(target, target.name, content_type, inline=use_inline)

    def handle_upload(self, rel_dir, sess):
        if sess.get("role") == "viewer":
            return self.send_json(403, {"error": "read-only account"})
        if not self.check_csrf(sess):
            return self.send_json(403, {"error": "invalid CSRF token"})
        raw_name = self.headers.get("X-File-Name", "")
        filename = urllib.parse.unquote(raw_name)
        # browsers may send a full path on some platforms - keep basename only
        filename = filename.replace("\\", "/").split("/")[-1].strip()
        if not valid_new_name(filename):
            return self.send_json(400, {"error": "invalid file name"})

        target_dir = self.resolve_inside(rel_dir)
        if target_dir is None or not target_dir.is_dir():
            return self.send_json(404, {"error": "folder not found"})

        limit = int(self.config.get("max_upload_mb", 2048)) * 1024 * 1024
        length_hdr = self.headers.get("Content-Length")
        if length_hdr is None:
            return self.send_json(411, {"error": "Content-Length required"})
        try:
            total = int(length_hdr)
        except ValueError:
            return self.send_json(400, {"error": "bad Content-Length"})
        if total < 0 or total > limit:
            return self.send_json(413, {"error": "file too large"})

        max_storage = int(self.config.get("max_storage_mb", 0) or 0) * 1024 * 1024
        if max_storage > 0:
            current_size, _ = self.shared_stats()
            if current_size + total > max_storage:
                self.audit("upload_failed", f"{filename} (storage quota)", user=sess.get("user"))
                return self.send_json(413, {"error": "storage quota exceeded"})

        # avoid overwriting existing files: name (1).ext, name (2).ext, ...
        final = target_dir / filename
        stem, suffix = Path(filename).stem, Path(filename).suffix
        counter = 1
        while final.exists():
            final = target_dir / f"{stem} ({counter}){suffix}"
            counter += 1

        tmp = target_dir / f".upload-{secrets.token_hex(8)}.tmp"
        try:
            remaining = total
            with open(tmp, "wb") as out:
                while remaining > 0:
                    data = self.rfile.read(min(CHUNK, remaining))
                    if not data:
                        raise OSError("client disconnected during upload")
                    out.write(data)
                    remaining -= len(data)
            os.replace(tmp, final)
        except Exception as e:
            try:
                tmp.unlink(missing_ok=True)
            except Exception:
                pass
            self.audit("upload_failed", f"{filename}: {e}", user=sess.get("user"))
            return self.send_json(400, {"error": f"upload failed: {e}"})
        self.count("uploads")
        self.count("upload_bytes", total)
        try:
            detail = f"{final.relative_to(self.shared_root)} ({total} bytes)"
        except ValueError:
            detail = f"{final.name} ({total} bytes)"
        self.invalidate_caches()
        self.audit("upload", detail, user=sess.get("user"))
        return self.send_json(201, {"ok": True, "name": final.name})

    def handle_delete(self, rel, sess):
        if sess.get("role") == "viewer":
            return self.send_json(403, {"error": "read-only account"})
        if not self.check_csrf(sess):
            return self.send_json(403, {"error": "invalid CSRF token"})
        target = self.resolve_inside(rel)
        if target is None or target == self.shared_root.resolve() or not target.exists():
            return self.send_json(404, {"error": "not found"})
        # v1.2: delete means "move to Trash" (restorable), never instant-gone.
        store = self.trash_store_dir()
        store.mkdir(parents=True, exist_ok=True)
        is_dir = target.is_dir()
        try:
            size = self.dir_size(target) if is_dir else target.stat().st_size
        except OSError:
            size = 0
        trash_id = f"{int(time.time())}-{secrets.token_hex(4)}"
        dest = store / trash_id
        try:
            shutil.move(str(target), str(dest))
        except OSError as e:
            return self.send_json(500, {"error": str(e)})
        rel_clean = rel.strip("/")
        item = {
            "id": trash_id,
            "name": target.name,
            "original_rel": rel_clean,
            "is_dir": is_dir,
            "size": size,
            "deleted_by": sess.get("user", "?"),
            "ts": int(time.time()),
        }

        def _add(state):
            state["trash"].append(item)

        self.modify_state(_add)
        self.invalidate_caches()
        self.audit("delete", f"{rel_clean} (to trash)", user=sess.get("user"))
        return self.send_json(200, {"ok": True, "trashed": True})

    def handle_mkdir(self, sess):
        if sess.get("role") == "viewer":
            return self.send_json(403, {"error": "read-only account"})
        if not self.check_csrf(sess):
            return self.send_json(403, {"error": "invalid CSRF token"})
        try:
            data = json.loads(self.read_body(10_000).decode("utf-8"))
        except Exception:
            return self.send_json(400, {"error": "bad request"})
        parent_rel = urllib.parse.unquote(str(data.get("parent", "")))
        name = str(data.get("name", "")).strip()
        if not valid_new_name(name):
            return self.send_json(400, {"error": "invalid folder name"})
        parent = self.resolve_inside(parent_rel)
        if parent is None or not parent.is_dir():
            return self.send_json(404, {"error": "folder not found"})
        target = parent / name
        if target.exists():
            return self.send_json(409, {"error": "already exists"})
        try:
            target.mkdir()
        except OSError as e:
            return self.send_json(500, {"error": str(e)})
        self.invalidate_caches()
        self.audit("folder_created", str(target.relative_to(self.shared_root)), user=sess.get("user"))
        return self.send_json(201, {"ok": True})


# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="Private file server (stdlib only)")
    parser.add_argument("--version", action="version", version=f"Private File Server {VERSION}")
    parser.add_argument("--setup", action="store_true", help="set username/password and write config.json")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG))
    parser.add_argument("--host", default=None, help="default from config (127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="default from config (8000)")
    parser.add_argument("--shared", default=str(DEFAULT_SHARED), help="folder to serve")
    parser.add_argument("--data-dir", default=str(DEFAULT_DATA),
                        help="audit log + backups folder (default: ./data)")
    # user management (CLI equivalents of the /admin dashboard)
    parser.add_argument("--add-user", metavar="USERNAME", help="create a user (password prompted)")
    parser.add_argument("--user-role", default="user", choices=list(ROLES),
                        help="role for --add-user: admin, user, or viewer (read-only)")
    parser.add_argument("--list-users", action="store_true", help="list user accounts")
    parser.add_argument("--remove-user", metavar="USERNAME", help="delete a user")
    parser.add_argument("--reset-password", metavar="USERNAME", help="set a new password for a user")
    parser.add_argument("--disable-user", metavar="USERNAME", help="disable a user (immediate sign-out)")
    parser.add_argument("--enable-user", metavar="USERNAME", help="re-enable a disabled user")
    parser.add_argument("--disable-totp", metavar="USERNAME",
                        help="turn off 2FA for a locked-out user (PC-owner recovery)")
    args = parser.parse_args(argv)

    config_path = Path(args.config)
    if args.setup:
        return run_setup(config_path)
    if (args.add_user or args.list_users or args.remove_user or args.reset_password
            or args.disable_user or args.enable_user or args.disable_totp):
        return cli_manage_users(config_path, args)

    if not config_path.exists():
        print(f"No config found at {config_path}", file=sys.stderr)
        print("Run setup first:  python server.py --setup", file=sys.stderr)
        return 2
    try:
        cfg = load_config(config_path)
    except Exception as e:
        print(f"Config error: {e}", file=sys.stderr)
        print("Run setup first:  python server.py --setup", file=sys.stderr)
        return 2

    shared = Path(args.shared).resolve()
    shared.mkdir(parents=True, exist_ok=True)

    data_dir = Path(args.data_dir).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    audit_cfg = Path(str(cfg.get("audit_log", "data/audit.log")))
    audit_path = audit_cfg if audit_cfg.is_absolute() else (data_dir.parent / audit_cfg).resolve()

    Handler.config = cfg
    Handler.config_path = config_path.resolve()
    Handler.shared_root = shared
    Handler.data_dir = data_dir
    Handler.audit_path = audit_path
    Handler.started_at = time.time()
    Handler.sessions = {}
    Handler.pending_logins = {}
    Handler.login_failures = {}
    Handler.counters = {"total_requests": 0, "downloads": 0, "download_bytes": 0,
                        "uploads": 0, "upload_bytes": 0,
                        "login_success": 0, "login_failure": 0}

    host = args.host or cfg.get("host", "127.0.0.1")
    port = args.port or int(cfg.get("port", 8000))

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    print(f"Private File Server v{VERSION} running at http://{host}:{port}")
    print(f"Serving folder: {shared}")
    print(f"Owner dashboard: http://{host}:{port}/admin  (admin login required)")
    print(f"Audit log (local only): {audit_path}")
    if host in ("127.0.0.1", "::1", "localhost"):
        print("Bound to localhost only - expose it with a tunnel "
              "(start-permanent.bat / start-with-tunnel.bat), do not port-forward directly.")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
