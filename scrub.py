#!/usr/bin/env python3
"""Find and remove personal data before it reaches GitHub.

  python scrub.py            check every file, change nothing
  python scrub.py --fix      replace what it finds with placeholders
  python scrub.py --staged   check what is about to be committed (used by the hook)

It matches patterns, so it cannot catch everything. It cannot read text inside
pictures. Look at every screenshot yourself.
"""
import os
import re
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

RULES = [
    ("private key", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S), "[PRIVATE KEY REMOVED]"),
    ("password hash", re.compile(r"\$(?:apr1|1|2[aby]|5|6|y)\$[./A-Za-z0-9$]{12,}"), "[HASH]"),
    ("plain password", re.compile(r"\{PLAIN\}[^\s'\"`]+"), "[PASSWORD]"),
    ("token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{30,}|AKIA[0-9A-Z]{16})\b"), "[TOKEN]"),
    ("email", re.compile(r"[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"), "user@example.com"),
    ("Microsoft tenant", re.compile(r"\b(?!YOURTENANT\.)[A-Za-z0-9-]+\.onmicrosoft\.com", re.I), "YOURTENANT.onmicrosoft.com"),
    ("tunnel link", re.compile(r"\b[a-z0-9]+(?:-[a-z0-9]+)+\.trycloudflare\.com", re.I), "[TUNNEL].trycloudflare.com"),
    ("SSH fingerprint", re.compile(r"SHA256:[A-Za-z0-9+/]{20,}=*"), "[FINGERPRINT]"),
    ("SSH public key", re.compile(r"\b(?:ssh-(?:rsa|ed25519)|ecdsa-sha2-\S+) AAAA[A-Za-z0-9+/=]+"), "[PUBLIC KEY]"),
    ("MAC address", re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"), "[MAC]"),
    # The first check skips browser versions such as Chrome/158.0.0.0
    ("IP address", re.compile(r"(?<![A-Za-z]/)(?<![\d.])" + OCTET + r"(?:\." + OCTET + r"){3}(?![\d.]*\d)"), "192.0.2.10"),
    ("phone number", re.compile(r"(?<![\w.-])(?:\+?1[ .-])?(?:\(\d{3}\) ?|\d{3}[ .-])\d{3}[ .-]\d{4}(?![\w-])"), "[PHONE]"),
    ("Android username", re.compile(r"\bu0_a\d+\b"), "[TABLET_USER]"),
    ("Windows user folder", re.compile(r"(?<=[A-Za-z]:\\Users\\)(?!Public\b|YOU\b)[^\\\s\"'`]+"), "YOU"),
]
# Reserved for documentation, or meaning "this same machine", so safe to publish
SAFE_IP = re.compile(r"^(?:127\.|0\.0\.0\.0$|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)")
SAFE_EMAIL = re.compile(r"@(?:example\.(?:com|org|net)|users\.noreply\.github\.com)$", re.I)
FORBIDDEN = re.compile(r"(?:^|/)(?:guests|\.private-terms|\.env|id_[^/.]+|[^/]+\.(?:pem|key|log))$")


def load_terms():
    path = os.path.join(ROOT, ".private-terms")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8-sig") as f:
        words = [w.strip() for w in f if w.strip() and not w.startswith("#")]
    return [("private term", re.compile(r"(?<!\w)" + re.escape(w) + r"(?!\w)", re.I), "[REDACTED]")
            for w in sorted(words, key=len, reverse=True)]


def is_safe(kind, value):
    return (kind == "IP address" and SAFE_IP.match(value)) or (kind == "email" and SAFE_EMAIL.search(value))


def scrub_text(text, rules):
    """Return (clean text, [(line number, kind)]). Values are never reported."""
    found = []
    for kind, pattern, replacement in rules:
        for m in pattern.finditer(text):
            if not is_safe(kind, m.group()):
                found.append((text.count("\n", 0, m.start()) + 1, kind))
        text = pattern.sub(lambda m: m.group() if is_safe(kind, m.group()) else replacement, text)
    return text, sorted(found)


def orientation_of(exif):
    """Read the rotation flag so a cleaned photo doesn't end up sideways."""
    try:
        tiff = exif[6:]
        end = "<" if tiff[:2] == b"II" else ">"
        start = struct.unpack(end + "I", tiff[4:8])[0]
        for i in range(struct.unpack(end + "H", tiff[start:start + 2])[0]):
            entry = tiff[start + 2 + i * 12:start + 14 + i * 12]
            if struct.unpack(end + "H", entry[:2])[0] == 0x0112:
                return struct.unpack(end + "H", entry[8:10])[0]
    except (struct.error, IndexError):
        pass
    return 1


def minimal_exif(orientation):
    body = b"Exif\0\0II*\0\x08\0\0\0\x01\0" + struct.pack("<HHIHH", 0x0112, 3, 1, orientation, 0) + b"\0\0\0\0"
    return b"\xff\xe1" + struct.pack(">H", len(body) + 2) + body


def scrub_jpeg(data):
    """Drop location, camera and other hidden details. The picture is untouched."""
    out, pos, removed = bytearray(data[:2]), 2, False
    while pos + 4 <= len(data) and data[pos] == 0xFF:
        marker = data[pos + 1]
        if marker == 0xDA:
            break
        size = struct.unpack(">H", data[pos + 2:pos + 4])[0] + 2
        segment = data[pos:pos + size]
        if marker == 0xE1 and segment[4:10] == b"Exif\0\0":
            turn = orientation_of(segment[4:])
            keep = minimal_exif(turn) if 2 <= turn <= 8 else b""
            removed = removed or segment != keep
            out += keep
        elif marker in (0xE1, 0xED, 0xFE):
            removed = True
        else:
            out += segment
        pos += size
    # Phones can add more data after the end of the picture; keep only the picture
    end = data.rfind(b"\xff\xd9")
    return bytes(out) + data[pos:end + 2 if end > pos else len(data)], removed


def scrub_png(data):
    out, pos, removed = bytearray(data[:8]), 8, False
    while pos + 12 <= len(data):
        size = struct.unpack(">I", data[pos:pos + 4])[0] + 12
        if data[pos + 4:pos + 8] in (b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"tIME"):
            removed = True
        else:
            out += data[pos:pos + size]
        pos += size
    return bytes(out), removed


def scrub(data, rules):
    """Return (clean bytes, findings, note)."""
    if data[:3] == b"\xff\xd8\xff" or data[:8] == b"\x89PNG\r\n\x1a\n":
        clean, removed = (scrub_jpeg if data[0] == 0xFF else scrub_png)(data)
        return clean, [(0, "hidden photo details")] if removed else [], None
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError:
        return data, [], "can't read this file type, check it yourself"
    if "\0" in text:
        return data, [], "can't read this file type, check it yourself"
    clean, found = scrub_text(text, rules)
    return (clean.encode(encoding) if found else data), found, None


def git(*args):
    return subprocess.run(["git", "-C", ROOT] + list(args), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def list_files(staged):
    if staged:
        names = git("diff", "--cached", "--name-only", "--diff-filter=ACMRT", "-z")
        return [n for n in names.decode().split("\0") if n]
    try:
        names = git("ls-files", "-co", "--exclude-standard", "-z").decode().split("\0")
        return sorted({n for n in names if n and os.path.isfile(os.path.join(ROOT, n))})
    except (OSError, subprocess.CalledProcessError):
        found = []
        for folder, dirs, files in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
            found += [os.path.relpath(os.path.join(folder, f), ROOT).replace(os.sep, "/") for f in files]
        return sorted(f for f in found if f != ".private-terms")


def main():
    args = sys.argv[1:]
    if any(a not in ("--fix", "--staged") for a in args) or len(args) > 1:
        print(__doc__)
        return 2
    fix, staged = "--fix" in args, "--staged" in args
    rules = load_terms() + RULES
    problems = fixed = 0
    pictures = []
    files = list_files(staged)
    for name in files:
        path = os.path.join(ROOT, name)
        if FORBIDDEN.search(name):
            print(f"  {name}: this kind of file should never be uploaded. Move it out of this folder.")
            problems += 1
            continue
        if any(p.search(name) for _, p, _ in rules):
            print("  A file name contains personal data. Rename it: " + scrub_text(name, rules)[0])
            problems += 1
        if staged:
            data = git("show", ":" + name)
        else:
            with open(path, "rb") as f:
                data = f.read()
        clean, found, note = scrub(data, rules)
        if name.lower().endswith((".jpg", ".jpeg", ".png")):
            pictures.append(name)
        if note:
            print(f"  {name}: {note}")
        for line, kind in found:
            print(f"  {name}{':' + str(line) if line else ''}: {kind}" + (" (removed)" if fix else ""))
        if found and fix:
            with open(path, "wb") as f:
                f.write(clean)
            fixed += len(found)
        else:
            problems += len(found)

    if pictures:
        print(f"Look at these yourself, text inside pictures isn't checked: {', '.join(pictures)}")
    if not os.path.exists(os.path.join(ROOT, ".private-terms")) and not os.environ.get("CI"):
        print("Note: no .private-terms file, so names aren't being checked. See .private-terms.example.")
    if fixed:
        print(f"Removed {fixed} item(s). Read the files over before you commit.")
    if problems:
        print(f"STOP: {problems} problem(s) in {len(files)} file(s)." + ("" if fix else " Run: python scrub.py --fix"))
        return 1
    print(f"OK: nothing found in {len(files)} file(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
