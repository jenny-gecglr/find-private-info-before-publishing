#!/usr/bin/env python3
"""Pre-publish gate for a Claude Code skill (or any small repository folder).

It reads every file mechanically. No model is involved, so the same input always
gives the same verdict.

    python guard.py <folder> [--config guard.json] [--markers markers.txt]
                             [--original SKILL.md] [--history] [--runs 2] [--json]

In a folder that is its own git repository the files git would publish are read
(tracked and untracked, not ignored). Anywhere else every file is read.

Exit code 0: clean. 1: findings, do not publish. 2: the check could not run.
Only the Python standard library is used.
"""
from __future__ import annotations

import argparse
import bisect
import copy
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import unicodedata
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

DEFAULT_CONFIG = {
    "blocklist": [],
    "names": [],
    "allowed": [],
    "allowed_in": {},
    "forbid_characters": "",
    "require_license": True,
    "require_skill": True,
    "require_readme": True,
    "max_image_mb": 2,
    "ignore": [],
}
HIDDEN = "[hidden]"
ORDER = {"privacy": 0, "images": 1, "structure": 2, "rules-kept": 3, "history": 4, "note": 5}

# ---------------------------------------------------------------- secrets
# Every pattern starts with a fixed text or a "not inside a word" test, so a very
# long line is read once and not once per character.

# (label, pattern, group that holds the value, skip obvious placeholders)
KNOWN_SECRETS = [
    ("private key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"), 0, False),
    ("api key", re.compile(
        r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|gh[pousr]_[A-Za-z0-9]{20,}|"
        r"github_pat_[A-Za-z0-9_]{22,}|xox[baprs]-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16}|"
        r"(?:sk|rk)_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{24,}|hf_[A-Za-z0-9]{30,}|npm_[A-Za-z0-9]{30,})"),
     0, True),
    ("webhook address", re.compile(
        r"hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_-]{20,}|"
        r"discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}"), 0, False),
    ("json web token", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"),
     0, False),
    ("bearer token", re.compile(r"(?<![A-Za-z0-9_-])[Bb]earer[ \t]+((?=[A-Za-z._~+/=-]*\d)[A-Za-z0-9._~+/=-]{16,})"),
     1, True),
    ("password in a URL", re.compile(r"://[^/\s:\"'<>]*:([^/\s\"'<>]+)@"), 1, True),
]
ASSIGNMENT = re.compile(
    r"(?<![\w.-])([\w.-]+)\\?[\"']?\]?"
    r"(?:[ \t]*:[ \t]*(?:str|bytes|string|Optional\[str\])(?=[ \t]*=))?"
    r"[ \t]*(?::=|=>|==|=|:)[ \t]*")
SECRET_NAME = re.compile(r"pass(?:word|wd|phrase)|pwd|secret|apikey|accesskey|privatekey|token|credential")
NOT_SECRET_NAME = re.compile(
    r"(?:tokens|limit|count|file|path|dir|url|uri|name|field|type|length|len|size|env|var|header|prefix|suffix|"
    r"endpoint|expiry|expires|expiresin|ttl|regex|pattern|policy|required|id|budget|label|hint)$|"
    r"tokeniz|secretar|^(?:old)?pwd$")
PLACEHOLDER_VALUE = re.compile(
    r"^\$\w+$|^%\w+%$|\$\{[^}]*\}|\{\{|\{\w*\}|<[^<>]*>|"
    r"^your|[-_.]your[-_.]|^(?:change|replace)[-_]?me|^(?:placeholder|dummy|redacted|insert|paste|fake[-_])|"
    r"^example|example$|[-_.]example|example[-_.]|[-_]here$|x{4,}|\*{3,}|\.\.\.|^(.)\1*$|"
    r"^(?:password|passwd|pass|pwd|secret|token|none|null|undefined|true|false|todo|xxx)$", re.I)
CODE_VALUE = re.compile(
    r"^[\[({<$%*&!|>]|^[\w.]*[\[(]|^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$|^_*[a-z]+(?:_[a-z]+)+$|"
    r"^[a-z]+(?:[A-Z][a-z]+)+$|^[A-Z]+(?:_[A-Z0-9]+)+$")
PLAIN_WORD = re.compile(r"^(?:[A-Za-z][a-z]*|[A-Z]+)[.!?]?$")
# A value after "name =" is read up to this many characters. It keeps very long lines fast.
MAX_VALUE = 4096
QUOTE = re.compile(r"[rbuf]{0,2}(\\?[\"'`])")
BARE = re.compile(r"[^\s\"'`,;]{1,%d}" % MAX_VALUE)
TAIL = re.compile(r"[ \t)\]},;.]*(?:$|#|//)")
# In these files a secret must be a quoted string: an unquoted value is a variable.
CODE_EXT = {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".java", ".go", ".rs", ".c", ".cpp", ".cs",
            ".rb", ".php", ".swift", ".kt"}

# ---------------------------------------------------------------- personal data
SEGMENT = r"[^\\/:*?\"<>|\s`'(){}\[\],;%$]+"
WINDOWS_USER = re.compile(
    r"(?<![A-Za-z])[A-Za-z]:[\\/]+(?i:Users)[\\/]+(?P<user>%s(?: %s){0,3}(?=[\\/])|%s)" % ((SEGMENT,) * 3))
UNIX_HOME = re.compile(
    r"(?<![\w.~-])(?P<mount>(?:/mnt)?(?:/[A-Za-z])?)/(?P<base>Users|home)/(?P<user>%s)" % SEGMENT)
SLUG_USER = re.compile(r"(?:(?<![A-Za-z])[A-Za-z]-|(?<![\w-]))-Users-(?P<user>[^\W_]+)")
DRIVE_PATH = re.compile(
    r"(?<![A-Za-z0-9%%\\$])(?:[D-Z]:|[d-z]:(?=[\\/]+[\w .-]+[\\/]))(?:\\+|/(?!/))"
    r"(?P<first>[^\\/:*?\"<>|\s`'(){}\[\],;]{2,})(?:[\\/]+%s)*" % SEGMENT)
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}")
IP = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w]|\.\d)")

# Addresses, folder names and numbers that are safe to publish.
SAFE_EMAIL = re.compile(
    r"^(?:no-?reply|git)@|@(?:users\.noreply\.github\.com|noreply\.[\w.-]+|(?:[\w-]+\.)*example\.(?:com|org|net)|"
    r"[\w.-]+\.(?:example|test|invalid))$|@\d+(?:\.\d+)?x\.(?:png|jpe?g|gif|webp|svg|avif)$", re.I)
PLACEHOLDER_USER = re.compile(
    r"^(?:you|your[-_ ]?(?:user)?name|username|user\d*|name|me|someone|runner|runneradmin|public|default|shared|"
    r"node|ubuntu|vsts|\.+)$", re.I)
ROUTE_WORD = {"index", "settings", "page", "pages", "dashboard", "profile", "about", "login", "logout", "search",
              "help", "feed", "account", "overview", "list", "new", "edit"}
PLACEHOLDER_DIR = re.compile(r"^(?:path|folder|dir|to|example.*|your.*)$", re.I)
SAFE_IP = re.compile(r"^(?:127\.|255\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)|\.[01]$|"
                     r"^(?:8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|1\.0\.0\.1|9\.9\.9\.9)$")
VERSION_BEFORE = re.compile(
    r"(?:\bversion|\bver\.?|\brelease|(?:chrome|chromium|firefox|safari|edge?|opr|webkit|gecko|mozilla|crios)/)"
    r"[ \t]*[:=]?[ \t]*[\"']?$", re.I)

# ---------------------------------------------------------------- structure
UNFINISHED = re.compile(
    r"^[ \t]*(?:(?:[-*+>]|#+|\d+\.)[ \t]+)?(?:\[ \][ \t]*)?(?:TODO|FIXME|XXX)(?=[ \t]*(?:$|[:(\[]|-[ \t]))|"
    r"(?<![\w-])(?:TODO|FIXME|XXX)[ \t]*:|\[(?:TODO|FIXME|XXX)\b|<!--[ \t]*(?:TODO|FIXME)|"
    r"\|[ \t]*(?:TODO|FIXME|XXX)[ \t]*(?=\|)|\b[Ll]orem ipsum\b")
UNFINISHED_WORD = re.compile(r"TODO|FIXME|XXX|[Ll]orem ipsum")
MD_TARGET = re.compile(r"\]\([ \t]*(<[^<>\n]*>|[^)\s<>\[\]]+)(?:[ \t]+\"[^\"\n]*\")?[ \t]*\)")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")


def nfc(text):
    return unicodedata.normalize("NFC", text)


def fold(text):
    """Lower case one character at a time, so positions stay the same. Dotted and dotless i are one letter."""
    out = []
    for char in text:
        low = "i" if char in "\u0130\u0131" else char.lower()
        out.append(low if len(low) == 1 else char)
    return "".join(out)


def file_key(name):
    """One spelling for a path relative to the folder: ./docs\\a.md and docs/a.md are the same file."""
    return nfc(PurePosixPath(name.replace("\\", "/")).as_posix())


def allowed_spans(line, rules):
    return [match.span(1) for pattern in rules.allowed for match in pattern.finditer(line)]


def permitted_in(line, rules):
    """A test for this line: does start..end lie inside one allowed string?"""
    allowed = allowed_spans(line, rules)
    starts, reach = [], []
    for first, last in sorted(allowed):
        starts.append(first)
        reach.append(max(last, reach[-1] if reach else 0))

    def permitted(start, end):
        index = bisect.bisect_right(starts, start)
        return bool(index) and reach[index - 1] >= end

    return permitted


class Rules:
    """The config, compiled once. `secrets` remembers every value that must never be printed."""

    def __init__(self, config):
        def whole(word):
            # Underscore, dot and hyphen separate words; letters and digits do not.
            return re.compile(r"(?<![^\W_])%s(?![^\W_])" % re.escape(fold(nfc(word))))

        self.config = config
        self.names = [(word, whole(word)) for word in config["names"]]
        self.blocked = [(whole(word), fold(nfc(word))) for word in config["blocklist"]]
        # JSON and code write one backslash as two, so any run of backslashes matches.
        def exact(text):
            return re.compile("(?=(%s))" % r"\\+".join(re.escape(p) for p in re.split(r"\\+", nfc(text))))

        self.allowed = [exact(a) for a in config["allowed"]]
        self.allowed_in = {}
        for name, texts in config["allowed_in"].items():
            self.allowed_in.setdefault(file_key(name), []).extend(exact(a) for a in texts)
        self.forbidden = set(nfc(config["forbid_characters"]))
        self.secrets = set()

    def for_file(self, name):
        """The same rules plus the exceptions of this one file. `secrets` stays shared."""
        extra = self.allowed_in.get(file_key(name))
        if not extra:
            return self
        rules = copy.copy(self)
        rules.allowed = self.allowed + extra
        return rules


class Spans:
    """A set of spans that answers "does anything overlap this" without reading them all."""

    def __init__(self, spans):
        self.items = []
        for start, end in sorted(spans):
            if self.items and start <= self.items[-1][1]:
                self.items[-1][1] = max(end, self.items[-1][1])
            else:
                self.items.append([start, end])
        self.starts = [item[0] for item in self.items]

    def inside(self, start, end):
        """The parts that overlap start..end."""
        index = max(bisect.bisect_right(self.starts, start) - 1, 0)
        while index < len(self.items) and self.items[index][0] < end:
            if self.items[index][1] > start:
                yield self.items[index]
            index += 1

    def overlaps(self, start, end):
        return next(self.inside(start, end), None) is not None


def secret_matches(line, code):
    """Returns (flagged, covered): secrets as (start, end, label), and every span that must not be printed."""
    flagged, covered = [], []
    for label, pattern, group, placeholders in KNOWN_SECRETS:
        for match in pattern.finditer(line):
            start, end = match.span(group)
            if placeholders and PLACEHOLDER_VALUE.search(line[start:end]):
                continue
            flagged.append((start, end, label))
            covered.append((start, end))
    comment = line.lstrip().startswith(("#", "//", "*"))
    known = Spans(covered)
    for match in ASSIGNMENT.finditer(line):
        name = re.sub(r"[_.-]", "", match.group(1)).lower()
        if not SECRET_NAME.search(name) or NOT_SECRET_NAME.search(name):
            continue
        quote = QUOTE.match(line, match.end())
        if quote:
            start = quote.end()
            end = line.find(quote.group(1), start, start + MAX_VALUE)
            end = min(len(line), start + MAX_VALUE) if end < 0 else end
            value = line[start:end]
            wanted = (len(value) >= 8 and not any(c.isspace() for c in value)
                      and not re.match(r"^[A-Z]+(?:_[A-Z0-9]+)+$", value)
                      and re.sub(r"[_.-]", "", value).lower() != name)
        else:
            bare = BARE.match(line, match.end())
            if not bare:
                continue
            value = bare.group(0).rstrip(")]}")
            start, end = bare.start(), bare.start() + len(value)
            alone = TAIL.match(line, end)
            mixed = re.search(r"[A-Za-z]", value) and re.search(r"\d", value)
            wanted = (len(value) >= 8 and (comment or not code) and bool(alone or mixed)
                      and not CODE_VALUE.search(value) and not PLAIN_WORD.match(value)
                      and re.sub(r"[_.-]", "", value).lower() != name)
        covered.append((start, end))
        if wanted and not PLACEHOLDER_VALUE.search(value):
            if not known.overlaps(start, end):
                flagged.append((start, end, "hard-coded secret"))
    return flagged, covered


def personal_matches(line, rules):
    """(start, end, label) for paths, addresses and configured names."""
    for match in WINDOWS_USER.finditer(line):
        if not PLACEHOLDER_USER.match(match.group("user").rstrip(".")):
            yield match.start(), match.end(), "windows user path"
    for match in UNIX_HOME.finditer(line):
        user = match.group("user").rstrip(".")
        if PLACEHOLDER_USER.match(user):
            continue
        if match.group("base") == "home" and not match.group("mount") and user.split(".")[0] in ROUTE_WORD:
            continue
        yield match.start(), match.end(), "unix home path"
    for match in SLUG_USER.finditer(line):
        if not PLACEHOLDER_USER.match(match.group("user")):
            yield match.start(), match.end(), "user name in a folder slug"
    for match in DRIVE_PATH.finditer(line):
        if not PLACEHOLDER_DIR.match(match.group("first")):
            yield match.start(), match.end(), "local drive path"
    if "@" in line:
        for match in EMAIL.finditer(line):
            if not SAFE_EMAIL.search(match.group(0)):
                yield match.start(), match.end(), "email address"
    for match in IP.finditer(line):
        value = match.group(0)
        if value == "0.0.0.0" or SAFE_IP.search(value):
            continue
        if VERSION_BEFORE.search(line[max(0, match.start() - 24):match.start()]):
            continue
        yield match.start(), match.end(), "ip address"


def replace_spans(line, start, end, hidden):
    """line[start:end] with every part that is in `hidden` (a Spans) replaced."""
    out, position = [], start
    for first, last in hidden.inside(start, end):
        out.append(line[position:max(first, position)])
        out.append(HIDDEN)
        position = last
    out.append(line[position:end])
    return "".join(out)


def detect(line, rules, code=False):
    """Messages for one line of text. A secret or blocklisted word is never part of a message."""
    flagged, covered = secret_matches(line, code)
    low = fold(line)
    blocked = []
    for number, (pattern, _) in enumerate(rules.blocked, 1):
        for match in pattern.finditer(low):
            blocked.append((match.start(), match.end(), number))
    covered += [(s, e) for s, e, _ in blocked]
    permitted = permitted_in(line, rules)
    hidden = Spans(covered)

    messages = []
    for start, end, label in flagged:
        if not permitted(start, end):
            rules.secrets.add(line[start:end])
            messages.append("%s (value not shown)" % label)
    for start, end, number in blocked:
        if not permitted(start, end):
            messages.append("blocklisted term #%d" % number)
    others = list(personal_matches(line, rules))
    for word, pattern in rules.names:
        others += [(m.start(), m.end(), "personal name '%s'" % word) for m in pattern.finditer(low)]
    # An address inside a URL can be the tail of a password: do not print it.
    urls = Spans(m.span() for m in re.finditer(r"(?<!\S)\S+", line) if "://" in m.group(0)) if "://" in line else None
    for start, end, label in others:
        if permitted(start, end):
            continue
        if label == "email address" and urls and urls.overlaps(start, end):
            value = HIDDEN
        else:
            value = replace_spans(line, start, min(end, start + 400), hidden)
        messages.append("%s: %s" % (label, value if len(value) <= 120 else value[:120] + "..."))
    return messages


def line_messages(line, rules, code=False):
    line = nfc(line)
    messages = detect(line, rules, code)
    if "%" in line:
        decoded = nfc(unquote(line))
        if decoded != line:
            messages += detect(decoded, rules, code)
    found = sorted(rules.forbidden.intersection(line))
    if found:
        messages.append("forbidden character(s): " + " ".join(found))
    return list(dict.fromkeys(messages))


def redact(text, rules):
    """Last line of defence for `where` and `message` of every finding."""
    text = nfc(text)
    spans = [(s, e) for s, e, _ in secret_matches(text, False)[0]]
    low = fold(text)
    for word in [w for _, w in rules.blocked] + [fold(s) for s in rules.secrets if len(s) >= 4]:
        position = low.find(word)
        while position >= 0:
            spans.append((position, position + len(word)))
            position = low.find(word, position + 1)
    return replace_spans(text, 0, len(text), Spans(spans))


# ---------------------------------------------------------------- images
def jpeg_info(data):
    found, position = [], 2
    next_marker = re.compile(rb"\xff(?![\x00\xd0-\xd7\xff])")
    while position + 1 < len(data):
        if data[position] != 0xFF:
            break
        marker = data[position + 1]
        if marker == 0xFF:
            position += 1
            continue
        if marker == 0xD9:
            return found, position + 2
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            position += 2
            continue
        size = struct.unpack(">H", data[position + 2:position + 4])[0]
        body = data[position + 4:position + 2 + size]
        if marker == 0xE1:
            found.append("EXIF" if body.startswith(b"Exif") else "XMP")
        elif marker == 0xED:
            found.append("IPTC")
        elif marker == 0xFE:
            found.append("comment")
        elif marker == 0xE0 and body.startswith(b"JFXX"):
            found.append("thumbnail")
        elif marker == 0xE2 and not body.startswith(b"ICC_PROFILE"):
            found.append("APP2")
        elif 0xE3 <= marker <= 0xEF and marker != 0xEE:
            found.append("APP%d" % (marker - 0xE0))
        position += 2 + size
        if marker == 0xDA:
            following = next_marker.search(data, position)
            if not following:
                break
            position = following.start()
    return found, None


PNG_PLAIN = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"cHRM", b"gAMA", b"iCCP", b"sBIT", b"sRGB", b"bKGD",
             b"hIST", b"pHYs", b"sPLT", b"tIME", b"acTL", b"fcTL", b"fdAT", b"cICP", b"mDCv", b"cLLi"}


def png_info(data):
    found, position = [], 8
    while position + 8 <= len(data):
        size = struct.unpack(">I", data[position:position + 4])[0]
        kind = data[position + 4:position + 8]
        if kind not in PNG_PLAIN:
            found.append(kind.decode("latin-1"))
        position += 12 + size
        if kind == b"IEND":
            return found, position
    return found, None


def gif_info(data):
    found = []

    def table(flags):
        return 3 * (2 << (flags & 7)) if flags & 0x80 else 0

    def sub_blocks(position):
        while data[position]:
            position += data[position] + 1
        return position + 1

    position = 13 + table(data[10])
    while True:
        kind = data[position]
        if kind == 0x3B:
            return found, position + 1
        if kind == 0x21:
            label = data[position + 1]
            application = data[position + 3:position + 14]
            if label == 0xFE:
                found.append("comment")
            elif label == 0xFF and application not in (b"NETSCAPE2.0", b"ANIMEXTS1.0", b"ICCRGBG1012"):
                found.append("application data")
            position = sub_blocks(position + 2)
        elif kind == 0x2C:
            position = sub_blocks(position + 11 + table(data[position + 9]))
        else:
            return found, None


def webp_info(data):
    found, position = [], 12
    end = 8 + struct.unpack("<I", data[4:8])[0]
    while position + 8 <= min(end, len(data)):
        kind = data[position:position + 4]
        size = struct.unpack("<I", data[position + 4:position + 8])[0]
        if kind not in (b"VP8 ", b"VP8L", b"VP8X", b"ANIM", b"ANMF", b"ALPH", b"ICCP"):
            found.append(kind.decode("latin-1").strip())
        position += 8 + size + (size % 2)
    return found, end if end <= len(data) else None


def image_reader(data):
    if data[:3] == b"\xff\xd8\xff":
        return jpeg_info
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return png_info
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return gif_info
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return webp_info
    return None


def image_problems(reader, data):
    try:
        found, end = reader(data)
    except (IndexError, struct.error):
        found, end = [], None
    problems = ["carries %s metadata, export it again without metadata" % name for name in sorted(set(found))]
    if end is None:
        problems.append("damaged or cut off image, its content cannot be checked")
    elif data[end:].strip(b"\x00"):
        problems.append("has data after the end of the image, export it again")
    return problems


# ---------------------------------------------------------------- one file
IMAGE_EXT = {".jpg", ".jpeg", ".png", ".webp", ".gif"}
CONTAINERS = ((b"%PDF-", "PDF document"), (b"PK\x03\x04", "zip or Office file"), (b"PK\x05\x06", "zip file"),
              (b"\x1f\x8b\x08", "gzip archive"), (b"7z\xbc\xaf\x27\x1c", "7z archive"), (b"Rar!", "rar archive"))


def scan_content(data, name, rules):
    """(check, line number or None, message) for the bytes of one file, from disk or from history."""
    reader = image_reader(data)
    suffix = PurePosixPath(name).suffix.lower()
    if reader:
        for message in image_problems(reader, data):
            yield "images", None, message
        return
    for signature, kind in CONTAINERS:
        if data.startswith(signature):
            yield "privacy", None, "%s, its content is not read: check it by hand" % kind
            return
    if suffix in IMAGE_EXT:
        yield "privacy", None, "has an image extension but is not a JPEG, PNG, GIF or WebP image"
    utf16 = data[:2] in (b"\xff\xfe", b"\xfe\xff")
    encoding = "utf-16" if utf16 else "utf-8-sig"
    try:
        text, valid = data.decode(encoding), True
    except UnicodeDecodeError:
        text, valid = data.decode(encoding, errors="replace"), False
    if "\x00" in text:
        yield "privacy", None, "binary file, it cannot be scanned"
        return
    if not valid:
        yield "privacy", None, "not valid UTF-8 (or UTF-16 with a byte order mark), convert it so it can be checked"
    for number, line in enumerate(re.split(r"\r\n|\r|\n", text), 1):
        for message in line_messages(line, rules, suffix in CODE_EXT):
            yield "privacy", number, message


# ---------------------------------------------------------------- which files
def git(root, *args, data=None):
    result = subprocess.run(["git", "--no-replace-objects", "-C", str(root), *args], input=data, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (args[0], result.stderr.decode("utf-8", "replace").strip()))
    return result.stdout


def is_link(path):
    if os.path.islink(path):
        return True
    try:  # Windows junctions
        os.readlink(path)
        return True
    except (OSError, ValueError, AttributeError):
        return False


def walk(root):
    for current, folders, names in os.walk(root):
        base = Path(current)
        for folder in list(folders):
            if folder == ".git" or is_link(base / folder):
                folders.remove(folder)
                if folder != ".git":
                    yield (base / folder).relative_to(root).as_posix()
        for name in names:
            if name != ".git":
                yield (base / name).relative_to(root).as_posix()


def list_files(root, config):
    """(files as (relative name, path), problems as (name, message), number ignored, listed by git)."""
    names, from_git = None, False
    if (root / ".git").exists() and shutil.which("git"):
        try:
            listing = git(root, "ls-files", "-co", "--exclude-standard", "-z")
            names, from_git = listing.decode("utf-8", "surrogateescape").split("\0"), True
        except RuntimeError:
            pass
    if names is None:
        names = walk(root)
    files, problems, ignored = [], [], 0
    for name in sorted(set(n for n in names if n)):
        relative = PurePosixPath(name.rstrip("/"))
        rel, path = relative.as_posix(), root / relative
        if any(relative.match(pattern) for pattern in config["ignore"]):
            ignored += 1
        elif any(is_link(root / p) for p in [relative, *relative.parents] if str(p) != "."):
            problems.append((rel, "a link, what it points to is not scanned: replace it with real files"))
        elif path.is_dir():
            problems.append((rel, "a nested repository or submodule, its content is not scanned"))
        elif path.is_file():
            files.append((rel, path))
    return files, problems, ignored, from_git


# ---------------------------------------------------------------- checks
def finding(check, where, message):
    return {"check": check, "where": where, "message": message}


def check_files(root, rules, listing):
    files, problems, ignored, from_git = listing
    limit = rules.config["max_image_mb"]
    for rel, message in problems:
        yield finding("privacy", rel, message)
    for rel, path in files:
        for message in line_messages(rel, rules):
            yield finding("privacy", rel, "in a file name, " + message)
        data = path.read_bytes()
        for check, number, message in scan_content(data, rel, rules.for_file(rel)):
            yield finding(check, "%s:%d" % (rel, number) if number else rel, message)
        if image_reader(data) and len(data) > limit * 1024 * 1024:
            yield finding("images", rel, "larger than %s MB" % limit)
    if not files:
        yield finding("structure", ".", "there is no file to scan")
    if ignored:
        yield finding("note", "config", "%d file(s) skipped because of 'ignore'" % ignored)
    present = {file_key(rel) for rel, _ in files}
    for name in rules.allowed_in:
        if name not in present:
            yield finding("note", "config", "'allowed_in' names a file that is not in the folder now: " + name)


def without_inline_code(line):
    parts = re.split(r"(`+)", line)
    closers = {}
    for index in range(len(parts) - 2, 0, -2):
        closers.setdefault(len(parts[index]), []).append(index)
    out, index = [], 0
    while index < len(parts):
        if index % 2:
            later = closers.get(len(parts[index]), [])
            while later and later[-1] <= index:
                later.pop()
            if later:
                index = later.pop() + 1
                continue
        out.append(parts[index])
        index += 1
    return "".join(out)


def link_problem(root, page, target):
    """None if a relative link works, else a message."""
    target = target[1:-1] if target.startswith("<") else target
    if re.match(r"^(?:[A-Za-z][A-Za-z0-9+.-]+:|#|//)", target):
        return None
    file_part = unquote(target.split("#")[0].split("?")[0])
    if not file_part:
        return None
    base = root if file_part.startswith("/") else page.parent
    try:
        resolved = os.path.normpath(os.path.join(str(base), file_part.lstrip("/")))
        if os.path.relpath(resolved, str(root)).split(os.sep)[0] == "..":
            return "link points outside the folder: " + target
        if os.path.exists(resolved):
            return None
    except (OSError, ValueError):
        pass
    return "broken relative link: " + target[:120]


def unfinished(line, rules):
    """True for a placeholder outside inline code and outside the allowed strings."""
    spans = [(s, e) for s, e in allowed_spans(line, rules) if UNFINISHED_WORD.search(line[s:e])]
    if spans:
        line = replace_spans(line, 0, len(line), Spans(spans))
    return bool(UNFINISHED.search(without_inline_code(line)))


def check_markdown(root, rel, path, rules):
    text = path.read_bytes().decode("utf-8-sig", errors="replace")
    fence = None
    for number, line in enumerate(re.split(r"\r\n|\r|\n", text), 1):
        where = "%s:%d" % (rel, number)
        mark = FENCE.match(line)
        if fence:
            if mark and mark.group(1)[0] == fence[0] and len(mark.group(1)) >= len(fence) and not mark.group(2).strip():
                fence = None
            continue
        if mark and not (mark.group(1)[0] == "`" and "`" in mark.group(2)):
            fence = mark.group(1)
            continue
        visible = without_inline_code(line)
        if unfinished(line, rules):
            yield finding("structure", where, "unfinished placeholder")
        for target in MD_TARGET.findall(visible):
            message = link_problem(root, path, target)
            if message:
                yield finding("structure", where, message)
    if fence:
        yield finding("structure", rel, "a code fence is opened and never closed")


def check_structure(root, rules, listing):
    config, files = rules.config, dict(listing[0])
    skill = files.get("SKILL.md")
    if skill is None:
        if config["require_skill"]:
            yield finding("structure", "SKILL.md", "missing")
    else:
        text = skill.read_bytes().decode("utf-8-sig", errors="replace").replace("\r\n", "\n")
        front = re.match(r"^---\n(.*?)\n---\n", text, re.S)
        if not front:
            yield finding("structure", "SKILL.md:1", "no frontmatter block between --- lines")
        else:
            name = re.search(r"^name:[ \t]*([\"']?)([^\"'\n]+?)\1[ \t]*$", front.group(1), re.M)
            description = re.search(r"^description:[ \t]*(\S.*)$", front.group(1), re.M)
            folder = root.resolve().name
            if not name:
                yield finding("structure", "SKILL.md", "frontmatter has no name")
            elif name.group(2) != folder:
                yield finding("structure", "SKILL.md",
                              "name '%s' differs from the folder '%s'" % (name.group(2), folder))
            if not description:
                yield finding("structure", "SKILL.md", "frontmatter has no one-line description")
    if config["require_readme"] and "README.md" not in files:
        yield finding("structure", "README.md", "missing")
    if config["require_license"] and not {"LICENSE", "LICENSE.md", "LICENSE.txt"} & set(files):
        yield finding("structure", "LICENSE", "missing, nobody may legally reuse the repository without one")
    for rel, path in listing[0]:
        if path.suffix.lower() == ".md":
            yield from check_markdown(root, rel, path, rules.for_file(rel))


def read_input(path, what):
    try:
        return Path(path).read_bytes().decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError("%s file %s is not UTF-8" % (what, path)) from None
    except OSError as error:
        raise ValueError("cannot read %s file %s: %s" % (what, path, error.strerror)) from None


def numbers(text, rules):
    """Numbers in a text, after everything private has been cut out of it."""
    found = set()
    for line in text.splitlines():
        line = nfc(line)
        covered = secret_matches(line, False)[1]
        covered += [(s, e) for s, e, _ in personal_matches(line, rules)]
        covered += [m.span() for pattern, _ in rules.blocked for m in pattern.finditer(fold(line))]
        if covered:
            line = replace_spans(line, 0, len(line), Spans(covered))
        found.update(re.findall(r"(?<![\w.])\d+(?:[.,]\d+)?(?!\w)", line))
    return found


def copy_text(root, rules, listing, inputs):
    """Where a rule may live: SKILL.md, or every text file when the repository is not a skill."""
    if rules.config["require_skill"]:
        skill = root / "SKILL.md"
        return skill.read_bytes().decode("utf-8-sig", errors="replace") if skill.is_file() else ""
    # The markers file and the original must not prove themselves.
    skip = {Path(path).resolve() for path in inputs if path}
    parts = []
    for _, path in listing[0]:
        data = path.read_bytes()
        if path.resolve() in skip or image_reader(data):
            continue
        text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", errors="replace")
        if "\x00" not in text:
            parts.append(text)
    return "\n".join(parts)


def check_rules_kept(root, rules, listing, markers, original):
    """A generalised copy must not lose the rules of the original."""
    text = copy_text(root, rules, listing, (markers, original)) if markers or original else ""
    if markers:
        for number, line in enumerate(read_input(markers, "markers").splitlines(), 1):
            pattern = line.strip()
            if not pattern or pattern.startswith("#"):
                continue
            try:
                found = re.search(pattern, text, re.I)
            except re.error:
                raise ValueError("markers file %s line %d is not a regular expression" % (markers, number)) from None
            if not found:
                yield finding("rules-kept", "%s:%d" % (Path(markers).name, number),
                              "required rule not found: " + pattern)
    if original:
        lost = sorted(numbers(read_input(original, "original"), rules) - numbers(text, rules),
                      key=lambda value: (float(value.replace(",", ".")), value))
        if lost:
            where = "SKILL.md" if rules.config["require_skill"] else "all text files"
            yield finding("note", where, "numbers in the original that the copy does not have: " + ", ".join(lost))


# ---------------------------------------------------------------- history
def git_objects(root, ids):
    """(id, type, content) for each object id."""
    output = git(root, "cat-file", "--batch", data="".join(i + "\n" for i in ids).encode("ascii"))
    position = 0
    while position < len(output):
        end = output.index(b"\n", position)
        header = output[position:end].decode("ascii", "replace").split()
        if len(header) != 3:
            raise RuntimeError("the history is incomplete: an object is missing from this clone")
        size = int(header[2])
        yield header[0], header[1], output[end + 1:end + 1 + size]
        position = end + size + 2


def paths_in_history(root, trees, roots, listed):
    """Every path each blob ever had: equal content is one object, whatever the files are called."""
    paths, seen, todo = {}, set(), [(tree, "") for tree in roots]
    while todo:
        tree, prefix = todo.pop()
        if (tree, prefix) in seen:
            continue
        seen.add((tree, prefix))
        for folder, name, child in trees.get(tree, ()):
            if folder:
                todo.append((child, prefix + name + "/"))
            else:
                paths.setdefault(child, set()).add(prefix + name)
    for entry in git(root, "ls-files", "-s", "-z").decode("utf-8", "replace").split("\0"):
        head, _, path = entry.partition("\t")
        if path:
            paths.setdefault(head.split(" ")[1], set()).add(path)
    for oid, path in listed.items():
        paths.setdefault(oid, {path})
    return paths


def check_history(root, rules):
    """A secret deleted in the last commit is still public in the history."""
    if not shutil.which("git"):
        raise RuntimeError("--history needs git, which is not installed")
    if not (root / ".git").exists():
        raise RuntimeError("--history needs the folder to be the top of its own git repository")
    top = git(root, "rev-parse", "--show-toplevel").decode("utf-8", "replace").strip()
    if not os.path.samefile(top, root):
        raise RuntimeError("--history needs the folder to be the top of its own git repository")
    if git(root, "rev-parse", "--is-shallow-repository").strip() == b"true":
        raise RuntimeError("--history cannot check a shallow clone, fetch the full history first")
    listed = git(root, "rev-list", "--objects", "--all", "--indexed-objects").decode("utf-8", "replace")
    ids = list(dict.fromkeys(line.split(" ")[0] for line in listed.split("\n") if line))
    results = []
    for ref in git(root, "for-each-ref", "--format=%(refname)").decode("utf-8", "replace").split():
        results += [("ref " + ref, message) for message in line_messages(ref, rules)]
    names, blobs, trees, children, roots = {}, [], {}, set(), set()
    for oid, kind, data in git_objects(root, ids):
        short = oid[:8]
        if kind == "tree":
            position, width = 0, len(oid) // 2
            while position < len(data):
                end = data.index(b"\0", position)
                mode, _, name = data[position:end].partition(b" ")
                name = name.decode("utf-8", "replace")
                child = data[end + 1:end + 1 + width].hex()
                if mode not in (b"40000", b"160000"):
                    names.setdefault(child, set()).add(name)
                if mode != b"160000":
                    trees.setdefault(oid, []).append((mode == b"40000", name, child))
                    children.add(child)
                results += [("tree " + short, "in a file name, " + m) for m in line_messages(name, rules)]
                position = end + 1 + width
        elif kind == "blob":
            blobs.append((oid, data))
        else:  # commit or annotated tag: author, committer, tagger and message
            if kind == "commit":
                roots.add(data.split(b"\n", 1)[0].split()[1].decode("ascii", "replace"))
            signature = False
            for line in data.decode("utf-8", "replace").split("\n"):
                if signature and line.startswith(" "):
                    continue
                signature = line.startswith(("gpgsig ", "gpgsig-sha256 "))
                results += [("%s %s" % (kind, short), m) for m in line_messages(line, rules)]
    known = {oid: path for oid, _, path in (line.partition(" ") for line in listed.split("\n")) if path}
    paths = paths_in_history(root, trees, roots | (set(trees) - children), known)
    for oid, data in blobs:
        used = [path for path in sorted(paths.get(oid, {"?"}))
                if not any(PurePosixPath(path).match(pattern) for pattern in rules.config["ignore"])]
        # One path without exceptions is enough to report everything in this content.
        plain = [path for path in used if rules.for_file(path) is rules]
        used = plain[:1] or used
        # A blob with a second, non-code name is read with the stricter rules.
        others = [n for n in sorted(names.get(oid, set()) | paths.get(oid, set()))
                  if PurePosixPath(n).suffix.lower() not in CODE_EXT]
        scan_as = others[0] if others else None
        for path in used:
            for _, number, message in scan_content(data, scan_as or path, rules.for_file(path)):
                where = "file %s %s" % (oid[:8], path)
                results.append(("%s:%d" % (where, number) if number else where, message))
    for where, message in dict.fromkeys(results):
        yield finding("history", where, message)


# ---------------------------------------------------------------- command line
def load_config(path):
    config = dict(DEFAULT_CONFIG)
    if not path:
        return config
    text = read_input(path, "config")
    try:
        data = json.loads(text)
    except ValueError as error:
        raise ValueError("config file %s is not valid JSON: %s" % (path, error)) from None
    if not isinstance(data, dict):
        raise ValueError("config file %s must hold a JSON object { }" % path)
    unknown = sorted(set(data) - set(DEFAULT_CONFIG))
    if unknown:
        raise ValueError("unknown config keys: " + ", ".join(unknown))
    for key, value in data.items():
        default = DEFAULT_CONFIG[key]
        if isinstance(default, list):
            good = isinstance(value, list) and all(isinstance(v, str) and v.strip() for v in value)
            wanted = "a list of non-empty strings"
        elif isinstance(default, dict):
            good = isinstance(value, dict) and all(
                name.strip() and isinstance(texts, list) and all(isinstance(t, str) and t.strip() for t in texts)
                for name, texts in value.items())
            wanted = "an object of file path: list of non-empty strings"
        elif isinstance(default, bool):
            good, wanted = isinstance(value, bool), "true or false"
        elif isinstance(default, str):
            good, wanted = isinstance(value, str), "a string"
        else:
            good = isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0
            wanted = "a number above 0"
        if not good:
            raise ValueError("config key '%s' must be %s" % (key, wanted))
    config.update(data)
    return config


def run_once(args, rules):
    root = Path(args.folder).resolve()
    listing = list_files(root, rules.config)
    findings = list(check_files(root, rules, listing))
    findings += check_structure(root, rules, listing)
    findings += check_rules_kept(root, rules, listing, args.markers, args.original)
    if args.history:
        findings += check_history(root, rules)
    elif listing[3]:
        findings.append(finding("note", "git", "earlier commits were not scanned, add --history before publishing"))
    findings.sort(key=lambda item: ORDER[item["check"]])
    # Redact last, when every secret of the whole run is known.
    return [finding(f["check"], redact(f["where"], rules), redact(f["message"], rules)) for f in findings]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Pre-publish gate for a Claude Code skill.",
        epilog="Exit code 0: clean. 1: findings, do not publish. 2: the check could not run.")
    parser.add_argument("folder", help="the folder you are about to publish")
    parser.add_argument("--config", help="JSON file with names, blocklist and options")
    parser.add_argument("--markers", help="file with one regular expression per line, each must match SKILL.md "
                                          "(any text file when require_skill is false)")
    parser.add_argument("--original", help="the private SKILL.md the copy was made from")
    parser.add_argument("--history", action="store_true", help="also scan every object in the git history")
    parser.add_argument("--runs", type=int, default=2, help="repeat the scan and require the same result (default 2)")
    parser.add_argument("--json", action="store_true", help="machine readable output")
    args = parser.parse_args(argv)
    rules = None
    try:
        rules = Rules(load_config(args.config))
        if not Path(args.folder).is_dir():
            raise ValueError("not a folder: " + args.folder)
        if args.runs < 1:
            raise ValueError("--runs must be at least 1")
        passes = [run_once(args, rules) for _ in range(args.runs)]
    except (OSError, ValueError, RuntimeError) as error:
        print("ERROR: %s" % (redact(str(error), rules) if rules else error), file=sys.stderr)
        return 2
    except Exception as error:  # never let a traceback quote a file
        print("ERROR: internal error (%s), nothing was checked" % type(error).__name__, file=sys.stderr)
        return 2
    stable = all(item == passes[0] for item in passes)
    problems = [f for f in passes[0] if f["check"] != "note"]
    notes = [f for f in passes[0] if f["check"] == "note"]
    clean = stable and not problems
    if args.json:
        print(json.dumps({"clean": clean, "stable": stable, "findings": problems, "notes": notes}, indent=2))
    else:
        for item in problems:
            print("[%s] %s  %s" % (item["check"], item["where"], item["message"]))
        for item in notes:
            print("[note] %s  %s" % (item["where"], item["message"]))
        if not stable:
            print("UNSTABLE: the folder changed between passes")
        print("CLEAN: safe to show to the person who decides" if clean
              else "DO NOT PUBLISH: %d finding(s)" % len(problems))
    return 0 if clean else 1


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
