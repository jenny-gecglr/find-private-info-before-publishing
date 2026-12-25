#!/usr/bin/env python3
"""All names, paths, email addresses and keys below are invented test data.

Plants sample problems in a temporary skill and expects the guard to find it.

Nothing that looks like a secret is stored in this file: the samples are built at run time.
"""
import contextlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import guard  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
PASSED, FAILED = [], []
BASE = None
AT = "@"
KEY = "sk-" + "a1B2" * 8


def expect(label, condition, detail=""):
    (PASSED if condition else FAILED).append(label)
    if not condition:
        print("FAIL: %s %s" % (label, str(detail)[:600]))


def make(files=None, parent=None):
    """A clean demo skill, plus `files` (name: text or bytes)."""
    folder = (parent or BASE / "work") / "demo-skill"
    if folder.exists():
        remove(folder)
    folder.mkdir(parents=True)
    content = {
        "SKILL.md": "---\nname: demo-skill\ndescription: A demo.\n---\n# Demo\nAsk before spending. Limit: 3 tries.\n",
        "README.md": "# demo\n\nSee [the skill](SKILL.md).\n",
        "LICENSE": "MIT License\n",
    }
    content.update(files or {})
    for name, data in content.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
    return folder


def remove(path):
    def writable(function, name, _):
        os.chmod(name, 0o700)
        function(name)
    shutil.rmtree(path, onerror=writable)


def run(folder, *extra, config=None):
    args = [str(folder), "--json", *extra]
    if config is not None:
        path = BASE / "guard.json"
        path.write_text(config if isinstance(config, str) else json.dumps(config), encoding="utf-8")
        args += ["--config", str(path)]
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = guard.main(args)
    report = json.loads(out.getvalue()) if code != 2 else {"findings": [], "notes": []}
    return code, report, out.getvalue() + err.getvalue()


def said(report):
    return " | ".join("%s %s %s" % (f["check"], f["where"], f["message"]) for f in report["findings"])


def found(label, files, needle, **options):
    code, report, raw = run(make(files), **options)
    expect(label, code == 1 and needle in said(report), "exit %d %s" % (code, said(report) or raw))
    return raw


def clean(label, files, **options):
    code, report, raw = run(make(files), **options)
    expect(label, code == 0, "exit %d %s" % (code, said(report) or raw))


def git(folder, *args, env=None):
    command = ["git", "-C", str(folder), "-c", "user.name=t", "-c", "user.email=t" + AT + "example.com",
               "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args]
    subprocess.run(command, check=True, capture_output=True, env=dict(os.environ, **(env or {})))


def repository(files=None, parent=None):
    folder = make(files, parent)
    git(folder, "init", "-q")
    git(folder, "add", "-A")
    git(folder, "commit", "-qm", "one")
    return folder


def png(*chunks, tail=b""):
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    header = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
    pixels = chunk(b"IDAT", zlib.compress(b"\x00\x00"))
    extra = b"".join(chunk(kind, body) for kind, body in chunks)
    return b"\x89PNG\r\n\x1a\n" + header + extra + pixels + chunk(b"IEND", b"") + tail


EXIF_JPEG = b"\xff\xd8\xff\xe1" + struct.pack(">H", 8) + b"Exif\x00\x00" + b"\xff\xd9"
PLAIN_JPEG = b"\xff\xd8\xff\xda" + struct.pack(">H", 2) + b"\x12\x34\xff\x00\xff\xd9"


def test_basics():
    clean("a clean skill is clean", {})
    found("windows user path", {"a.md": "C:" + "\\Users\\" + "somebody\\file.txt"}, "windows user path")
    found("unix home path", {"a.md": "/" + "home/" + "somebody/x"}, "unix home path")
    found("email address", {"a.md": "write to someone" + AT + "company.io"}, "email address")
    found("ip address", {"a.md": "server 10." + "1.2.3"}, "ip address")
    found("personal name", {"a.md": "made for Ada Example"}, "personal name", config={"names": ["Ada Example"]})
    found("forbidden character", {"a.md": "caf\u00e9"}, "forbidden character", config={"forbid_characters": "\u00e9"})
    found("unfinished placeholder", {"a.md": "TO" + "DO: write this"}, "unfinished placeholder")
    found("broken relative link", {"a.md": "[gone](missing.md)"}, "broken relative link")
    found("open code fence", {"a.md": "```\nnever closed"}, "never closed")
    found("name must match the folder", {"SKILL.md": "---\nname: other\ndescription: A demo.\n---\n"}, "differs")
    folder = make()
    (folder / "LICENSE").unlink()
    expect("a missing licence is reported", "LICENSE" in said(run(folder)[1]))
    folder = make({"README.md": "# demo\n"})
    (folder / "SKILL.md").unlink()
    expect("a plain repository can skip SKILL.md", run(folder, config={"require_skill": False})[0] == 0)
    found("image with EXIF", {"p.jpg": EXIF_JPEG}, "EXIF")
    clean("image without metadata", {"p.jpg": PLAIN_JPEG, "p.png": png()})
    found("PNG text chunk", {"p.png": png((b"tEXt", b"a\x00b"))}, "tEXt")
    found("large image", {"p.png": png()}, "larger than", config={"max_image_mb": 0.00001})
    markers = BASE / "markers.txt"
    markers.write_text("# rules that must survive\nask before spending\nfinal approval\n", encoding="utf-8")
    code, report, _ = run(make(), "--markers", str(markers))
    expect("a lost rule is reported", code == 1 and len(report["findings"]) == 1, report)
    original = BASE / "original.md"
    original.write_text("Limit: 3 tries, budget 40, server 10." + "77.3.9", encoding="utf-8")
    code, report, _ = run(make(), "--original", str(original))
    note = report["notes"][0]["message"] if report["notes"] else ""
    expect("a lost number is a note, not a failure", code == 0 and "40" in note and "77" not in note, note)


def test_1_secrets():
    word = "S3cret" + "S3cret"
    token = "9f8a" + "7b6c" + "5d4e" + "3f2a"
    jwt = "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N"
    cases = {
        "unquoted env": "API_KEY=" + token,
        "prefixed name": 'OPENAI_API_KEY="' + token + '"',
        "database password": 'DB_PASSWORD = "' + word + '"',
        "oauth client": 'client_secret="' + token + '"',
        "quoted JSON key": '{"password": "' + word + '"}',
        "plain YAML": "password: " + word,
        "typed Python": 'password: str = "' + word + '"',
        "aws secret": "aws_secret_access_key = " + "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY",
        "bearer": "Authorization: Bearer " + "abc123" * 5,
        "jwt": jwt,
        "stripe": "sk_" + "live_" + "a1B2" * 8,
        "anthropic": "sk-" + "ant-api03-" + "Ab1_" * 12,
        "hugging face": "hf_" + "a1B2" * 9,
        "npm": "npm_" + "a1B2" * 9,
        "aws temporary": "ASIA" + "A1B2" * 4,
        "slack webhook": "https://hooks.slack.com/services/" + "T00000000/B00000000/" + "a1B2" * 6,
        "discord webhook": "https://discord.com/api/webhooks/" + "123456789012345678/" + "a1" * 30,
        "pgp block": "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----",
        "rsa key": "-----BEGIN " + "RSA PRIVATE KEY-----",
        "api key": KEY,
    }
    for name, line in cases.items():
        found("1 secret: " + name, {"a.md": line + "\n"}, "value not shown")
    found("1 secret: in code", {"a.py": 'password = "' + word + '"'}, "hard-coded secret")
    found("1 secret: in a code comment", {"a.py": "# API_KEY=" + token}, "hard-coded secret")
    harmless = ['token = "your-token-here"', 'password="change' + 'me123"', 'api_key = "<paste it here>"',
                'secret = "${APP_SECRET}"', 'token: "xxxxxxxxxxxx"', 'password = "example-password"',
                'api_key_env = "OPENAI_API_KEY"', "max_tokens: 200000000", "token_url: https://example.com/oauth",
                'password = os.environ["APP_PASSWORD"]', "token = response.json", "api_key = settings.api_key",
                "password = get_password()", "password: required."]
    clean("1 placeholders and code are not secrets", {"a.md": "\n".join(harmless) + "\n"})
    clean("1 variables in code are not secrets", {"a.py": "token = next_token_value\npassword = user_input2\n"})


def test_2_report():
    password = "Zq9" + "SecretPw"
    raw = found("2 URL password is found", {"a.md": "redis://:" + password + AT + "cache.internal.lan"},
                "password in a URL")
    expect("2 URL password is never printed", password[:3] not in raw and password[-4:] not in raw, raw)
    raw = found("2 key is found", {"a.py": "k = '%s'" % KEY}, "api key")
    expect("2 no character of a key is printed", "sk-" not in raw and "a1B2" not in raw and "****" not in raw, raw)
    blocked = {"blocklist": ["Initech"]}
    files = {"Initech-notes.md": "worked at Initech, bob" + AT + "initech.com\n[x](initech.md)\n"}
    raw = found("2 blocklisted word is found", files, "blocklisted term #1", config=blocked)
    expect("2 blocklisted word is in no where or message", "initech" not in raw.lower() and "Init" not in raw, raw)
    raw = found("2 key in a file name", {KEY + ".md": "x"}, "file name")
    expect("2 a file name never leaks a key", "a1B2" not in raw, raw)
    markers = BASE / "markers.txt"
    markers.write_text("Initech rule\n", encoding="utf-8")
    expect("2 marker text is redacted", "Initech" not in run(make(), "--markers", str(markers), config=blocked)[2])
    expect("2 error messages are redacted", "Initech" not in run(BASE / "Initech", config=blocked)[2])


def test_3_allowed():
    config = {"names": ["your-handle"], "allowed": ["github.com/your-handle"]}
    clean("3 the allowed address passes", {"a.md": "https://github.com/your-handle/x"}, config=config)
    found("3 the handle outside it is found", {"a.md": "by your-handle, see github.com/your-handle"},
          "personal name", config=config)
    found("3 a short allowed string hides nothing", {"a.md": "real.person" + AT + "corp.io"}, "email address",
          config={"allowed": ["corp.io"]})
    path = "C:" + "\\Users\\" + "alex"
    clean("3 doubled backslashes match", {"a.json": json.dumps(path)}, config={"allowed": [path]})


def test_3_one_file():
    mail = "real.person" + AT + "corp.io"
    config = {"allowed_in": {"docs/a.md": [mail]}}
    clean("3 allowed_in passes in its file", {"docs/a.md": mail}, config=config)
    clean("3 allowed_in accepts other spellings of the path", {"docs/a.md": mail},
          config={"allowed_in": {".\\docs\\a.md": [mail]}})
    code, report, _ = run(make({"docs/a.md": mail, "b.md": mail, "docs/docs/a.md": mail}), config=config)
    expect("3 allowed_in opens no other file", code == 1 and len(report["findings"]) == 2 and "docs/a.md:1 email address" in
           said(report).replace("docs/docs/", "docs/"), said(report))
    found("3 allowed_in skips only that string", {"docs/a.md": mail + " other" + AT + "corp.io"}, "other" + AT, config=config)
    code, report, _ = run(make(), config=config)
    expect("3 allowed_in for a missing file is a note", code == 0 and "docs/a.md" in str(report["notes"]), report)
    note = "TO" + "DO: keep this example"
    clean("3 an allowed placeholder passes in its file", {"a.md": note}, config={"allowed_in": {"a.md": [note]}})
    clean("3 an allowed placeholder may stand in a list", {"a.md": "  - " + note}, config={"allowed": [note]})
    code_note = "TO" + "DO: run `x` first"
    clean("3 an allowed placeholder may hold code", {"a.md": code_note}, config={"allowed": [code_note]})
    found("3 another placeholder is still found", {"a.md": note + "\n" + "FIX" + "ME: x"}, "a.md:2 unfinished",
          config={"allowed_in": {"a.md": [note]}})
    if shutil.which("git"):
        folder = repository({"a.md": mail, "b.md": mail + "\nmore\n"}, BASE / "h4")
        text = said(run(folder, "--history", config={"allowed_in": {"a.md": [mail]}})[1])
        expect("3 allowed_in works in the history", "b.md:1 email" in text and "a.md:1" not in text, text)
        folder = repository({"a.md": mail, "sub/b.md": mail}, BASE / "h5")
        (folder / "sub" / "b.md").unlink()
        git(folder, "commit", "-qam", "remove")
        text = said(run(folder, "--history", config={"allowed_in": {"a.md": [mail]}})[1])
        expect("3 the same content under another name is still found", "sub/b.md:1 email" in text, text)
        text = said(run(folder, "--history", config={"ignore": ["a.md"]})[1])
        expect("3 ignore hides no other name of the same content", "sub/b.md:1 email" in text, text)
        folder = repository(parent=BASE / "h7")
        for text in ("pass" + "word: " + "S3cret" * 2, "changed"):
            for name in ("a.py", "n.txt"):
                (folder / name).write_text(text, encoding="utf-8")
            if text != "changed":
                git(folder, "add", "-A")
        text = said(run(folder, "--history")[1])
        expect("3 staged content is read with the stricter rules", "hard-coded secret" in text, text)
        folder = repository({"b.md": mail}, BASE / "h6")
        git(folder, "mv", "b.md", "a.md")
        git(folder, "commit", "-qm", "rename")
        text = said(run(folder, "--history", config={"allowed_in": {"a.md": [mail]}})[1])
        expect("3 the name before a rename is still checked", "b.md:1 email" in text, text)
        both = {"allowed_in": {"a.md": [mail], "b.md": [mail]}}
        expect("3 an exception for both names passes", run(folder, "--history", config=both)[0] == 0)


def test_3_not_a_skill():
    folder = make({"README.md": "# demo\n", "docs/guide.md": "Final approval by a person. Budget 40.\n"})
    (folder / "SKILL.md").unlink()
    guide = {"require_skill": False}
    markers = folder / "markers.txt"
    markers.write_text("final approval\nnever skipped\n", encoding="utf-8")
    code, report, _ = run(folder, "--markers", str(markers), config=guide)
    expect("3 markers are looked up in every text file, not in the markers file itself",
           code == 1 and len(report["findings"]) == 1 and "never skipped" in said(report), said(report))
    markers.unlink()
    original = BASE / "original.md"
    original.write_text("Budget 40, limit 75", encoding="utf-8")
    notes = str(run(folder, "--original", str(original), config=guide)[1]["notes"])
    expect("3 numbers are looked up in every text file", "75" in notes and "40" not in notes, notes)
    (folder / "LICENSE").unlink()
    expect("3 a profile README needs no licence", run(folder, config=dict(guide, require_license=False))[0] == 0)


def test_4_history():
    expect("4 --history without a repository is exit 2", run(make(), "--history")[0] == 2)
    if not shutil.which("git"):
        print("SKIPPED: git is not installed, the history tests did not run")
        return
    outer = BASE / "outer"
    repository(parent=outer)
    inner = make(parent=outer / "demo-skill" / "sub")
    expect("4 --history from a subfolder is exit 2", run(inner, "--history")[0] == 2)
    files = {"old.py": "k = '%s'\n" % KEY, "p.jpg": EXIF_JPEG, "u.txt": KEY.encode("utf-16"),
             "Initech.md": "x\n"}
    folder = repository(files, BASE / "h1")
    for name in files:
        (folder / name).unlink()
    git(folder, "commit", "-qam", "remove")
    expect("4 the working tree looks clean", run(folder)[0] == 0, run(folder)[2])
    code, report, raw = run(folder, "--history", config={"blocklist": ["Initech"]})
    text = said(report)
    expect("4 a deleted key is still in the history", code == 1 and "old.py:1 api key" in text, text)
    expect("4 a deleted UTF-16 file is read", "u.txt:1 api key" in text, text)
    expect("4 a deleted image keeps its EXIF", "p.jpg carries EXIF" in text, text)
    expect("4 a deleted file name is checked", "in a file name, blocklisted term" in text and "Initech" not in raw, text)
    mail = "real.person" + AT + "corp.io"
    folder = repository(parent=BASE / "h2")
    git(folder, "commit", "-q", "--allow-empty", "-m", "two", env={"GIT_COMMITTER_EMAIL": mail})
    expect("4 the committer is checked", mail in said(run(folder, "--history")[1]))
    folder = repository(parent=BASE / "h3")
    git(folder, "tag", "-a", "v1", "-m", "key " + KEY)
    expect("4 a tag message is checked", "tag " in said(run(folder, "--history")[1]))


def test_5_every_file():
    hidden = {"node_modules/x/k.js": KEY, ".venv/k": KEY, "__pycache__/a.pyc": KEY}
    code, report, _ = run(make(hidden))
    expect("5 dependency and cache folders are read", code == 1 and len(report["findings"]) == 3, said(report))
    found("5 text in a .png is read", {"notes.png": KEY}, "notes.png:1 api key")
    found("5 PDF is reported", {"r.pdf": b"%PDF-1.7\nstream\n"}, "PDF document")
    found("5 zip is reported", {"a.docx": b"PK\x03\x04rest"}, "zip or Office")
    found("5 binary is reported", {"a.bin": b"\x00\x01\x02"}, "binary")
    found("5 data after a JPEG", {"a.jpg": PLAIN_JPEG + KEY.encode()}, "after the end")
    found("5 data after a PNG", {"a.png": png(tail=b"hidden")}, "after the end")
    found("5 an image is known by its content", {"photo.dat": EXIF_JPEG}, "EXIF")
    found("5 cut off image", {"a.jpg": b"\xff\xd8\xff\xe1\x00"}, "cut off")
    if shutil.which("git"):
        folder = repository(parent=BASE / "g5")
        (folder / ".gitignore").write_text("local/\n", encoding="utf-8")
        (folder / "local").mkdir()
        (folder / "local" / "k").write_text(KEY, encoding="utf-8")
        expect("5 in a repository ignored files are left out", run(folder)[0] == 0, run(folder)[2])
        (folder / "new.md").write_text(KEY, encoding="utf-8")
        expect("5 untracked files are read", "new.md" in said(run(folder)[1]))


def test_6_words():
    found("6 underscore separates words", {"a.md": "file_Initech_v2"}, "blocklisted",
          config={"blocklist": ["Initech"]})
    found("6 decomposed letters match", {"a.md": "Zoe\u0308"}, "personal name", config={"names": ["Zo\u00eb"]})
    found("6 dotted capital I matches", {"a.md": "\u0130ND\u0130GO"}, "personal name", config={"names": ["indigo"]})
    found("6 a file that is not UTF-8 is a finding", {"a.md": "Caf\u00e9 men\u00fc".encode("cp1254")}, "not valid UTF-8")


def test_7_paths():
    user = "Users/" + "alexsmith"
    cases = {
        "git bash": "/c/" + user + "/x", "wsl": "/mnt/c/" + user, "folder slug": "projects/C--" + "Users-alexsmith-x",
        "file URL": "file:///C%3A/" + user, "drive D": "D:\\" + "Clients\\Acme\\brief.docx",
        "space in name": "C:\\" + "Users\\Alex Smith\\Desktop", "JSON": '"C:' + "\\\\Users\\\\" + 'alexsmith"',
        "encoded mail": "jane%40" + "corp.io",
    }
    for name, line in cases.items():
        found("7 " + name, {"a.md": line + "\n"}, "email" if "mail" in name else "a.md:1")


def test_8_false_alarms():
    lines = [
        "icon" + AT + "2x.png and logo" + AT + "3x.png", "ping 8.8.8.8 and 1.1.1.1", "router 192.168.1.1 on 10.0.0.0/8",
        "Version 1.2.3.4 and Chrome/120.0.0.0", 'fetch("/home/index") and /home/settings page', "/home/runner/work",
        "C:\\Users\\Public\\x and C:\\Users\\<you>\\x and /home/$USER/z", 'token="your-token-here"',
        "This skill scans for TODO and FIXME comments.", "Format: XXX-XXX",
        "[a](/docs/a.md) [b](my%20file.md) [c](file.md?raw=true) [d](<my file.md>)",
        "~~~\n[x](nope.md)\n~~~", "````md\n```python\nx\n```\n````", "Write ```` ``` ```` to open a fence.",
        "`[x](nope.md)`",
        "bot" + AT + "users.noreply.github.com or x" + AT + "mail.example.com at 127.0.0.1",
        "Co-Authored-By: A Bot <noreply" + AT + "vendor.io>", "git clone git" + AT + "github.com:owner/repo",
    ]
    extra = {"docs/a.md": "x", "my file.md": "x", "file.md": "x"}
    for number, line in enumerate(lines, 1):
        clean("8 false alarm %d" % number, dict(extra, **{"a.md": line + "\n"}))


def test_9_long_lines():
    size = 200000
    lines = ["a" * size, "a." * (size // 2), "a@" * (size // 2), "-eyJ" * (size // 4), "](a" * (size // 3),
             "a=" * (size // 2), "password=" * (size // 9), "://a:" * (size // 5), "`a``" * (size // 4)]
    for number, line in enumerate(lines, 1):
        folder = make({"a.md": line + "\n"})
        start = time.time()
        run(folder, "--runs", "1")
        seconds = time.time() - start
        expect("9 long line %d finishes in seconds" % number, seconds < 20, "%.1f s" % seconds)


def test_10_instructions():
    readme, skill = REPO / "README.md", REPO / "SKILL.md"
    if not readme.is_file() or not skill.is_file():
        print("SKIPPED: README.md or SKILL.md is not next to scripts/")
        return
    readme, skill = readme.read_text(encoding="utf-8"), skill.read_text(encoding="utf-8")
    expect("10 clone address", "git clone https://github.com/jenny-gecglr/find-private-info-before-publishing" in readme)
    commands = [line for line in skill.split("\n") if "guard.py" in line]
    expect("10 SKILL.md uses the installed path",
           commands and all("~/.claude/skills/find-private-info-before-publishing/scripts/guard.py" in c for c in commands), commands)
    expect("10 no optional-flag brackets in commands", not any(re.search(r"\[--", c) for c in commands))
    block = readme.split("```mermaid")[1].split("```")[0]
    expect("12 the script decision is not drawn as a human gate",
           re.search(r"class [A-Z,]*\bC\b[A-Z,]* cTool", block) and not re.search(r"class [A-Z,]*\bC\b[A-Z,]* cGate", block))
    for key in guard.DEFAULT_CONFIG:
        expect("12 options table lists " + key, "| `%s` |" % key in readme)


def test_11_config():
    bad = {"unknown key": {"nmaes": []}, "null": {"names": None}, "string for a list": {"names": "Ada"},
           "list for allowed_in": {"allowed_in": ["a"]}, "string in allowed_in": {"allowed_in": {"a.md": "x"}},
           "string for a number": {"max_image_mb": "2"}, "empty word": {"blocklist": [""]}, "list as root": "[]",
           "broken JSON": "{", "string for a switch": {"require_skill": "no"}}
    for name, config in bad.items():
        code, _, raw = run(make(), config=config)
        expect("11 %s is exit 2 with a message" % name, code == 2 and raw.startswith("ERROR:"), raw)
    clean("11 a quoted name is valid", {"SKILL.md": '---\nname: "demo-skill"\ndescription: A demo.\n---\n'})
    original = BASE / "latin.md"
    original.write_bytes("\u015f".encode("cp1254"))
    code, _, raw = run(make(), "--original", str(original))
    expect("11 a decode error names the file", code == 2 and "latin.md" in raw, raw)
    expect("11 a missing folder is exit 2", run(BASE / "nowhere")[0] == 2)


def main():
    global BASE
    BASE = Path(tempfile.mkdtemp(prefix="guard_selftest_"))
    try:
        for test in (test_basics, test_1_secrets, test_2_report, test_3_allowed, test_3_one_file,
                     test_3_not_a_skill, test_4_history, test_5_every_file,
                     test_6_words, test_7_paths, test_8_false_alarms, test_9_long_lines, test_10_instructions,
                     test_11_config):
            test()
    finally:
        remove(BASE)
    print("SELFTEST %s %d/%d" % ("OK" if not FAILED else "FAILED", len(PASSED), len(PASSED) + len(FAILED)))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
