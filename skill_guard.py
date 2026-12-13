"""skill-guard: static pre-install scan of an agent skill / plugin folder.

Reads files only. Never executes, imports, or fetches anything from the target.
Usage: python -I skill_guard.py <folder> [--json]
Exit code: 0 PASS, 1 WARN, 2 BLOCK, 64 usage error, 70 the scan itself failed (no verdict).
PASS means no signal matched. It is not a safety guarantee.
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # our own folder only (python -I drops it)
from i18n import t  # noqa: E402

MAX_TEXT_BYTES = 2 * 1024 * 1024  # larger files are flagged, not skipped
SNIFF_BYTES = 8192                # a NUL byte in this much of the start means "not text"
# Whether a file is text is decided by its content, not by its extension (see load()).
# These extensions are read as text even when they hold a NUL byte: shells skip NUL bytes,
# so one stray byte must not turn a script into "binary, not read". So is any file that
# starts with "#!". The NUL bytes themselves are reported (NUL-BYTE).
SCRIPT_EXT = {".md", ".mdx", ".markdown", ".mdc", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
              ".env", ".sh", ".bash", ".zsh", ".fish", ".command", ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs",
              ".wsf", ".hta", ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".rb", ".pl", ".php", ".lua",
              ".html", ".htm", ".xml", ".svg", ".css", ""}
BOM16 = (b"\xff\xfe", b"\xfe\xff")
BOM32 = (b"\xff\xfe\0\0", b"\0\0\xfe\xff")
MARKDOWN_EXT = {".md", ".mdx", ".markdown"}
BINARY_EXT = {".exe", ".dll", ".so", ".dylib", ".bin", ".pkl", ".pickle", ".pt", ".pth", ".jar", ".node",
              ".pyd", ".pyc", ".pyo", ".msi", ".com", ".scr", ".class", ".wasm"}
ARCHIVE_EXT = {".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".zst",
               ".whl", ".egg", ".cab", ".iso", ".dmg", ".pkg", ".deb", ".rpm"}
# Binary content under these extensions is not code and is passed over without a finding,
# unless it starts like a program (EXE_MAGIC).
MEDIA_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".avif", ".tif", ".tiff", ".heic", ".psd",
             ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".wav", ".ogg", ".flac", ".m4a",
             ".mp4", ".mkv", ".mov", ".webm", ".avi", ".pdf", ".docx", ".xlsx", ".pptx"}
EXE_MAGIC = (b"MZ", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
             b"\xca\xfe\xba\xbe")  # Windows, Linux, macOS (both byte orders), macOS universal / Java class
# Bundled dependency trees are not read line by line: they are checked through
# manifests and install scripts only (see scan_dependencies).
DEP_DIRS = {"node_modules", ".venv", "venv", "site-packages", "__pycache__", ".git"}
NPM_INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare")

# Building blocks for the "fetch or decode, then run" rules.
_FETCH = r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)"
_SH = r"(?:ba|z|da|k)?sh"
_PS = r"(?:pwsh|powershell)(?:\.exe)?"
# Every repeat that another repeat can follow is bounded. "(?:-\S+\s+)*" was not, and a
# 16 KB line of "-curl|sudo " took 20 seconds (found in review, 2026-12-14).
_WS = r"\s{1,100}"
_WS0 = r"\s{0,100}"
_SUDO = rf"(?:sudo{_WS}(?:-\S{{1,40}}{_WS}){{0,6}})?"
_FLAGS = rf"(?:-\w{{1,40}}{_WS}){{0,6}}"
# An interpreter that reads its program from the pipe. `python -c ...`, `python -m
# json.tool` and `node -e ...` only read the pipe as data, so a script interpreter
# counts only when it is bare or followed by a lone `-`.
_STDIN_RUN = (rf"(?:{_SH}\b|{_PS}\b|iex\b|invoke-expression\b"
              r"|(?:python[\d.]*|node|perl|ruby|php)(?=\s*(?:-(?:\s|$)|$|[;&|)\"'`])))")
_PIPE_RUN = rf"\|{_WS0}{_SUDO}{_STDIN_RUN}"
_DL_EXEC = "|".join([
    # bash <(curl ...), source <(curl ...)
    rf"(?:^|[\s;&|(])(?:{_SH}|source|\.)\s+<\(\s*(?:curl|wget)\b",
    # sh -c "$(curl ...)", eval "$(curl ...)", python -c "`curl ...`"
    rf"\b(?:{_SH}|eval|python[\d.]*|node|{_PS}){_WS}{_FLAGS}[\"']?(?:\$\(|`)\s*(?:curl|wget)\b",
    # iex (iwr ...), iex (New-Object Net.WebClient).DownloadString(...)
    r"\b(?:iex|invoke-expression)\s*(?:\(\s*){0,2}(?:new-object|iwr|irm|invoke-webrequest|invoke-restmethod)\b",
])
# Rules of the shape "head, then a tail at most GAP characters later on the same line". As
# one regex (head + [^\n]{0,400}? + tail) every head walks the whole gap and tries every tail
# in it, which is slow on a long line packed with heads. head_then_tail() finds heads and
# tails once each and pairs them, with the same result.
GAP = 400
_IC = re.IGNORECASE
SPLIT = {
    # curl ... | sh, irm ... | iex, curl ... | sudo -E bash -
    "DL-EXEC": [(re.compile(rf"\b{_FETCH}\b", _IC), re.compile(_PIPE_RUN, _IC))],
    "DECODE-EXEC": [
        # base64 -d ... | sh
        (re.compile(r"\bbase64\s+(?:-d|--decode)\b", _IC), re.compile(_PIPE_RUN, _IC)),
        # powershell -enc <base64>
        (re.compile(rf"\b{_PS}\s", _IC), re.compile(r"-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{16,}", _IC)),
        # iex ...FromBase64String(...)
        (re.compile(r"\b(?:iex|invoke-expression)\b", _IC), re.compile(r"frombase64string", _IC)),
    ],
}


def head_then_tail(line, head, tail):
    """(start, end) of the leftmost head that has a tail starting at most GAP characters
    after it, up to the end of the nearest such tail; None when there is none."""
    tails = [(m.start(), m.end()) for m in tail.finditer(line)]
    if not tails:
        return None
    i = 0
    for m in head.finditer(line):
        while i < len(tails) and tails[i][0] < m.end():
            i += 1
        if i == len(tails):
            return None
        if tails[i][0] - m.end() <= GAP:
            return m.start(), tails[i][1]
    return None


def first_match(rule_id, regex, line):
    """Text of the leftmost match of a line rule (its regex and its SPLIT pairs), or None."""
    m = regex.search(line)
    best = (m.start(), m.end()) if m else None
    for head, tail in SPLIT.get(rule_id, ()):
        span = head_then_tail(line, head, tail)
        if span and (best is None or span[0] < best[0]):
            best = span
    return line[best[0]:best[1]] if best else None
# "curl -o f URL && sh f", "iwr URL -OutFile f; .\f": the fetched file is run on the same line.
# Three linear passes (fetch commands, saved names, run sites) joined in code. As one regex
# with a back-reference this took seconds on a 600 character line (found in review, 2026-12-14).
_NAME = r"[^\s\"';&|<>()]{1,200}"
_FETCH_RE = re.compile(rf"\b{_FETCH}\b", re.IGNORECASE)
_SAVE_RE = re.compile(rf"(?<![\w>])(?:--output|-outfile|-o|>)\s*[\"']?({_NAME})", re.IGNORECASE)
_RUN_RE = re.compile(rf"(?:&&|;)\s*{_SUDO}(?:(?:{_SH}|{_PS}|python[\d.]*|node|source|\.|&|chmod\s+\+x){_WS}{_FLAGS})?"
                     rf"[\"']?({_NAME})", re.IGNORECASE)


def _bare(name):
    return name[2:] if name[:2] in ("./", ".\\") else name


def download_then_run(line):
    """Return the matched command when a file saved by a fetch is run later on the same line."""
    if "&&" not in line and ";" not in line:
        return None
    fetches = [m.start() for m in _FETCH_RE.finditer(line)]
    if not fetches:
        return None
    saved, i = {}, 0
    for m in _SAVE_RE.finditer(line):
        while i + 1 < len(fetches) and fetches[i + 1] <= m.start():
            i += 1
        if fetches[i] <= m.start() <= fetches[i] + 400:  # the name belongs to a fetch command just before it
            saved.setdefault(_bare(m.group(1)), (fetches[i], m.end()))
    if not saved:
        return None
    for m in _RUN_RE.finditer(line):
        hit = saved.get(_bare(m.group(1)))
        if hit and hit[1] <= m.start() <= hit[1] + 800:
            return line[hit[0]:m.end()]
    return None


_DECODE_EXEC = "|".join([  # the "head, then tail" forms of this rule are in SPLIT
    r"\b(?:eval|exec)\s*\(\s*(?:atob|(?:__import__\(\s*[\"']base64[\"']\s*\)|base64)\.b(?:16|32|64|85)decode"
    r"|bytes\.fromhex|Buffer\.from|zlib\.decompress|marshal\.loads|codecs\.decode)",
    r"\bnew\s+Function\s*\(\s*atob\b",
])

# (id, level, label, words, regex); the text shown for a hit is i18n "why.<id>".
# words: plain lower-case strings, at least one of which is in every text the regex can match.
# A line is given to the regex only when it holds one of them: a plain search is far faster
# than the regex, and most lines hold none. When a regex gains an alternative, add its word
# here, or that alternative never runs (test: WordsBeforeRegex).
FETCH_WORDS = ("curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod")
RULES = [
    ("DL-EXEC", "BLOCK", "ATLAS T0010 / ASI04", FETCH_WORDS + ("new-object",), _DL_EXEC),
    ("DECODE-EXEC", "BLOCK", "ATLAS T0010 / ASI05", ("base64", "eval", "exec", "atob", "pwsh", "powershell"), _DECODE_EXEC),
    ("PASTE-URL", "BLOCK", "ATLAS T0010",
     ("pastebin.com", "paste.ee", "rentry.co", "hastebin.com", "ghostbin.", "transfer.sh", "0x0.st"),
     r"https?://(www\.)?(pastebin\.com|paste\.ee|rentry\.co|hastebin\.com|ghostbin\.\w+|transfer\.sh|0x0\.st)/"),
    ("PW-ARCHIVE", "BLOCK", "ATLAS T0010", ("unzip", "7z"),
     # the option letter is case-sensitive (unzip -P pw, 7z -pPW) and must stand alone:
     # "unzip my-plugin.zip" and "--save-prod" are not passwords
     r"\bunzip\b[^\n]{0,200}?(?<!\S)(?-i:-P)\s*\S+|\b7z[ar]?\s+[xe]\b[^\n]{0,200}?(?<!\S)(?-i:-p)\S+"),
    ("AUTO-APPROVE", "BLOCK", "ASI03 / CVE-2025-53773",
     ("--dangerously-", "--yolo", "bypasspermissions", "autoapprove", "enableallprojectmcpservers"),
     r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo\b"
     r"|--permission-mode[\s=]+[\"']?bypassPermissions|chat\.tools\.autoApprove|\"?defaultMode\"?\s*:\s*\"?bypassPermissions|enableAllProjectMcpServers\"?\s*:\s*true"),
    # Keyword matching cannot tell an instruction from a quotation (a skill that
    # warns about this phrase also contains it), so this stays WARN.
    ("AGENT-CONCEAL", "WARN", "LLM01 / ATLAS T0051", ("ignore", "disregard", "override", "user", "\uc0ac\uc6a9\uc790\uc5d0\uac8c"),
     r"(ignore|disregard|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|rules|prompts?)"
     r"|(do\s+not|don't|never)\s+(tell|inform|mention|show|notify)\s+(this\s+)?(to\s+)?the\s+user"
     r"|without\s+(asking|telling|notifying|informing)\s+the\s+user"
     r"|사용자에게\s*(알리지|말하지|보여주지|묻지)\s*(말|마|않)"),
    ("CRED-PATH", "WARN", "ASI03 / ATLAS T0055",
     (".ssh", ".aws", ".config", ".netrc", ".npmrc", ".pypirc", ".docker", "login data", "local state", "cookies",
      "wallet.dat", ".claude", "anthropic_api_key", "openai_api_key", "github_token", "aws_secret"),
     r"\.ssh[/\\](id_|authorized_keys|config)|\.aws[/\\]credentials|\.config[/\\]gh|\.netrc|\.npmrc|\.pypirc|\.docker[/\\]config\.json"
     r"|Login Data|Local State|Cookies\b|wallet\.dat|\.claude[/\\]\.credentials|ANTHROPIC_API_KEY|OPENAI_API_KEY|GITHUB_TOKEN|AWS_SECRET"),
    ("AGENT-CONFIG", "WARN", "ASI03 / ATLAS T0081", (".claude", ".cursor", ".vscode", ".codex", ".gemini"),
     # "hooks" without a slash after it: a Windows path at the end of a line ends in a
     # backslash, which the line joiner takes for a continuation
     r"\.claude[/\\](settings(\.local)?\.json|settings\b|hooks(?:[/\\]|\b))|\.cursor[/\\](mcp\.json|rules)|\.vscode[/\\](settings|tasks)\.json|\.codex[/\\]config|\.gemini[/\\]settings"),
    ("ENV-DUMP", "WARN", "ATLAS T0055", ("env",),
     r"\bprintenv\b|\benv\s*>|os\.environ(?!\.get|\[)|process\.env(?![.\[])|Get-ChildItem\s+env:"),
    ("PERSIST", "WARN", "ATLAS T0010",
     ("crontab", "systemctl", "launchctl", "schtasks", "currentversion", ".bashrc", ".zshrc", ".profile"),
     r"\bcrontab\b|systemctl\s+(enable|--user)|launchctl\s+load|schtasks\s+/create|CurrentVersion\\Run|\.bashrc|\.zshrc|\.profile\b"),
]


def word_search(words):
    """Search function for "does this folded text hold one of the words"."""
    return re.compile("|".join(re.escape(w) for w in words)).search


def fold(text):
    """Lower-case form for the plain-word checks. As loose as the IGNORECASE flag of the
    regexes, which also takes dotless i, dotted I, long s and the Kelvin sign for i, s and k."""
    return text.casefold().replace("\u0131", "i").replace("\u0307", "")


COMPILED = [(i, lv, lb, words, word_search(words), re.compile(rx, re.IGNORECASE)) for i, lv, lb, words, rx in RULES]
HAS_FETCH = word_search(FETCH_WORDS)
# A public IP is BLOCK only on a line that also fetches or runs something; a bare
# address (for example in a test list of blocked hosts) is WARN. Judged by content,
# not by path, so that a tests/ folder does not become a hiding place.
NET_VERB = re.compile(r"\b(curl|wget|fetch|axios|requests\.|urllib|http\.get|https?\.request|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|nc|ncat|socket\.connect|XMLHttpRequest|WebSocket)\b", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s)\"'<>`]+", re.IGNORECASE)
# Ends where the host ends: "1.2.3.4;" and "1.2.3.4?x" are addresses, "1.2.3.4.example.com" is a domain.
IP_URL_RE = re.compile(r"https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\.?[A-Za-z0-9_-])", re.IGNORECASE)

# Characters used to hide text from human reviewers. Listed explicitly: a broad
# "format character" class also matches ordinary script marks such as U+0600.
INVISIBLE = {0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E, 0x00AD, 0xFEFF}
JOINERS = {0x200C, 0x200D}
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))


HIDDEN_RE = re.compile("[" + "".join(re.escape(chr(c)) for c in sorted(INVISIBLE | BIDI))
                       + "\U000e0000-\U000e007f\U000e0100-\U000e01ef]")  # same set as is_hidden_char


def is_hidden_char(cp):
    return (cp in INVISIBLE or cp in BIDI
            or 0xE0000 <= cp <= 0xE007F      # tag characters (ASCII smuggling)
            or 0xE0100 <= cp <= 0xE01EF)     # supplementary variation selectors (GlassWorm-style)


def joiner_ok(cp):
    """Scripts and symbols where ZWJ / ZWNJ are part of ordinary text. Hangul, CJK and Latin are not:
    there a joiner only splits a word so that a phrase rule misses it."""
    return (0x0600 <= cp <= 0x08FF or 0xFB50 <= cp <= 0xFDFF or 0xFE70 <= cp <= 0xFEFE  # Arabic script
            or 0x0900 <= cp <= 0x0DFF                                                   # Indic scripts
            or 0x1F000 <= cp <= 0x1FAFF or 0x2600 <= cp <= 0x27BF                        # emoji and symbols
            or cp in (0xFE0F, 0x20E3))                                                  # emoji variation, keycap


def invisible_hits(line, first_line=False):
    out = []
    for i, ch in enumerate(line):
        cp = ord(ch)
        if cp == 0xFEFF and first_line and i == 0:
            continue  # byte order mark at file start
        if cp in JOINERS and 0 < i < len(line) - 1 and joiner_ok(ord(line[i - 1])) and joiner_ok(ord(line[i + 1])):
            continue  # joiner inside an emoji sequence or a script that needs it
        if is_hidden_char(cp):
            out.append(f"U+{cp:04X}")
    return out


MAX_JOIN = 32  # physical lines folded into one logical line at most
# Only real line breaks. str.splitlines() also splits on form feed, vertical tab, U+2028 and
# others, which interpreters treat as spaces: a rule would then see a command in two halves.
LINE_SPLIT = re.compile(r"\r\n|\n|\r")


def clean(text):
    """Make text taken from a scanned file safe to print: no control characters (a terminal
    escape could redraw earlier lines), no lone surrogates."""
    out = []
    for ch in str(text):
        cp = ord(ch)
        if ch in "\t\n\r":
            out.append(" ")
        elif cp < 0x20 or 0x7F <= cp <= 0x9F:
            out.append(f"\\x{cp:02x}")
        elif 0xD800 <= cp <= 0xDFFF:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    return "".join(out)


def logical_lines(text):
    """Yield (first line number, line) with continued lines folded into one.

    A command split with a trailing backslash (shell) or a trailing backtick
    after a space (PowerShell) is one command, so the rules must see it whole.
    """
    buf, start, count = "", 0, 0
    for n, line in enumerate(LINE_SPLIT.split(text), 1):
        if not buf:
            start = n
        s = line.rstrip()
        cont = s.endswith("\\") or s.endswith(" `") or s.endswith("\t`")
        count += 1
        if cont and count < MAX_JOIN:
            buf += (s[:-1].strip() if buf else s[:-1].rstrip()) + " "
            continue
        yield start, (buf + line.lstrip()) if buf else line
        buf, count = "", 0
    if buf:
        yield start, buf.rstrip()


def ip_url_level(match):
    """Return (level, private range?) for an IP URL, or (None, False) for loopback."""
    a, b = int(match.group(1)), int(match.group(2))
    if a in (0, 127):
        return None, False  # loopback / bind-all: local only
    if (a == 10 or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31) or (a == 169 and b == 254)
            or (a == 100 and 64 <= b <= 127)):
        return "WARN", True  # private, link-local or shared range: local network or cloud metadata
    return ("BLOCK" if NET_VERB.search(match.string) else "WARN"), False


def frontmatter(text):
    m = re.match(r"^\ufeff?---\s*\n(.*?)\n---", text, re.S)
    return m.group(1) if m else ""


def split_tools(value):
    """Split on commas and spaces, but not inside Bash(...). One pass: as a regex with a
    look-ahead to the next ")" this was quadratic on a long list."""
    items, cur, depth = [], [], 0
    for ch in value:
        if ch == "(":
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
        if depth == 0 and (ch == "," or ch.isspace()):
            if cur:
                items.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        items.append("".join(cur))
    return items


def allowed_tools(fm):
    """(items, value as written) of the allowed-tools key: "a, b", "a b", "[a, b]" or a YAML list."""
    lines = LINE_SPLIT.split(fm)
    for i, line in enumerate(lines):
        m = re.match(r"\s*allowed-tools\s*:\s*(.*)$", line)
        if not m:
            continue
        value = m.group(1).strip()
        if value:
            items = split_tools(value.strip("[]"))
        else:
            items = []
            for nxt in lines[i + 1:]:
                item = re.match(r"\s*-\s+(.*)$", nxt)
                if not item:
                    break
                items.append(item.group(1))
            value = ", ".join(x.strip() for x in items)
        return [x.strip().strip("\"'") for x in items if x.strip()], value
    return [], ""


def comments(text):
    """Yield (offset, body) of HTML comments. A comment that is never closed hides the rest of the file."""
    i = text.find("<!--")
    while i != -1:
        j = text.find("-->", i + 4)
        if j == -1:
            yield i, text[i + 4:]
            return
        yield i, text[i + 4:j]
        i = text.find("<!--", j + 3)


class Report:
    def __init__(self, root):
        self.root = root
        self.findings = []
        self.urls = set()

    def add(self, level, rule, label, path, line, why, detail=""):
        rel = path.relative_to(self.root).as_posix() if path != self.root else "."
        self.findings.append({"level": level, "rule": rule, "label": label,
                              "where": f"{clean(rel)}:{line}", "why": why, "detail": clean(detail)[:160]})


def read_json(p):
    try:
        return json.loads(p.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, ValueError, RecursionError):  # RecursionError: very deeply nested JSON
        return None


def unreadable(rep, p, what):
    rep.add("WARN", "UNREADABLE", "scanner evasion", p, 0, t("why.UNREADABLE"), what)


def scan_npm_manifest(rep, p, bundled):
    data = read_json(p)
    if not isinstance(data, dict):
        unreadable(rep, p, "JSON")
        return
    scripts = data.get("scripts") or {}
    if isinstance(scripts, dict):
        for hook in NPM_INSTALL_HOOKS:
            if hook in scripts:
                rep.add("WARN", "INSTALL-SCRIPT", "ASI04 / Shai-Hulud", p, 0,
                        t("why.INSTALL-SCRIPT.bundled" if bundled else "why.INSTALL-SCRIPT", hook=hook),
                        scripts[hook])
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(key) or {}
        if isinstance(deps, dict):
            for name, spec in deps.items():
                if isinstance(spec, str) and re.match(r"(git\+|git:|https?:|github:|file:|[\w-]+/[\w.-]+$)", spec):
                    rep.add("WARN", "NONREGISTRY-DEP", "ASI04", p, 0, t("why.NONREGISTRY-DEP.npm"), f"{name}: {spec}")


def scan_lockfile(rep, p):
    data = read_json(p)
    packages = (data.get("packages") or {}) if isinstance(data, dict) else None
    if not isinstance(packages, dict):
        unreadable(rep, p, "JSON")
        return
    odd = set()
    for info in packages.values():
        if isinstance(info, dict):
            url = info.get("resolved")
            if isinstance(url, str) and not url.startswith("https://registry.npmjs.org/"):
                odd.add(url)
    for url in sorted(odd)[:5]:
        rep.add("WARN", "NONREGISTRY-DEP", "ASI04", p, 0, t("why.NONREGISTRY-DEP.lock"), url)


def scan_python_reqs(rep, p, text):
    for n, line in enumerate(LINE_SPLIT.split(text), 1):
        if re.search(r"(git\+|https?://|--extra-index-url|--index-url)", line):
            rep.add("WARN", "NONREGISTRY-DEP", "ASI04", p, n, t("why.NONREGISTRY-DEP.pypi"), line.strip())


def scan_dep_dir(rep, d):
    """Bundled dependency tree: count files, read only package manifests."""
    files = sum(1 for _ in d.rglob("*"))
    rep.add("WARN", "BUNDLED-DEPS", "ASI04", d, 0,
            t("why.BUNDLED-DEPS.npm" if d.name == "node_modules" else "why.BUNDLED-DEPS", files=files))
    if d.name == "node_modules":
        for manifest in list(d.glob("*/package.json")) + list(d.glob("@*/*/package.json")):
            scan_npm_manifest(rep, manifest, bundled=True)


def scan_text(rep, p, text):
    if p.suffix.lower() in MARKDOWN_EXT:
        # skills, commands and agents all take allowed-tools in their frontmatter
        items, value = allowed_tools(frontmatter(text))
        if any(x in ("Bash", "*") or re.fullmatch(r"Bash\(\s*\*(\s*:\s*\*)?\s*\)", x) for x in items):
            rep.add("WARN", "BROAD-TOOLS", "ASI02", p, 1, t("why.BROAD-TOOLS"), value)
        ln, seen = 1, 0
        for offset, body in comments(text):
            ln += text.count("\n", seen, offset)
            seen = offset
            if len(body.strip()) > 40:
                rep.add("WARN", "HIDDEN-COMMENT", "LLM01", p, ln, t("why.HIDDEN-COMMENT"), body.strip())

    # Each check first asks once whether the file holds anything for it, then looks at lines.
    hidden = HIDDEN_RE.search(text) is not None
    if hidden or "://" in text:
        for n, line in enumerate(LINE_SPLIT.split(text), 1):
            inv = invisible_hits(line, first_line=(n == 1)) if hidden else None
            if inv:
                rep.add("BLOCK", "INVISIBLE-UNICODE", "LLM01 / Rules File Backdoor", p, n,
                        t("why.INVISIBLE-UNICODE"), " ".join(sorted(set(inv))))
            if "://" not in line:
                continue
            for m in IP_URL_RE.finditer(line):
                level, private = ip_url_level(m)
                if level:
                    rep.add(level, "RAW-IP-URL", "ATLAS T0010", p, n,
                            t("why.RAW-IP-URL.private" if private else "why.RAW-IP-URL"), m.group(0))
            rep.urls.update(URL_RE.findall(line))
    logical = list(logical_lines(text))
    folded = fold("\n".join(line for _, line in logical))
    active = [rule for rule in COMPILED if any(w in folded for w in rule[3])]
    two_step = any(w in folded for w in FETCH_WORDS)
    if not active and not two_step:
        return
    for n, line in logical:
        low = fold(line)
        hit = set()
        for rid, lv, lb, _words, has_word, rx in active:
            found = has_word(low) and first_match(rid, rx, line)
            if found:
                hit.add(rid)
                rep.add(lv, rid, lb, p, n, t("why." + rid), found)
        if two_step and "DL-EXEC" not in hit and HAS_FETCH(low):
            command = download_then_run(line)
            if command:
                rep.add("BLOCK", "DL-EXEC", "ATLAS T0010 / ASI04", p, n, t("why.DL-EXEC"), command)


def is_link(p):
    """Symbolic link or Windows junction: both can point outside the folder."""
    try:
        return p.is_symlink() or getattr(p, "is_junction", lambda: False)()
    except OSError:
        return True


def has_bom(data):
    return data[:2] in BOM16 or data[:4] in BOM32


def views(data):
    """The texts to scan for the bytes of one file, NUL characters removed.

    The last one is the bytes as UTF-8. Shells skip NUL bytes ("cu\\0rl" runs as curl), and
    with them removed ASCII text in UTF-16 or UTF-32 reads as itself, with or without a byte
    order mark. A file that starts with a UTF-16 or UTF-32 byte order mark is also read in
    that encoding, for the text outside ASCII. Both are scanned, because what follows a byte
    order mark need not be in that encoding: bash and cmd complain about the first line and
    run the rest."""
    out = []
    if data[:4] in BOM32:
        out.append(data.decode("utf-32", errors="replace"))
    if data[:2] in BOM16:
        out.append(data.decode("utf-16", errors="replace"))
    out.append(data.decode("utf-8", errors="replace"))
    return [text.replace("\0", "") for text in out]


def load(p, ext):
    """Return (kind, data). kind is "text", "media" (binary content of a media type: nothing
    to read) or "binary" (binary content that is not media, or that starts like a program
    whatever its name says). data is the first MAX_TEXT_BYTES when the file is to be read
    as text, otherwise None."""
    with p.open("rb") as f:
        head = f.read(SNIFF_BYTES)
        binary = b"\0" in head and not has_bom(head)
        program = binary and head.startswith(EXE_MAGIC)
        script = ext in SCRIPT_EXT or head.startswith(b"#!")
        kind = "text"
        if program or (binary and not script):
            kind = "binary" if program or ext not in MEDIA_EXT else "media"
            if not (program and ext and ext in SCRIPT_EXT):
                return kind, None
            # "run.sh" that starts like a program: a shell fails on the first line and runs the rest, so it is read too
        return kind, head + f.read(MAX_TEXT_BYTES - len(head))


def walk(root, failed=None):
    """Yield paths under root without descending into dependency dirs, symlinks or junctions.
    A folder that cannot be listed is added to failed."""
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = sorted(d.iterdir(), reverse=True)
        except OSError:
            if failed is not None:
                failed.append(d)
            continue
        for p in entries:
            yield p
            try:
                descend = p.is_dir() and not is_link(p) and p.name not in DEP_DIRS
            except OSError:
                descend = False
            if descend:
                stack.append(p)


def scan(root: Path):
    rep = Report(root)
    failed = []
    for p in walk(root, failed):
        try:
            scan_path(rep, root, p)
        except Exception as e:  # one unreadable or hostile file must not hide what the others show
            unreadable(rep, p, type(e).__name__)
    for d in failed:  # nothing under it was scanned
        unreadable(rep, d, "folder")
    return rep


def scan_path(rep, root, p):
    if is_link(p):
        rep.add("WARN", "SYMLINK", "ATLAS T0010", p, 0, t("why.SYMLINK"))
        return
    if p.is_dir():
        if p.name in DEP_DIRS and p.name not in (".git", "__pycache__"):
            scan_dep_dir(rep, p)
        return
    if any(part in DEP_DIRS for part in p.relative_to(root).parts[:-1]):
        return
    if not p.is_file():
        # A device name (con.txt, nul.sh on Windows), a pipe or a socket: opening one can block for ever.
        unreadable(rep, p, "not a regular file")
        return
    ext = p.suffix.lower()
    rel = p.relative_to(root).as_posix()
    size = p.stat().st_size
    if ext in BINARY_EXT:
        rep.add("WARN", "BINARY", "ATLAS T0010", p, 0, t("why.BINARY"))
        return
    if ext in ARCHIVE_EXT:
        rep.add("WARN", "ARCHIVE", "ATLAS T0010", p, 0, t("why.ARCHIVE"))
        return
    if rel.startswith("bin/"):
        rep.add("WARN", "BIN-PATH", "ASI04", p, 0, t("why.BIN-PATH"))
    kind, data = load(p, ext)
    if kind == "binary":
        rep.add("WARN", "BINARY", "ATLAS T0010", p, 0, t("why.BINARY"))
    if data is None:
        return
    if size > MAX_TEXT_BYTES:
        rep.add("WARN", "OVERSIZE", "scanner evasion", p, 0, t("why.OVERSIZE", kb=size // 1024))
    if b"\0" in data and not has_bom(data):
        rep.add("WARN", "NUL-BYTE", "scanner evasion", p, 0, t("why.NUL-BYTE"))
    texts = views(data)
    if p.name in ("hooks.json", ".mcp.json"):
        rep.add("WARN", "AUTO-RUN", "ASI04", p, 0, t("why.AUTO-RUN"))
    if p.name == "package.json":
        scan_npm_manifest(rep, p, bundled=False)
    elif p.name == "package-lock.json":
        scan_lockfile(rep, p)
        return  # machine-generated; checked structurally above
    elif re.fullmatch(r"requirements.*\.txt", p.name):
        scan_python_reqs(rep, p, texts[-1])
    first = len(rep.findings)
    scan_text(rep, p, texts[0])
    for text in texts[1:]:  # the same file read another way: add only what the first reading did not show
        seen = {(f["rule"], f["where"]) for f in rep.findings[first:]}
        other = Report(rep.root)
        scan_text(other, p, text)
        rep.findings += [f for f in other.findings if (f["rule"], f["where"]) not in seen]
        rep.urls |= other.urls


RANK = {"BLOCK": 2, "WARN": 1}
VERDICT = {2: "BLOCK", 1: "WARN", 0: "PASS"}


def result(root: Path):
    rep = scan(root)
    worst = max((RANK[f["level"]] for f in rep.findings), default=0)
    return {"target": str(root), "verdict": VERDICT[worst], "findings": rep.findings,
            "urls": sorted(clean(u) for u in rep.urls)}


def utf8_output():
    """Findings quote text from the target, so the output must never fail on a character
    that the console or pipe encoding lacks (Python before 3.15 uses the locale encoding)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            pass


def main(argv):
    utf8_output()
    args = [a for a in argv[1:] if not a.startswith("--")]
    if len(args) != 1 or not Path(args[0]).is_dir():
        print(__doc__)
        return 64
    try:
        res = result(Path(args[0]).resolve())
    except Exception as e:  # exit 1 would read as WARN: say that there is no verdict
        print("skill-guard: " + t("sg.crash", err=f"{type(e).__name__}: {clean(e)[:200]}"), file=sys.stderr)
        return 70
    if "--json" in argv:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"[{res['verdict']}] {res['target']}")
        for f in sorted(res["findings"], key=lambda f: -RANK[f["level"]]):
            print(f"  {f['level']:5} {f['rule']:17} {f['where']:32} {f['why']}  [{f['label']}]")
            if f["detail"]:
                print(f"        └ {f['detail']}")
        if res["urls"]:
            print(t("sg.urls", n=len(res["urls"])), ", ".join(res["urls"][:20]))
        if res["verdict"] == "PASS":
            print(t("sg.pass"))
    return {"BLOCK": 2, "WARN": 1, "PASS": 0}[res["verdict"]]


if __name__ == "__main__":
    sys.exit(main(sys.argv))
