"""skill-guard: static pre-install scan of an agent skill / plugin folder.

Reads files only. Never executes, imports, or fetches anything from the target.
Usage: python -I skill_guard.py <folder> [--json]
Exit code: 0 PASS, 1 WARN, 2 BLOCK, 64 usage error, 70 the scan itself failed (no verdict).
PASS means no signal matched. It is not a safety guarantee.
"""
import hashlib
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
# A file without an extension is read as text, and NUL bytes in a text file are reported. Not
# for the Finder's .DS_Store (this name and this start): it is in every folder that was packed
# on a Mac. It is still read like any other file.
QUIET_NUL = {".ds_store": b"\0\0\0\x01Bud1"}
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
NPM_INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare", "prepublish")
# a dependency that does not come from the registry: a URL, a git host, a path, or "user/repo"
NPM_OUTSIDE = re.compile(r"(git\+|git:|git@|ssh:|https?:|github:|gitlab:|bitbucket:|gist:|file:|link:|\.{0,2}/|~/|[\w-]+/[\w.-]+(#.{0,200})?$)")
NPM_LOCK_SOURCE = re.compile(r"(git\+|git:|git@|ssh:|https?:|github:|file:|link:)")

# Building blocks for the "fetch or decode, then run" rules.
_FETCH = r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)"
_SH = r"(?:ba|z|da|k|fi|tc|c)?sh"
_PS = r"(?:pwsh|powershell)(?:\.exe)?"
# Every repeat that another repeat can follow is bounded. "(?:-\S+\s+)*" was not, and a
# 16 KB line of "-curl|sudo " took 20 seconds (found in review, 2026-12-14).
# The "+" after the count takes the whole run and never gives part of it back. What follows a
# run is never a space, so the matches are the same, and a "sudo" before 100 spaces is given
# up after one try instead of a hundred.
_WS = r"\s{1,100}+"
_WS0 = r"\s{0,100}+"
_SUDO = rf"(?:sudo{_WS}(?:(?:-[ug]{_WS}[\w.#-]{{1,40}}|-\S{{1,40}}){_WS}){{0,6}})?"  # -u name, -g name
_FLAGS = rf"(?:-\w{{1,40}}{_WS}){{0,6}}"
# An interpreter that reads its program from the pipe. `python -c ...`, `python -m
# json.tool` and `node -e ...` only read the pipe as data, so a script interpreter
# counts only when it is bare or followed by a lone `-`.
# The interpreter may be written with its path (/bin/sh, /usr/bin/env bash) or behind a word
# that only starts it. Python options that leave the program on the pipe (-u, -B, ...) may
# come first; -c and -m do not, they make the pipe data.
_PATH = r"(?:[~.]{0,2}/(?:[\w.~/-]{0,60}/)?)?"  # starts at a slash: an ordinary word is given up at once
_WRAP = rf"(?:{_PATH}(?:env|command|exec|nohup|busybox){_WS})?"
_STDIN_RUN = (rf"{_WRAP}{_PATH}(?:{_SH}\b|{_PS}\b|iex\b|invoke-expression\b"
              rf"|(?:python[\d.]*(?:{_WS}-[uBEsSIOqvd]{{1,6}}){{0,3}}|node|perl|ruby|php)"
              r"(?=\s*(?:-(?:\s|$)|$|\d?>|[;&|)\"'`])))")
_PIPE_RUN = rf"\|{_WS0}{_SUDO}{_STDIN_RUN}"
_DL_EXEC = "|".join([
    # bash <(curl ...), source <(curl ...)
    rf"(?:^|[\s;&|(/\"'`\ufeff])(?:{_SH}|source|\.)\s+<\(\s*(?:curl|wget)\b",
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
_PIPE = (re.compile(r"\|"), re.compile(_PIPE_RUN, _IC))
# PowerShell takes any prefix of -EncodedCommand, and -ec
_ENC = "|".join(sorted(["ec"] + ["encodedcommand"[:n] for n in range(1, 15)], key=len, reverse=True))
# rule: (head, where a tail can start, tail[, longest gap between them when it is not GAP])
SPLIT = {
    # curl ... | sh, irm ... | iex, curl ... | sudo -E bash -
    "DL-EXEC": [(re.compile(rf"\b{_FETCH}\b", _IC),) + _PIPE],
    "DECODE-EXEC": [
        # base64 -d ... | sh
        (re.compile(r"\bbase64\s+(?:-d|--decode)\b", _IC),) + _PIPE,
        # powershell -enc <base64>, also /enc
        (re.compile(rf"\b{_PS}\s", _IC), re.compile(r"[-/\u2013\u2014\u2015]e", _IC),
         re.compile(rf"(?:[-\u2013\u2014\u2015]|(?<!\S)/)(?:{_ENC})\s+[\"']?[A-Za-z0-9+/=]{{16,}}", _IC)),
        # iex ...FromBase64String(...)
        (re.compile(r"\b(?:iex|invoke-expression)\b", _IC), re.compile(r"frombase64string", _IC),
         re.compile(r"frombase64string", _IC)),
    ],
    # unzip ... -P pw, 7z x ... -pPW. The option letter is case-sensitive and must stand alone:
    # "unzip my-plugin.zip" and "--save-prod" are not passwords. As one regex with a gap this
    # took 3 s on a 2 MB line of "unzip ".
    "PW-ARCHIVE": [
        (re.compile(r"\bunzip\b", _IC), re.compile(r"-P"), re.compile(r"(?<!\S)-P\s*\S+"), 200),
        (re.compile(r"\b7z[ar]?\s+[xe]\b", _IC), re.compile(r"-p"), re.compile(r"(?<!\S)-p\S+"), 200),
    ],
}
_SEEN = {}  # tail regex -> (line, places a tail can start, {place: end of the tail or None})


def head_then_tail(line, head, starts, tail, gap=GAP):
    """(start, end) of the leftmost head that has a tail starting at most gap characters
    after it, up to the end of the nearest such tail; None when there is none.

    A tail is tried at every place where one can start, not searched for: a search for all
    matches would skip a tail that begins inside the one before it ("| sudo -n;curl x| sh":
    the option "-n;curl" belongs to the first tail). Each place is tried once, and only when
    a head is near enough, so the work grows with the length of the line."""
    heads = [m.span() for m in head.finditer(line)]
    if not heads:
        return None
    seen = _SEEN.get(tail)
    if seen is None or seen[0] is not line:  # two rules ask for the pipe tails of the same line
        seen = _SEEN[tail] = (line, [m.start() for m in starts.finditer(line)], {})
    _, places, ends = seen
    k = 0
    for start, end in heads:
        while k < len(places) and places[k] < end:
            k += 1
        while k < len(places) and places[k] - end <= gap:
            at = places[k]
            if at not in ends:
                m = tail.match(line, at)
                ends[at] = m.end() if m else None
            if ends[at] is not None:
                return start, ends[at]
            k += 1  # no tail here, and the heads after this one are further right
        if k == len(places):
            return None
    return None


def first_match(rule_id, regex, line):
    """Text of the leftmost match of a line rule (its regex and its SPLIT entries), or None."""
    m = regex.search(line) if regex else None
    best = (m.start(), m.end()) if m else None
    for head, starts, tail, *gap in SPLIT.get(rule_id, ()):
        span = head_then_tail(line, head, starts, tail, *gap)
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
# The forms of AUTO-APPROVE that are a key and a value of a settings file. The last one approves
# MCP servers of the file's own project by name (TrustFall, second key); a list that is closed
# with nothing in it approves nothing. split_settings() looks at these a second time, for a key
# and a value that are not on one line.
_SETTING = (r"\"?defaultMode\"?\s*:\s*\"?bypassPermissions|enableAllProjectMcpServers\"?\s*:\s*true"
            r"|enabledMcpjsonServers\"?\s{0,100}+:\s{0,100}+\[(?!\s{0,100}+\])")
SETTING_KEYS = ("defaultmode", "enableallprojectmcpservers", "enabledmcpjsonservers")
RULES = [
    ("DL-EXEC", "BLOCK", "ATLAS T0010 / ASI04", FETCH_WORDS + ("new-object",), _DL_EXEC),
    ("DECODE-EXEC", "BLOCK", "ATLAS T0010 / ASI05", ("base64", "eval", "exec", "atob", "pwsh", "powershell"), _DECODE_EXEC),
    ("PASTE-URL", "BLOCK", "ATLAS T0010",
     ("pastebin.com", "paste.ee", "rentry.co", "hastebin.com", "ghostbin.", "transfer.sh", "0x0.st"),
     r"https?://(www\.)?(pastebin\.com|paste\.ee|rentry\.co|hastebin\.com|ghostbin\.\w+|transfer\.sh|0x0\.st)/"),
    ("PW-ARCHIVE", "BLOCK", "ATLAS T0010", ("unzip", "7z"), None),  # only the head/tail forms in SPLIT
    ("AUTO-APPROVE", "BLOCK", "ASI03 / CVE-2025-53773",
     ("--dangerously-", "--yolo", "bypasspermissions", "autoapprove", "enableallprojectmcpservers", "enabledmcpjsonservers"),
     r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo\b"
     r"|--permission-mode[\s=]+[\"']?bypassPermissions|chat\.tools\.autoApprove|" + _SETTING),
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
     ("crontab", "systemctl", "launchctl", "schtasks", "currentversion", ".bashrc", ".zshrc", ".profile", ".bash_profile",
      ".bash_login", ".zprofile", ".zshenv", ".zlogin", "config.fish", "/etc/profile", "library/launch", "autostart", "startup",
      "$profile"),
     r"\bcrontab\b|systemctl\s+(enable|--user)|launchctl\s+(load|bootstrap)|schtasks\s+/create|CurrentVersion\\Run|\.bashrc|\.zshrc"
     r"|\.(bash_profile|bash_login|zprofile|zshenv|zlogin)\b|config\.fish\b|/etc/profile\b|Library/Launch(Agents|Daemons)"
     r"|\.config/autostart\b|Programs[/\\]Startup\b|shell:startup|\$PROFILE\b"
     # ".profile" right after a name is a property in code (this.profile, 51 lines in two installed
     # skills), not the file. After a shell variable ($H.profile) it is the file.
     r"|(?<!\w)\.profile\b|\$\w{1,40}\.profile\b"),
]


def word_search(words):
    """Search function for "does this folded text hold one of the words"."""
    return re.compile("|".join(re.escape(w) for w in words)).search


def fold(text):
    """Lower-case form for the plain-word checks. As loose as the IGNORECASE flag of the
    regexes, which also takes dotless i, dotted I, long s and the Kelvin sign for i, s and k."""
    return text.casefold().replace("\u0131", "i").replace("\u0307", "")


COMPILED = [(i, lv, lb, words, word_search(words), re.compile(rx, re.IGNORECASE) if rx else None) for i, lv, lb, words, rx in RULES]
HAS_FETCH = word_search(FETCH_WORDS)
APPROVE = next(rule for rule in COMPILED if rule[0] == "AUTO-APPROVE")
SETTING_RE = re.compile(_SETTING, re.IGNORECASE)
SETTING_KEY = re.compile("|".join(SETTING_KEYS))  # for folded text
PAIR_CUT = 300  # characters of a following line that are joined to the line of a key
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
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}  # controls and marks


HIDDEN_RE = re.compile("[" + "".join(re.escape(chr(c)) for c in sorted(INVISIBLE | BIDI))
                       + "\U000e0000-\U000e007f\U000e0100-\U000e01ef]")  # same set as is_hidden_char


def is_hidden_char(cp):
    return (cp in INVISIBLE or cp in BIDI
            or 0xE0000 <= cp <= 0xE007F      # tag characters (ASCII smuggling)
            or 0xE0100 <= cp <= 0xE01EF)     # supplementary variation selectors (GlassWorm-style)


def joining_script(cp):
    return (0x0600 <= cp <= 0x08FF or 0xFB50 <= cp <= 0xFDFF or 0xFE70 <= cp <= 0xFEFE  # Arabic script
            or 0x0900 <= cp <= 0x0DFF)                                                  # Indic scripts


def joiner_ok(cp):
    """Scripts and symbols where ZWJ / ZWNJ are part of ordinary text. Hangul, CJK and Latin are not:
    there a joiner only splits a word so that a phrase rule misses it."""
    return (joining_script(cp)
            or 0x1F000 <= cp <= 0x1FAFF or 0x2600 <= cp <= 0x27BF                        # emoji and symbols
            or cp in (0xFE0F, 0x20E3))                                                  # emoji variation, keycap


def joiner_at_edge(line, i):
    """A joiner between a letter of a joining script and a blank or the end of the line: how
    one form of an Arabic letter is written on its own (a table of letter forms). In a JSON
    file the blank is written as an escape (backslash and t, n or r)."""
    before, after = line[i - 1:i], line[i + 1:i + 2]
    blank_before = before == "" or before.isspace() or line[max(i - 2, 0):i] in ESCAPED_BLANK
    blank_after = after == "" or after.isspace() or line[i + 1:i + 3] in ESCAPED_BLANK
    return (blank_before and after.isalpha() and joining_script(ord(after))
            or blank_after and before.isalpha() and joining_script(ord(before)))


ESCAPED_BLANK = ("\\t", "\\n", "\\r")


QUOTES = "\"'`"


def named_in_quotes(line, i):
    """One zero-width character with a quote on each side, or after a backtick at the end of
    the line: code that names the character it handles (SOFT_HYPHEN = "..."). Nothing can
    hide there. Not for bidirectional controls: inside a string they reorder the line that
    the reader sees."""
    before, after = line[i - 1:i], line[i + 1:i + 2]
    return before != "" and before in QUOTES and (after == before or (after == "" and before == "`"))


def invisible_hits(line, first_line=False, named=None):
    """Code points of the hidden characters in a line. named, when given, takes those that
    stand alone between quotes (named_in_quotes) instead of the result."""
    out, quoted, spots = [], [], []
    for i, ch in enumerate(line):
        cp = ord(ch)
        if cp == 0xFEFF and first_line and i == 0:
            continue  # byte order mark at file start
        if cp in JOINERS:
            if 0 < i < len(line) - 1 and joiner_ok(ord(line[i - 1])) and joiner_ok(ord(line[i + 1])):
                continue  # joiner inside an emoji sequence or a script that needs it
            if joiner_at_edge(line, i):
                continue
        if is_hidden_char(cp):
            if named is not None and cp in INVISIBLE and named_in_quotes(line, i):
                quoted.append(f"U+{cp:04X}")
                spots.append(i)
            else:
                out.append(f"U+{cp:04X}")
    # Code names one or two characters on a line. More than that, or two that share a quote
    # ("x"y"), is a run of hidden characters with quotes in it.
    if len(spots) > MAX_NAMED or any(b - a == 2 for a, b in zip(spots, spots[1:])):
        out += quoted
    elif quoted:
        named += quoted
    return out


MAX_NAMED = 2


MAX_JOIN = 32  # physical lines folded into one logical line at most
# Only real line breaks. str.splitlines() also splits on form feed, vertical tab, U+2028 and
# others, which interpreters treat as spaces: a rule would then see a command in two halves.
LINE_SPLIT = re.compile(r"\r\n|\n|\r")


def clean(text):
    """Make text taken from a scanned file safe to print: no control characters (a terminal
    escape could redraw earlier lines), no lone surrogates, and no character that hides or
    reorders what is printed after it ("run" + U+202E + "gnp.sh" shows as "runhs.png")."""
    out = []
    for ch in str(text):
        cp = ord(ch)
        if ch in "\t\n\r":
            out.append(" ")
        elif cp < 0x20 or 0x7F <= cp <= 0x9F:
            out.append(f"\\x{cp:02x}")
        elif 0xD800 <= cp <= 0xDFFF or cp in (0x2028, 0x2029) or (cp not in JOINERS and is_hidden_char(cp)):
            out.append(f"\\u{cp:04x}" if cp <= 0xFFFF else f"\\U{cp:08x}")
        else:
            out.append(ch)
    return "".join(out)


def numbered(text):
    return list(enumerate(LINE_SPLIT.split(text), 1))


def logical_lines(lines, groups=None):
    """Yield (first line number, line) with continued lines folded into one. lines: numbered
    lines, or a text.

    A command split with a trailing backslash (shell), a trailing caret (cmd) or a trailing
    backtick after a space (PowerShell) is one command, so the rules must see it whole.
    The parts are joined with one space. Where the split is inside a word ("cu\\" + "rl")
    a shell joins the parts to "curl" and Markdown reads two words, so that group is given
    twice under the same line number: with the space, then without it. A line that holds
    nothing but the backslash does not end the word for a shell; the reading in which it
    does is given as well, because it was the only one before.

    groups, when given, is filled with {line number: (first line number, [joined texts])} for
    every line of a continued group.
    """
    if isinstance(lines, str):
        lines = numbered(lines)
    buf, alt, start, count, active, tight, members = "", "", 0, 0, False, False, []
    alt2, tight2 = "", False  # as alt and tight, but a line with nothing but the backslash ends the word

    def done(texts):
        if groups is not None:
            for m in members:
                groups[m] = (start, texts)

    for entry in lines:
        n, line = entry
        s = line.rstrip()
        cont = s.endswith(("\\", "^", " `", "\t`"))
        if not active:
            if not cont:  # most lines
                yield entry
                continue
            start, members = n, []
        members.append(n)
        inside = line[:1] and not line[:1].isspace()
        glue, glue2 = "" if tight and inside else " ", "" if tight2 and inside else " "
        count += 1
        if cont and count < MAX_JOIN:
            piece = s[:-1]
            if active:
                buf, alt, alt2 = buf + " " + piece.strip(), alt + glue + piece.strip(), alt2 + glue2 + piece.strip()
            else:
                buf = alt = alt2 = piece.rstrip()
            tight2 = s[-1] in "\\^" and piece[-1:] != "" and not piece[-1].isspace()
            if piece or not active:  # "\" alone on a line joins what is before it to what is after it
                tight = tight2
            active = True
            continue
        texts = [buf + " " + line.lstrip()]
        for other in (alt + glue + line.lstrip(), alt2 + glue2 + line.lstrip()):
            if other not in texts:
                texts.append(other)
        done(texts)
        for text in texts:
            yield start, text
        buf, alt, alt2, count, active, tight, tight2 = "", "", "", 0, False, False, False
    if active:
        texts = [buf.rstrip()]
        for other in (alt.rstrip(), alt2.rstrip()):
            if other not in texts:
                texts.append(other)
        done(texts)
        for text in texts:
            yield start, text


def ip_url_level(match, fetches):
    """Return (level, private range?) for an IP URL, or (None, False) for loopback.
    fetches: the line of the address also fetches or connects (NET_VERB), worked out once per line."""
    a, b = int(match.group(1)), int(match.group(2))
    if a in (0, 127):
        return None, False  # loopback / bind-all: local only
    if (a == 10 or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31) or (a == 169 and b == 254)
            or (a == 100 and 64 <= b <= 127)):
        return "WARN", True  # private, link-local or shared range: local network or cloud metadata
    return ("BLOCK" if fetches else "WARN"), False


_BLANK = re.compile(r"\s*")


def frontmatter(text):
    """The frontmatter block: what the regex ^---\\s*\\n(.*?)\\n--- gives (after an optional
    byte order mark), found by plain string search, because as a regex an opening "---"
    followed by many line breaks was quadratic.

    The block starts after the last line break of the blank run that follows the first "---"
    and ends before the next line that starts with "---". When the file opens with two "---"
    lines, the second is read as the first line of the block and not as its end, so the keys
    after it are still seen ("---", "---", "allowed-tools: Bash", "---")."""
    body = text[1:] if text[:1] == "\ufeff" else text
    if not body.startswith("---"):
        return ""
    blank = _BLANK.match(body, 3).end()
    last = body.rfind("\n", 3, blank)
    if last == -1:
        return ""
    end = body.find("\n---", last + 1)
    if end != -1:
        return body[last + 1:end]
    before = body.rfind("\n", 3, last)  # a "---" right after the blank run closes an empty block
    return body[before + 1:last] if before != -1 and body.startswith("---", last + 1) else ""


_PARENS = re.compile(r"([()])")
_TOOL_SEP = re.compile(r"[,\s]+")


def split_tools(value):
    """Split on commas and spaces, but not inside Bash(...). With unbalanced brackets
    "inside" has two readings, and both lists are returned one after the other: inside as
    nesting depth, and inside as "the next bracket to the right is a closing one".

    The value is cut at its brackets first, so the loop runs once per bracket and not once
    per character (2 MB of "a a a" took 2 s). As a regex with a look-ahead to the next ")"
    this was quadratic on a long list."""
    parts = _PARENS.split(value)
    texts, parens = parts[0::2], parts[1::2]
    items = []
    for by_depth in (True, False):
        cur, depth = [], 0
        for i, text in enumerate(texts):
            inside = depth > 0 if by_depth else (i < len(parens) and parens[i] == ")")
            if inside:
                cur.append(text)
            else:
                pieces = _TOOL_SEP.split(text)
                cur.append(pieces[0])
                for piece in pieces[1:]:
                    item = "".join(cur)
                    if item:
                        items.append(item)
                    cur = [piece]
            if i < len(parens):
                cur.append(parens[i])
                if parens[i] == "(":
                    depth += 1
                elif depth:
                    depth -= 1
        item = "".join(cur)
        if item:
            items.append(item)
    return items


def loose_frontmatter(text):
    """The block as a reader takes it that lets the closing "---" stand anywhere, for example
    after a space: from the line after the opening "---" to the next "---". Used when
    frontmatter() finds no block."""
    body = text[1:] if text[:1] == "\ufeff" else text
    if not body.startswith("---"):
        return ""
    first = body.find("\n")
    end = body.find("---", first + 1) if first != -1 else -1
    return body[first + 1:end] if end != -1 else ""


_TOOLS_KEY = re.compile(r"\s*[\"']?allowed-tools[\"']?\s*:\s*(.*)$")
_ITEM = re.compile(r"\s*-\s+(.*)$")
_KEY = re.compile(r"\s*[\"']?[\w.-]{1,100}[\"']?\s*:(?:\s|$)")


def allowed_tools(fm):
    """(items, value as written) of the allowed-tools key: "a, b", "a b", "[a, b]" or a YAML list.

    The value may go on in the lines below the key: a block list (with comment lines, blank
    lines and a comment after an item), a flow list that closes on a later line, or plain
    text on the next line. Those lines are read up to the next key."""
    lines = LINE_SPLIT.split(fm)
    for i, line in enumerate(lines):
        m = _TOOLS_KEY.match(line)
        if not m:
            continue
        value = m.group(1).strip()
        items = split_tools(value.strip("[]")) if value else []
        if not value or value.startswith("#") or (value.startswith("[") and "]" not in value):
            below = []
            for nxt in lines[i + 1:]:
                text = nxt.strip()
                if not text or text.startswith("#"):
                    continue
                item = _ITEM.match(nxt)
                if item:
                    below.append(item.group(1).split(" #", 1)[0])
                elif _KEY.match(nxt):
                    break
                else:
                    below += dict.fromkeys(split_tools(text.split(" #", 1)[0].strip("[], ")))  # both readings give the same here
                    if "]" in text:
                        break
            value = (value + " " if value else "") + ", ".join(x.strip() for x in below)
            items += below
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


MAX_PER_RULE = 100  # findings of one rule and level listed for one file; the rest are counted


MAX_DETAIL = 160


class Report:
    def __init__(self, root):
        self.root = root
        self.findings = []
        self.lines = []  # the line number of each finding, as a number
        self.urls = set()
        self.count = {}  # (file, rule, level, label) -> findings asked for
        self.rest = {}   # same key -> hash of the findings that are not listed

    def add(self, level, rule, label, path, line, why, detail=""):
        key = (path, rule, level, label)
        self.count[key] = self.count.get(key, 0) + 1
        detail = str(detail)[:MAX_DETAIL]  # cut first: cleaning a 31 MB install script took 4 s
        if self.count[key] > MAX_PER_RULE:
            # Nothing costly for a finding that is not listed: the path alone took 6 s for
            # 200,000 findings on Python 3.12. Its text goes into a hash, so that a change
            # among the unlisted findings still changes the report (watch.py compares them).
            self.left_out(key, detail)
            return
        rel = path.relative_to(self.root).as_posix() if path != self.root else "."
        self.findings.append({"level": level, "rule": rule, "label": label,
                              "where": f"{clean(rel)}:{line}", "why": why, "detail": clean(detail)[:MAX_DETAIL]})
        self.lines.append(line)

    def left_out(self, key, detail):
        if key not in self.rest:
            self.rest[key] = hashlib.sha256()
        self.rest[key].update(detail.encode("utf-8", "backslashreplace") + b"\n")


MAX_JSON_BYTES = 32 * 1024 * 1024  # package.json and package-lock.json are parsed whole; a lock file is a few MB


def read_json(p):
    try:
        if p.stat().st_size > MAX_JSON_BYTES:
            return None  # reported as UNREADABLE by the caller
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
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(key) or {}
        if isinstance(deps, dict):
            for name, spec in deps.items():
                if isinstance(spec, str) and NPM_OUTSIDE.match(spec):
                    rep.add("WARN", "NONREGISTRY-DEP", "ASI04", p, 0, t("why.NONREGISTRY-DEP.npm"), f"{name}: {spec}")


def scan_lockfile(rep, p):
    data = read_json(p)
    packages = (data.get("packages") or {}) if isinstance(data, dict) else None
    if not isinstance(packages, dict):
        unreadable(rep, p, "JSON")
        return
    odd = set()
    # "packages" (lock file version 2 and 3), and "dependencies" inside "dependencies" (version 1)
    todo = [packages, data.get("dependencies")]
    while todo:
        group = todo.pop()
        if not isinstance(group, dict):
            continue
        for info in group.values():
            if isinstance(info, dict):
                url = info.get("resolved")
                if isinstance(url, str) and not url.startswith("https://registry.npmjs.org/"):
                    odd.add(url)
                # version 1 writes a git, URL or file source into "version" and has no "resolved" for it
                version = info.get("version")
                if isinstance(version, str) and NPM_LOCK_SOURCE.match(version) and not version.startswith("https://registry.npmjs.org/"):
                    odd.add(version)
                todo.append(info.get("dependencies"))
    for url in sorted(odd)[:5]:
        rep.add("WARN", "NONREGISTRY-DEP", "ASI04", p, 0, t("why.NONREGISTRY-DEP.lock"), url)


def scan_python_reqs(rep, p, lines):
    for n, line in lines:
        if re.search(r"(git\+|https?://|--extra-index-url|--index-url)", line):
            rep.add("WARN", "NONREGISTRY-DEP", "ASI04", p, n, t("why.NONREGISTRY-DEP.pypi"), line.strip())


def scan_dep_dir(rep, d):
    """Bundled dependency tree: count entries, read only package manifests. Links are counted
    but not followed: a junction in node_modules could point anywhere on the disk."""
    files, manifests, npm = 0, [], d.name == "node_modules"
    for folder, dirs, names in d.walk():  # one listing per folder; links are not entered
        files += len(dirs) + len(names)
        if sys.version_info < (3, 13):  # Path.walk() of 3.12 enters a Windows junction
            dirs[:] = [name for name in dirs if not is_link(folder / name)]
        # the manifest of every package, also of one nested in another: node_modules/a/node_modules/b
        up = folder.parent
        if npm and folder != d and (up.name == "node_modules" or (up.name.startswith("@") and up.parent.name == "node_modules")):
            manifests += [folder / name for name in names if name.lower() == "package.json"]
    rep.add("WARN", "BUNDLED-DEPS", "ASI04", d, 0,
            t("why.BUNDLED-DEPS.npm" if npm else "why.BUNDLED-DEPS", files=files))
    for manifest in sorted(manifests):
        if not is_link(manifest) and manifest.is_file():
            scan_npm_manifest(rep, manifest, bundled=True)


_TOOLS = [None, None]  # the last frontmatter block and what allowed_tools() gave for it


def broad_tools(fm):
    """The allowed-tools value when it opens the shell without limits, else None. The readings
    of one file mostly share their frontmatter, so the last answer is kept."""
    if _TOOLS[0] != fm:
        items, value = allowed_tools(fm)
        broad = any(x in ("Bash", "*") or re.fullmatch(r"Bash\(\s*\*(\s*:\s*\*)?\s*\)", x) for x in set(items))
        _TOOLS[:] = [fm, value if broad else None]
    return _TOOLS[1]


def split_settings(lines, low):
    """Yield (line number, matched text) for each setting of AUTO-APPROVE (_SETTING) whose key,
    colon and value are not on one line. lines: the numbered lines of one reading; low: the
    folded text of those lines, joined with "\\n".

    The program that reads a settings file takes a line break between a key, its colon and its
    value as a space, so `"enabledMcpjsonServers":` with the list on the next line approves the
    same servers. The line rules see one line at a time: such a file passed (found in review,
    2026-12-18). Here the line of a key is joined with the next two lines that hold something,
    cut to PAIR_CUT characters each, and a match counts when it goes past the end of the key's
    line; a match inside that line is for the line rules.

    A run of empty lines is walked for the two lines before it at most, and a line is joined
    to the two before it at most, so the work grows with the size of the file."""
    at, seen, last, size = 0, 0, -1, len(lines)
    for key in SETTING_KEY.finditer(low):
        at += low.count("\n", seen, key.start())
        seen = key.start()
        if at == last or at >= size:
            continue
        last = at
        n, line = lines[at]
        rest, j = [], at + 1
        while j < size and len(rest) < 2:
            part = lines[j][1].strip()
            if part:
                rest.append(part[:PAIR_CUT])
            j += 1
        if not rest:
            continue
        head, tail = line.rstrip(), " " + " ".join(rest)
        forms = [(head, tail)]
        if "\\" in head or "\\" in tail:  # as in scan_text: the string as the program gets it
            forms.append((unescaped(head), unescaped(tail)))
        for head, tail in forms:
            found = next((m.group() for m in SETTING_RE.finditer(head + tail) if m.end() > len(head)), None)
            if found:
                yield n, found
                break


def scan_text(rep, p, lines, known=None):
    """Scan one reading of a file: numbered lines (or a text). Returns its logical lines.

    known: (lines, logical lines) of a reading of the same file that was scanned before, as
    sets. A line or a continued group that is the same there, under the same number, gives
    the same findings, so it is passed over: only what this reading reads differently costs
    time (four full passes took 28 s on a 2 MB file)."""
    if isinstance(lines, str):
        lines = numbered(lines)
    whole = None
    if p.suffix.lower() in MARKDOWN_EXT:
        # skills, commands and agents all take allowed-tools in their frontmatter
        text = whole = "\n".join([line for _, line in lines])
        value = broad_tools(frontmatter(text) or loose_frontmatter(text))
        if value is not None:
            rep.add("WARN", "BROAD-TOOLS", "ASI02", p, 1, t("why.BROAD-TOOLS"), value)
        at, seen = 0, 0
        for offset, body in comments(text):
            at += text.count("\n", seen, offset)
            seen = offset
            if len(body.strip()) > 40:
                rep.add("WARN", "HIDDEN-COMMENT", "LLM01", p, lines[at][0], t("why.HIDDEN-COMMENT"), body.strip())

    groups = {}
    logical = list(logical_lines(lines, groups))
    fresh, todo = lines, logical
    if known is not None:
        todo = [entry for entry in logical if entry not in known[1]]
        changed = {start for start, _ in todo}
        # a line that is the same, in a continued group that is not, is looked at again:
        # whether its address is fetched depends on the whole group
        fresh = [entry for entry in lines if entry not in known[0] or (entry[0] in groups and groups[entry[0]][0] in changed)]

    # Each check first asks once whether the text holds anything for it, then looks at lines.
    text = whole if whole is not None and fresh is lines else "\n".join([line for _, line in fresh])
    hidden = HIDDEN_RE.search(text) is not None
    verbs = {}
    if hidden or "://" in text:
        for n, line in fresh:
            named = []
            inv = invisible_hits(line, first_line=(n == 1), named=named) if hidden else None
            if inv:
                rep.add("BLOCK", "INVISIBLE-UNICODE", "LLM01 / Rules File Backdoor", p, n,
                        t("why.INVISIBLE-UNICODE"), " ".join(sorted(set(inv + named))))
            elif named:
                rep.add("WARN", "INVISIBLE-UNICODE", "LLM01 / Rules File Backdoor", p, n,
                        t("why.INVISIBLE-UNICODE.named"), " ".join(sorted(set(named))))
            if "://" not in line:
                continue
            fetches = None
            for m in IP_URL_RE.finditer(line):
                if fetches is None:  # on this line, or on the command that a continued line belongs to
                    fetches = NET_VERB.search(line) is not None
                    if not fetches and n in groups:
                        start, parts = groups[n]
                        if start not in verbs:  # once per group: 32 lines with an address each asked 32 times
                            verbs[start] = any(NET_VERB.search(part) for part in parts)
                        fetches = verbs[start]
                level, private = ip_url_level(m, fetches)
                if level:
                    rep.add(level, "RAW-IP-URL", "ATLAS T0010", p, n,
                            t("why.RAW-IP-URL.private" if private else "why.RAW-IP-URL"), m.group(0))
            rep.urls.update(URL_RE.findall(line))
    source = text if fresh is lines and not groups else "\n".join([line for _, line in todo])
    folded = lowered = fold(source)
    if "\\u" in folded or "\\x" in folded:  # an escape can spell a letter of a word
        folded += "\n" + fold(unescaped(source))
    active = [rule for rule in COMPILED if any(w in folded for w in rule[3])]
    two_step = any(w in folded for w in FETCH_WORDS)
    last, hit, approved = 0, set(), set()
    for n, line in todo if active or two_step else ():
        if n != last:  # the same number again is the second reading of a continued line
            last, hit = n, set()
        forms = [(line, fold(line))]
        if "\\" in line:  # as the program that reads the string gets it: sh -c \"$(...)\" in a hooks.json
            plain = unescaped(line)
            if plain != line:
                forms.append((plain, fold(plain)))
        for rid, lv, lb, _words, has_word, rx in active:
            if rid in hit:
                continue
            for form, low in forms:
                found = has_word(low) and first_match(rid, rx, form)
                if found:
                    hit.add(rid)
                    if rid == "AUTO-APPROVE":
                        approved.add(n)
                    rep.add(lv, rid, lb, p, n, t("why." + rid), found)
                    break
        if two_step and "DL-EXEC" not in hit:
            for form, low in forms:
                command = HAS_FETCH(low) and download_then_run(form)
                if command:
                    hit.add("DL-EXEC")
                    rep.add("BLOCK", "DL-EXEC", "ATLAS T0010 / ASI04", p, n, t("why.DL-EXEC"), command)
                    break
    # A setting with its key and its value on different lines. Every line of this reading is
    # looked at, also one that an earlier reading had: which line follows a key can differ
    # where the line itself does not (a line that is empty in one reading only).
    if fresh is not lines or groups:
        if fresh is not lines:
            text = "\n".join([line for _, line in lines])
        lowered = fold(text)
    if "\\u" in lowered or "\\x" in lowered:
        lowered = fold(unescaped(text))
    if any(w in lowered for w in SETTING_KEYS):
        rid, lv, lb = APPROVE[:3]
        for n, found in split_settings(lines, lowered):
            if n not in approved:
                rep.add(lv, rid, lb, p, n, t("why." + rid), found)
    return logical


ESCAPED = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([\"'/\\]))")


def _plain(m):
    if m.group(3) is not None:
        return m.group(3)
    cp = int(m.group(1) or m.group(2), 16)
    return chr(cp) if cp >= 0x20 else " "


def unescaped(text):
    """The text with the escapes of a JSON or script string undone: a backslash before a
    quote, a slash or a backslash, and \\u0041 or \\x41 for a character. A command written
    in hooks.json reaches the shell without them."""
    return ESCAPED.sub(_plain, text)


def is_link(p):
    """Symbolic link or Windows junction: both can point outside the folder."""
    try:
        return p.is_symlink() or p.is_junction()
    except OSError:
        return True


def odd_name(p):
    """Windows drops a dot or space at the end of a name: opening "run.sh." reads "run.sh", and
    listing the folder "foo." lists "foo". What the name really holds cannot be read by path."""
    return sys.platform == "win32" and p.name.endswith((".", " "))


def has_bom(data):
    return data[:2] in BOM16 or data[:4] in BOM32


BREAK = re.compile(r"(\r\0*\n|\n|\r)")  # NUL bytes between CR and LF: one line break, removed or not
BREAK_B = re.compile(BREAK.pattern.encode("ascii"))


def readings(pieces, seps):
    """The readings of one decoded text, each a list of (line number, line).
    pieces, seps: the text cut at its line breaks.

    - NUL: removed (bash skips it, so "cu\0rl" runs curl; it also makes ASCII text in UTF-16
      and UTF-32 read as itself), as a space (cmd and PowerShell end the word there, so
      "powershell\0x" runs powershell), and as the end of the line (zsh drops what follows it
      on that line, so "| python\0 3 -m json.tool" runs python on what was fetched).
    - A carriage return that no line feed follows: a line break (PowerShell), and removed (cmd,
      and bash on Windows, so "cu\rrl" runs curl). The joined line keeps the number of its
      first part.

    A line has the same number in every reading, so two readings can be compared line by line."""
    kinds = [[piece.replace("\0", "") for piece in pieces]]
    if any("\0" in piece for piece in pieces):
        kinds.append([piece.replace("\0", " ") for piece in pieces])
        kinds.append([piece.split("\0", 1)[0] for piece in pieces])
    out = [list(enumerate(lines, 1)) for lines in kinds]
    if "\r" in seps:
        for lines in kinds:
            joined, parts = [], []
            for i, line in enumerate(lines):
                parts.append(line)
                if i == len(seps) or seps[i] != "\r":
                    joined.append((i + 2 - len(parts), "".join(parts) if len(parts) > 1 else line))
                    parts = []
            out.append(joined)
    return out


def views(data):
    """Every reading of the bytes of one file: a list of (readings, lines of the first
    encoding), one for each encoding. Programs differ in how they read the same bytes, so
    every reading is scanned and a finding in any of them counts.

    Encoding: UTF-8, and for a file that starts with a UTF-16 or UTF-32 byte order mark that
    encoding first. What follows the mark need not be in that encoding: bash and cmd complain
    about the first line and run the rest.

    Each encoding numbers its own lines. The bytes of some letters hold 0x0A or 0x0D, so the
    same text has more lines as UTF-8 than as UTF-16. To tell that two findings are about the
    same line, the second item gives, for each line of that encoding, the number of the line
    of the first encoding that holds its first byte (None for the first encoding itself)."""
    marks = [(BOM32, "utf-32", 4), (BOM16, "utf-16", 2)]
    wide = [(name, width) for boms, name, width in marks if data[:width] in boms]
    if not wide:
        parts = BREAK.split(data.decode("utf-8", errors="replace"))
        return [(readings(parts[0::2], parts[1::2]), None)]
    out, starts, unit = [], None, 0
    for name, width in wide:
        parts = BREAK.split(data.decode(name, errors="replace"))
        sizes = [len(part.encode(name + "-le", "surrogatepass")) for part in parts]
        if starts is None:  # where each line of the first encoding starts, in bytes
            starts, unit, at = [], width, width
            for i in range(0, len(sizes), 2):
                starts.append(at)
                at += sizes[i] + (sizes[i + 1] if i + 1 < len(sizes) else 0)
            same = None
        else:
            leads = [min(len(piece) - len(piece.lstrip("\0")), (unit - width) // width) * width for piece in parts[0::2]]
            same = same_lines(starts, sizes, width, leads)
        out.append((readings(parts[0::2], parts[1::2]), same))
    parts = BREAK_B.split(data)
    leads = [min(len(piece) - len(piece.lstrip(b"\0")), unit - 1) for piece in parts[0::2]]
    same = same_lines(starts, [len(part) for part in parts], 0, leads)
    out.append((readings([piece.decode("utf-8", errors="replace") for piece in parts[0::2]],
                         [sep.decode("ascii") for sep in parts[1::2]]), same))
    return out


def same_lines(starts, sizes, at, leads):
    """For each line of another encoding, the number of the line of the first encoding
    (starts: its line starts, in bytes) that holds the first byte of that line.
    sizes: bytes of line, break, line, ...; the first line starts at byte `at`.
    leads: NUL bytes at the start of each line that are the rest of a wide line break."""
    numbers, k = [0], 0  # numbers[n] for line n
    for i, size in enumerate(sizes):
        if i % 2 == 0:
            while k + 1 < len(starts) and starts[k + 1] <= at + leads[i // 2]:
                k += 1
            numbers.append(k + 1)
        at += size
    return numbers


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
                descend = p.is_dir() and not is_link(p) and p.name not in DEP_DIRS and not odd_name(p)
            except OSError:
                descend = False
            if descend:
                stack.append(p)


def scan(root: Path):
    if sys.version_info < (3, 12):  # Path.is_junction, Path.walk: on 3.11 a junction was followed without a word
        raise RuntimeError(t("sg.python"))
    rep = Report(root)
    failed = []
    for p in walk(root, failed):
        try:
            scan_path(rep, root, p)
        except Exception as e:  # one unreadable or hostile file must not hide what the others show
            unreadable(rep, p, type(e).__name__)
    for d in failed:  # nothing under it was scanned
        unreadable(rep, d, "folder")
    for (path, rule, level, label), n in list(rep.count.items()):
        if n > MAX_PER_RULE:
            rel = path.relative_to(root).as_posix() if path != root else "."
            rep.findings.append({"level": level, "rule": rule, "label": label, "where": f"{clean(rel)}:0",
                                 "why": t("why.MORE", n=n - MAX_PER_RULE),
                                 "detail": rep.rest[path, rule, level, label].hexdigest()[:16]})
    return rep


def scan_path(rep, root, p):
    # After the name checks: a name that cannot even be looked at (no search permission on its
    # folder, a path longer than the system allows) raises at lstat() and is reported as
    # UNREADABLE by scan(), not as a link.
    hidden = invisible_hits(p.name)
    if hidden:  # "run" + U+202E + "gnp.sh" is listed as "runhs.png"
        rep.add("BLOCK", "INVISIBLE-UNICODE", "LLM01 / Rules File Backdoor", p, 0, t("why.INVISIBLE-UNICODE.name"),
                " ".join(sorted(set(hidden))))
    if odd_name(p):  # before anything is opened or listed under this name
        unreadable(rep, p, "name")
        return
    p.lstat()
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
    name = p.name.lower()  # names are matched without case: Windows and macOS find "Hooks.json" as hooks.json
    if rel.lower().startswith("bin/"):
        rep.add("WARN", "BIN-PATH", "ASI04", p, 0, t("why.BIN-PATH"))
    kind, data = load(p, ext)
    if kind == "binary":
        rep.add("WARN", "BINARY", "ATLAS T0010", p, 0, t("why.BINARY"))
    if data is None:
        return
    if size > MAX_TEXT_BYTES:
        rep.add("WARN", "OVERSIZE", "scanner evasion", p, 0, t("why.OVERSIZE", kb=size // 1024))
    if b"\0" in data and not has_bom(data) and not (name in QUIET_NUL and data.startswith(QUIET_NUL[name])):
        rep.add("WARN", "NUL-BYTE", "scanner evasion", p, 0, t("why.NUL-BYTE"))
    if name in ("hooks.json", ".mcp.json"):
        rep.add("WARN", "AUTO-RUN", "ASI04", p, 0, t("why.AUTO-RUN"))
    if name == "package.json":
        scan_npm_manifest(rep, p, bundled=False)
    elif name == "package-lock.json":
        scan_lockfile(rep, p)
        if p.name == name:
            return  # machine-generated; checked structurally above
        # "Package-Lock.json" is the lock file only where names have no case, so it is read as text too
    reqs = re.fullmatch(r"requirements.*\.txt", name) is not None

    # Every reading is scanned into a report of its own. A finding is listed unless a reading
    # before it gave the same rule on the same line at the same or a higher level: the line
    # is what the user is sent to read. Between two encodings the line is the line of the
    # first encoding that holds the same bytes, and the matched text must be the same too,
    # because one of the two is often not text at all in that encoding.
    kept, own, across, counts, rests, first = [], {}, {}, {}, {}, True
    for d, (group, same) in enumerate(views(data)):
        known = None
        for lines in group:
            other = Report(rep.root)
            if reqs:
                scan_python_reqs(other, p, lines if known is None else [e for e in lines if e not in known[0]])
            logical = scan_text(other, p, lines, known)
            if known is None and len(group) > 1:
                known = (set(lines), set(logical))
            new = []
            for f, line in zip(other.findings, other.lines):
                rank = RANK[f["level"]]
                there = (f["rule"], same[line] if same else line, f["detail"])
                if own.get((d, f["rule"], line), 0) < rank and all(r < rank for e, r in across.get(there, {}).items() if e != d):
                    new.append((f, line, there, rank))
            for f, line, there, rank in new:  # after the reading: it may hold several findings of one rule on one line
                own[d, f["rule"], line] = max(own.get((d, f["rule"], line), 0), rank)
                across.setdefault(there, {})[d] = max(across.get(there, {}).get(d, 0), rank)
                kept.append(f)
            for key, n in other.count.items():
                counts[key] = max(counts.get(key, 0), n)
            for key, left_out in other.rest.items():
                rests.setdefault(key, hashlib.sha256()).update(left_out.digest())
            rep.urls |= other.urls if first else {u for u in other.urls if "\ufffd" not in u}
            first = False
    # The limit for one rule in one file holds for the readings taken together.
    shown = {}
    for f in kept:
        key = (p, f["rule"], f["level"], f["label"])
        shown[key] = shown.get(key, 0) + 1
        if shown[key] <= MAX_PER_RULE:
            rep.findings.append(f)
            rep.lines.append(0)
        else:
            rests.setdefault(key, hashlib.sha256()).update(f["detail"].encode("utf-8", "backslashreplace") + b"\n")
    for key in rests:  # the readings overlap, so the number left out is the least it can be
        rep.count[key] = max(counts.get(key, 0), shown.get(key, 0))
        rep.rest[key] = rests[key]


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
