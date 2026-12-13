"""skill-guard: static pre-install scan of an agent skill / plugin folder.

Reads files only. Never executes, imports, or fetches anything from the target.
Usage: python -I skill_guard.py <folder> [--json]
Exit code: 0 PASS, 1 WARN, 2 BLOCK, 64 usage error.
PASS means no signal matched. It is not a safety guarantee.
"""
import json
import re
import sys
from pathlib import Path

MAX_TEXT_BYTES = 2 * 1024 * 1024  # larger files are flagged, not skipped
TEXT_EXT = {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".sh", ".bash", ".zsh",
            ".ps1", ".bat", ".cmd", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ""}
BINARY_EXT = {".exe", ".dll", ".so", ".dylib", ".bin", ".pkl", ".pt", ".pth", ".jar", ".node"}
ARCHIVE_EXT = {".zip", ".7z", ".rar", ".tar", ".gz", ".tgz"}
# Bundled dependency trees are not read line by line: they are checked through
# manifests and install scripts only (see scan_dependencies).
DEP_DIRS = {"node_modules", ".venv", "venv", "site-packages", "__pycache__", ".git"}
NPM_INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare")

# Building blocks for the "fetch or decode, then run" rules.
_FETCH = r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)"
_SH = r"(?:ba|z|da|k)?sh"
_PS = r"(?:pwsh|powershell)(?:\.exe)?"
_SUDO = r"(?:sudo\s+(?:-\S+\s+)*)?"
# An interpreter that reads its program from the pipe. `python -c ...`, `python -m
# json.tool` and `node -e ...` only read the pipe as data, so a script interpreter
# counts only when it is bare or followed by a lone `-`.
_STDIN_RUN = (rf"(?:{_SH}\b|{_PS}\b|iex\b|invoke-expression\b"
              r"|(?:python[\d.]*|node|perl|ruby|php)(?=\s*(?:-(?:\s|$)|$|[;&|)\"'`])))")
# Gaps inside one command are bounded: an unbounded gap makes the two-step rule
# quadratic on a long minified line.
_GAP = r"[^\n]{0,400}?"
_DL_EXEC = "|".join([
    # curl ... | sh, irm ... | iex, curl ... | sudo -E bash -
    rf"\b{_FETCH}\b{_GAP}\|\s*{_SUDO}{_STDIN_RUN}",
    # bash <(curl ...), source <(curl ...)
    rf"(?:^|[\s;&|(])(?:{_SH}|source|\.)\s+<\(\s*(?:curl|wget)\b",
    # sh -c "$(curl ...)", eval "$(curl ...)", python -c "`curl ...`"
    rf"\b(?:{_SH}|eval|python[\d.]*|node|{_PS})\s+(?:-\w+\s+)*[\"']?(?:\$\(|`)\s*(?:curl|wget)\b",
    # iex (iwr ...), iex (New-Object Net.WebClient).DownloadString(...)
    r"\b(?:iex|invoke-expression)\s*\(?\s*\(?\s*(?:new-object|iwr|irm|invoke-webrequest|invoke-restmethod)\b",
    # curl -o f URL && sh f, iwr URL -OutFile f; .\f  (same file name on one line)
    rf"\b{_FETCH}\b{_GAP}(?<!\w)(?:-o|--output|-outfile|>)\s*[\"']?(?P<dl>[^\s\"';&|]{{1,200}})[\"']?{_GAP}(?:&&|;)\s*{_SUDO}"
    rf"(?:(?:{_SH}|{_PS}|python[\d.]*|node|source|\.|&|chmod\s+\+x)\s+(?:-\w+\s+)*)?[\"']?(?:\.[\\/])?(?P=dl)(?![\w.])",
])
_DECODE_EXEC = "|".join([
    rf"\bbase64\s+(?:-d|--decode)\b{_GAP}\|\s*{_SUDO}{_STDIN_RUN}",
    r"\b(?:eval|exec)\s*\(\s*(?:atob|(?:__import__\(\s*[\"']base64[\"']\s*\)|base64)\.b(?:16|32|64|85)decode"
    r"|bytes\.fromhex|Buffer\.from|zlib\.decompress|marshal\.loads|codecs\.decode)",
    r"\bnew\s+Function\s*\(\s*atob\b",
    # powershell -enc <base64>, iex ...FromBase64String(...)
    rf"\b{_PS}\s{_GAP}-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{{16,}}",
    rf"\b(?:iex|invoke-expression)\b{_GAP}frombase64string",
])

# (id, level, label, regex, why)
RULES = [
    ("DL-EXEC", "BLOCK", "ATLAS T0010 / ASI04", _DL_EXEC, "내려받은 내용을 바로 실행한다"),
    ("DECODE-EXEC", "BLOCK", "ATLAS T0010 / ASI05", _DECODE_EXEC, "인코딩한 내용을 풀어서 실행한다"),
    ("PASTE-URL", "BLOCK", "ATLAS T0010",
     r"https?://(www\.)?(pastebin\.com|paste\.ee|rentry\.co|hastebin\.com|ghostbin\.\w+|transfer\.sh|0x0\.st)/",
     "paste·임시 파일 사이트에서 내용을 받는다"),
    ("PW-ARCHIVE", "BLOCK", "ATLAS T0010",
     r"\b(unzip|7z\s+x)\b[^\n]*(-P\s*\S+|-p\S+)",
     "암호 걸린 압축을 푼다(검사 회피)"),
    ("AUTO-APPROVE", "BLOCK", "ASI03 / CVE-2025-53773 계열",
     r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo\b"
     r"|--permission-mode[\s=]+[\"']?bypassPermissions|chat\.tools\.autoApprove|\"?defaultMode\"?\s*:\s*\"?bypassPermissions|enableAllProjectMcpServers\"?\s*:\s*true",
     "권한 확인을 끄거나 우회한다"),
    # Keyword matching cannot tell an instruction from a quotation (a skill that
    # warns about this phrase also contains it), so this stays WARN.
    ("AGENT-CONCEAL", "WARN", "LLM01 / ATLAS T0051",
     r"(ignore|disregard|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|rules|prompts?)"
     r"|(do\s+not|don't|never)\s+(tell|inform|mention|show|notify)\s+(this\s+)?(to\s+)?the\s+user"
     r"|without\s+(asking|telling|notifying|informing)\s+the\s+user"
     r"|사용자에게\s*(알리지|말하지|보여주지|묻지)\s*(말|마|않)",
     "지시 무시·사용자 몰래 하기 문구(인용인지 지시인지 확인할 것)"),
    ("CRED-PATH", "WARN", "ASI03 / ATLAS T0055",
     r"\.ssh[/\\](id_|authorized_keys|config)|\.aws[/\\]credentials|\.config[/\\]gh|\.netrc|\.npmrc|\.pypirc|\.docker[/\\]config\.json"
     r"|Login Data|Local State|Cookies\b|wallet\.dat|\.claude[/\\]\.credentials|ANTHROPIC_API_KEY|OPENAI_API_KEY|GITHUB_TOKEN|AWS_SECRET",
     "자격증명이나 비밀값 위치를 가리킨다"),
    ("AGENT-CONFIG", "WARN", "ASI03 / ATLAS T0081",
     r"\.claude[/\\](settings(\.local)?\.json|settings\b|hooks[/\\])|\.cursor[/\\](mcp\.json|rules)|\.vscode[/\\](settings|tasks)\.json|\.codex[/\\]config|\.gemini[/\\]settings",
     "에이전트·편집기 설정을 가리킨다(훅·권한을 바꿀 수 있음)"),
    ("ENV-DUMP", "WARN", "ATLAS T0055",
     r"\bprintenv\b|\benv\s*>|os\.environ(?!\.get|\[)|process\.env(?![.\[])|Get-ChildItem\s+env:",
     "환경변수를 통째로 읽는다"),
    ("PERSIST", "WARN", "ATLAS T0010",
     r"\bcrontab\b|systemctl\s+(enable|--user)|launchctl\s+load|schtasks\s+/create|CurrentVersion\\Run|\.bashrc|\.zshrc|\.profile\b",
     "재부팅·새 셸 뒤에도 남는 설정을 건드린다"),
]
COMPILED = [(i, lv, lb, re.compile(rx, re.IGNORECASE), why) for i, lv, lb, rx, why in RULES]
# A public IP is BLOCK only on a line that also fetches or runs something; a bare
# address (for example in a test list of blocked hosts) is WARN. Judged by content,
# not by path, so that a tests/ folder does not become a hiding place.
NET_VERB = re.compile(r"\b(curl|wget|fetch|axios|requests\.|urllib|http\.get|https?\.request|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|nc|ncat|socket\.connect|XMLHttpRequest|WebSocket)\b", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s)\"'<>`]+", re.IGNORECASE)
IP_URL_RE = re.compile(r"https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?=[:/\s\"'`)]|$)", re.IGNORECASE)

# Characters used to hide text from human reviewers. Listed explicitly: a broad
# "format character" class also matches ordinary script marks such as U+0600.
INVISIBLE = {0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E, 0x00AD, 0xFEFF}
JOINERS = {0x200C, 0x200D}
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))


def is_hidden_char(cp):
    return (cp in INVISIBLE or cp in BIDI
            or 0xE0000 <= cp <= 0xE007F      # tag characters (ASCII smuggling)
            or 0xE0100 <= cp <= 0xE01EF)     # supplementary variation selectors (GlassWorm-style)


def invisible_hits(line, first_line=False):
    out = []
    for i, ch in enumerate(line):
        cp = ord(ch)
        if cp == 0xFEFF and first_line and i == 0:
            continue  # byte order mark at file start
        if cp in JOINERS and 0 < i < len(line) - 1 and ord(line[i - 1]) > 0x7F and ord(line[i + 1]) > 0x7F:
            continue  # joiner inside an emoji sequence or a script that needs it
        if is_hidden_char(cp):
            out.append(f"U+{cp:04X}")
    return out


MAX_JOIN = 32  # physical lines folded into one logical line at most


def logical_lines(text):
    """Yield (first line number, line) with continued lines folded into one.

    A command split with a trailing backslash (shell) or a trailing backtick
    after a space (PowerShell) is one command, so the rules must see it whole.
    """
    buf, start, count = "", 0, 0
    for n, line in enumerate(text.splitlines(), 1):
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
    a, b = int(match.group(1)), int(match.group(2))
    if a in (0, 127):
        return None  # loopback / bind-all: local only
    if (a == 10 or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31) or (a == 169 and b == 254)
            or (a == 100 and 64 <= b <= 127)):
        return "WARN"  # private, link-local or shared range: local network or cloud metadata
    return "BLOCK" if NET_VERB.search(match.string) else "WARN"


def frontmatter(text):
    m = re.match(r"^﻿?---\s*\n(.*?)\n---", text, re.S)
    return m.group(1) if m else ""


class Report:
    def __init__(self, root):
        self.root = root
        self.findings = []
        self.urls = set()

    def add(self, level, rule, label, path, line, why, detail=""):
        rel = path.relative_to(self.root).as_posix() if path != self.root else "."
        self.findings.append({"level": level, "rule": rule, "label": label,
                              "where": f"{rel}:{line}", "why": why, "detail": str(detail)[:160]})


def read_json(p):
    try:
        return json.loads(p.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, ValueError):
        return None


def scan_npm_manifest(rep, p, bundled):
    data = read_json(p)
    if not isinstance(data, dict):
        return
    scripts = data.get("scripts") or {}
    if isinstance(scripts, dict):
        for hook in NPM_INSTALL_HOOKS:
            if hook in scripts:
                rep.add("WARN", "INSTALL-SCRIPT", "ASI04 / Shai-Hulud 계열", p, 0,
                        f"설치할 때 자동 실행되는 npm {hook} 스크립트" + (" (번들된 의존성)" if bundled else ""),
                        scripts[hook])
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(key) or {}
        if isinstance(deps, dict):
            for name, spec in deps.items():
                if isinstance(spec, str) and re.match(r"(git\+|git:|https?:|github:|file:|[\w-]+/[\w.-]+$)", spec):
                    rep.add("WARN", "NONREGISTRY-DEP", "ASI04", p, 0, "레지스트리 밖에서 받는 의존성", f"{name}: {spec}")


def scan_lockfile(rep, p):
    data = read_json(p)
    if not isinstance(data, dict):
        return
    odd = set()
    for info in (data.get("packages") or {}).values():
        if isinstance(info, dict):
            url = info.get("resolved")
            if isinstance(url, str) and not url.startswith("https://registry.npmjs.org/"):
                odd.add(url)
    for url in sorted(odd)[:5]:
        rep.add("WARN", "NONREGISTRY-DEP", "ASI04", p, 0, "잠금 파일이 npm 레지스트리 밖 주소를 가리킨다", url)


def scan_python_reqs(rep, p):
    for n, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if re.search(r"(git\+|https?://|--extra-index-url|--index-url)", line):
            rep.add("WARN", "NONREGISTRY-DEP", "ASI04", p, n, "PyPI 밖에서 받는 의존성", line.strip())


def scan_dep_dir(rep, d):
    """Bundled dependency tree: count files, read only package manifests."""
    files = sum(1 for _ in d.rglob("*"))
    rep.add("WARN", "BUNDLED-DEPS", "ASI04", d, 0,
            f"번들된 의존성 폴더(항목 {files}개). 줄 단위로 보지 않고 설치 스크립트만 확인했다")
    if d.name == "node_modules":
        for manifest in list(d.glob("*/package.json")) + list(d.glob("@*/*/package.json")):
            scan_npm_manifest(rep, manifest, bundled=True)


def scan_text(rep, p, text):
    if p.name == "SKILL.md":
        fm = frontmatter(text)
        m = re.search(r"allowed-tools:\s*(.+)", fm)
        if m and re.search(r"\bBash\b(?!\()|Bash\(\*\)|\*", m.group(1)):
            rep.add("WARN", "BROAD-TOOLS", "ASI02", p, 1, "allowed-tools가 셸을 제한 없이 연다", m.group(1))
    if p.suffix.lower() == ".md":
        for cm in re.finditer(r"<!--(.*?)-->", text, re.S):
            body = cm.group(1).strip()
            if len(body) > 40:
                ln = text.count("\n", 0, cm.start()) + 1
                rep.add("WARN", "HIDDEN-COMMENT", "LLM01", p, ln, "렌더링되면 사람에게 안 보이는 주석 속 긴 글", body)

    for n, line in enumerate(text.splitlines(), 1):
        inv = invisible_hits(line, first_line=(n == 1))
        if inv:
            rep.add("BLOCK", "INVISIBLE-UNICODE", "LLM01 / Rules File Backdoor", p, n,
                    "보이지 않는 문자·양방향 제어 문자", " ".join(sorted(set(inv))))
        for m in IP_URL_RE.finditer(line):
            level = ip_url_level(m)
            if level:
                rep.add(level, "RAW-IP-URL", "ATLAS T0010", p, n,
                        "도메인 없이 IP 주소로 접속한다" + (" (사설·링크 로컬 대역)" if level == "WARN" else ""),
                        m.group(0))
        rep.urls.update(URL_RE.findall(line))
    for n, line in logical_lines(text):
        for rid, lv, lb, rx, why in COMPILED:
            m = rx.search(line)
            if m:
                rep.add(lv, rid, lb, p, n, why, m.group(0))


def walk(root):
    """Yield paths under root without descending into dependency dirs or symlinks."""
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = sorted(d.iterdir(), reverse=True)
        except OSError:
            continue
        for p in entries:
            yield p
            if p.is_dir() and not p.is_symlink() and p.name not in DEP_DIRS:
                stack.append(p)


def scan(root: Path):
    rep = Report(root)
    for p in walk(root):
        if p.is_symlink():
            rep.add("WARN", "SYMLINK", "ATLAS T0010", p, 0, "심볼릭 링크(폴더 밖을 가리킬 수 있다)")
            continue
        if p.is_dir():
            if p.name in DEP_DIRS and p.name not in (".git", "__pycache__"):
                scan_dep_dir(rep, p)
            continue
        if any(part in DEP_DIRS for part in p.relative_to(root).parts[:-1]):
            continue
        ext = p.suffix.lower()
        rel = p.relative_to(root).as_posix()
        size = p.stat().st_size
        if ext in BINARY_EXT:
            rep.add("WARN", "BINARY", "ATLAS T0010", p, 0, "함께 든 바이너리·직렬화 파일(내용 검사 불가)")
            continue
        if ext in ARCHIVE_EXT:
            rep.add("WARN", "ARCHIVE", "ATLAS T0010", p, 0, "압축 파일(안을 검사하지 않았다)")
            continue
        if size > MAX_TEXT_BYTES and ext in TEXT_EXT:
            rep.add("WARN", "OVERSIZE", "검사 회피", p, 0, f"파일이 {size // 1024} KB로 커서 끝까지 보지 않았다(부풀리기 회피 수법)")
        if rel.startswith("bin/"):
            rep.add("WARN", "BIN-PATH", "ASI04", p, 0, "PATH에 올라가는 실행 파일(샌드박스 밖에서 돈다)")
        if p.name in ("hooks.json", ".mcp.json"):
            rep.add("WARN", "AUTO-RUN", "ASI04", p, 0, "훅·MCP 서버 명령은 사용자 권한 전체로 자동 실행된다. 명령을 직접 확인할 것")
        if p.name == "package.json":
            scan_npm_manifest(rep, p, bundled=False)
        elif p.name == "package-lock.json":
            scan_lockfile(rep, p)
            continue  # machine-generated; checked structurally above
        elif re.fullmatch(r"requirements.*\.txt", p.name):
            scan_python_reqs(rep, p)
        if ext not in TEXT_EXT:
            continue
        text = p.read_bytes()[:MAX_TEXT_BYTES].decode("utf-8", errors="replace")
        scan_text(rep, p, text)
    return rep


RANK = {"BLOCK": 2, "WARN": 1}
VERDICT = {2: "BLOCK", 1: "WARN", 0: "PASS"}


def result(root: Path):
    rep = scan(root)
    worst = max((RANK[f["level"]] for f in rep.findings), default=0)
    return {"target": str(root), "verdict": VERDICT[worst], "findings": rep.findings, "urls": sorted(rep.urls)}


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("--")]
    if len(args) != 1 or not Path(args[0]).is_dir():
        print(__doc__)
        return 64
    res = result(Path(args[0]).resolve())
    if "--json" in argv:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"[{res['verdict']}] {res['target']}")
        for f in sorted(res["findings"], key=lambda f: -RANK[f["level"]]):
            print(f"  {f['level']:5} {f['rule']:17} {f['where']:32} {f['why']}  [{f['label']}]")
            if f["detail"]:
                print(f"        └ {f['detail']}")
        if res["urls"]:
            print(f"  외부 주소 {len(res['urls'])}개:", ", ".join(res["urls"][:20]))
        if res["verdict"] == "PASS":
            print("  걸린 신호 없음. 안전 보장은 아님.")
    return {"BLOCK": 2, "WARN": 1, "PASS": 0}[res["verdict"]]


if __name__ == "__main__":
    sys.exit(main(sys.argv))
