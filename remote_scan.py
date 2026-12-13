"""remote_scan: fetch what a remote skill/plugin install would download, scan it, keep the scanned copy.

Usage:
  python -I remote_scan.py plugin <name@marketplace> [--json]
  python -I remote_scan.py marketplace <owner/repo[#ref|@ref] | git URL | local dir> [--json]
  python -I remote_scan.py skills <owner/repo[@ref] | GitHub/GitLab URL [/tree/<ref>/<path>] | git URL | local dir> [--json]
  python -I remote_scan.py git <git URL> [--ref REF] [--path SUBDIR] [--json]

Fetching uses git only, with credentials, hooks, symlinks, LFS and the ext/file protocols turned off.
Nothing from the target is executed. Scanned copies are kept in ~/.skill-guard/scanned/ so that the
install can be done from the exact copy that was scanned.
Exit code: 0 PASS, 1 WARN, 2 BLOCK, 3 UNSCANNED (source type not fetchable here), 64 usage, 65 fetch failed.
"""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # our own folder only (python -I drops it)
import skill_guard  # noqa: E402

HOME = Path.home()
PLUGINS_ROOT = Path(os.environ.get("CLAUDE_CODE_PLUGIN_CACHE_DIR") or HOME / ".claude" / "plugins")
STORE = HOME / ".skill-guard" / "scanned"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


class UsageError(Exception):
    pass


@dataclass
class Plan:
    kind: str                      # plugin / marketplace / skills / git
    spec: str
    method: str = "git"            # git / local / none
    url: str = ""
    ref: str = ""
    sha: str = ""                  # pinned commit expected by the source, if any
    subpath: str = ""
    local: str = ""
    name: str = ""                 # plugin or skill name, for install hints
    notes: list = field(default_factory=list)
    unscanned_reason: str = ""


# ---------- parsing ----------

def check_git_url(url, allow_file=False):
    """Refuse URL forms that can run commands or read local files."""
    if not url or url.startswith("-"):
        raise UsageError(f"쓸 수 없는 주소: {url!r}")
    if url.lower().startswith(("ext::", "fd::")) or "::" in url.split("/")[0]:
        raise UsageError(f"명령을 실행할 수 있는 git 전송 방식이라 거부: {url}")
    if url.lower().startswith("file:"):
        if not allow_file:
            raise UsageError(f"file:// 주소는 거부(로컬 폴더는 경로로 직접 주세요): {url}")
        return url
    if re.match(r"^(https?|ssh|git)://", url, re.I) or re.match(r"^[\w.-]+@[\w.-]+:", url):
        return url
    raise UsageError(f"git 주소로 볼 수 없음: {url}")


def github_shorthand(text):
    m = re.fullmatch(r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:[#@](.+))?", text)
    if not m:
        return None
    return f"https://github.com/{m.group(1)}/{m.group(2)}.git", m.group(3) or ""


def parse_web_url(text):
    """GitHub/GitLab web URL, optionally with /tree/<ref>/<path>. Returns (git url, ref, subpath) or None."""
    m = re.match(r"^https://(github\.com)/([^/]+)/([^/#?]+?)(?:\.git)?(?:/tree/([^/]+)(?:/(.+?))?)?/?$", text)
    if m:
        return f"https://github.com/{m.group(2)}/{m.group(3)}.git", m.group(4) or "", m.group(5) or ""
    m = re.match(r"^https://(gitlab\.com)/(.+?)(?:\.git)?(?:/-/tree/([^/]+)(?:/(.+?))?)?/?$", text)
    if m:
        return f"https://gitlab.com/{m.group(2)}.git", m.group(3) or "", m.group(4) or ""
    return None


def local_dir(text):
    p = Path(os.path.expanduser(text))
    return p.resolve() if p.is_dir() else None


def plan_marketplace(spec):
    plan = Plan("marketplace", spec)
    if (d := local_dir(spec)) is not None:
        plan.method, plan.local = "local", str(d)
        return plan
    if (gh := github_shorthand(spec)) is not None:
        plan.url, plan.ref = gh
        return plan
    if (web := parse_web_url(spec)) is not None:
        plan.url, plan.ref, plan.subpath = web
        return plan
    url, _, ref = spec.partition("#")
    if url.endswith(".git") or "/_git/" in url or re.match(r"^[\w.-]+@[\w.-]+:", url):
        plan.url, plan.ref = check_git_url(url), ref
        return plan
    plan.method = "none"
    plan.unscanned_reason = "marketplace.json 파일 주소(URL 소스)는 여기서 받지 않습니다. 그 파일이 가리키는 플러그인을 하나씩 검사하세요."
    return plan


def plan_skills(spec):
    plan = Plan("skills", spec)
    if (d := local_dir(spec)) is not None:
        plan.method, plan.local = "local", str(d)
        return plan
    if (web := parse_web_url(spec)) is not None:
        plan.url, plan.ref, plan.subpath = web
        return plan
    if (gh := github_shorthand(spec)) is not None:
        plan.url, plan.ref = gh
        return plan
    if spec.endswith(".git") or re.match(r"^[\w.-]+@[\w.-]+:", spec):
        plan.url = check_git_url(spec)
        return plan
    plan.method = "none"
    plan.unscanned_reason = ("이 형식(직접 내려받기, well-known 사이트, Azure Repos 등)은 아직 지원하지 않습니다. "
                             "임시 폴더로 직접 받은 뒤 skill_guard.py로 검사하세요.")
    return plan


def plan_plugin(spec, plugins_root=PLUGINS_ROOT):
    name, at, market = spec.partition("@")
    if not at or not name or not market:
        raise UsageError("플러그인은 name@marketplace 형식으로 주세요.")
    plan = Plan("plugin", spec, name=name)
    known_file = plugins_root / "known_marketplaces.json"
    try:
        known = json.loads(known_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise UsageError(f"{known_file}를 읽지 못했습니다. 마켓플레이스를 먼저 추가했는지 확인하세요.")
    if market not in known:
        raise UsageError(f"추가된 마켓플레이스에 {market}이 없습니다. 먼저 marketplace 검사 후 추가하세요.")
    root = Path(known[market].get("installLocation", ""))
    mfile = root / ".claude-plugin" / "marketplace.json"
    try:
        manifest = json.loads(mfile.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise UsageError(f"{mfile}를 읽지 못했습니다.")
    entry = next((e for e in manifest.get("plugins", []) if e.get("name") == name), None)
    if entry is None:
        raise UsageError(f"{market}에 {name} 플러그인이 없습니다.")
    for key in ("headersHelper",):
        if key in entry:
            plan.notes.append(f"항목에 {key}가 있습니다(받을 때 명령을 실행할 수 있음): {entry[key]}")
    src = entry.get("source")
    plugin_root = (manifest.get("metadata") or {}).get("pluginRoot", "")
    if isinstance(src, str):
        rel = src if src.startswith(("./", ".")) else f"{plugin_root.rstrip('/')}/{src}"
        target = (root / rel).resolve()
        if root.resolve() not in target.parents and target != root.resolve():
            raise UsageError(f"상대 경로가 마켓플레이스 밖을 가리킵니다: {src}")
        plan.method, plan.local = "local", str(target)
        plan.notes.append("마켓플레이스 사본 안의 폴더를 그대로 검사했습니다. 마켓플레이스를 갱신하면 다시 검사하세요.")
        return plan
    if not isinstance(src, dict):
        raise UsageError(f"알 수 없는 source 형식: {src!r}")
    kind = src.get("source")
    plan.ref, plan.sha = src.get("ref", ""), src.get("sha", "")
    if kind == "github":
        plan.url = f"https://github.com/{src.get('repo', '')}.git"
    elif kind == "url":
        plan.url = check_git_url(src.get("url", ""))
    elif kind == "git-subdir":
        u = src.get("url", "")
        plan.url = github_shorthand(u)[0] if github_shorthand(u) and "://" not in u else check_git_url(u)
        plan.subpath = src.get("path", "")
    elif kind == "command":
        plan.method = "none"
        plan.unscanned_reason = f"설치할 때 이 셸 명령을 사용자 권한으로 실행합니다. 명령을 직접 확인하세요: {src.get('command', '')}"
    else:
        plan.method = "none"
        plan.unscanned_reason = f"{kind} 소스는 아직 지원하지 않습니다(git이 아닌 다운로드). 직접 받아 skill_guard.py로 검사하세요."
    if plan.method == "git" and not SHA_RE.match(plan.sha or ""):
        plan.notes.append("마켓플레이스 항목에 커밋 sha가 고정돼 있지 않습니다. 설치 때 다시 받으면 검사한 내용과 다를 수 있습니다.")
    return plan


def plan_git(url, ref="", subpath=""):
    plan = Plan("git", url, url=check_git_url(url), ref=ref, subpath=subpath)
    return plan


# ---------- fetching ----------

def _rmtree(path):
    def onerror(func, p, _exc):
        os.chmod(p, stat.S_IWRITE)
        func(p)
    shutil.rmtree(path, onerror=onerror)


def git_fetch(url, ref, sha, dest: Path, allow_file=False):
    """Shallow-fetch one commit into dest. Returns (commit sha, symlink paths)."""
    check_git_url(url, allow_file)
    empty_hooks = tempfile.mkdtemp(prefix="sg-nohooks-")
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="never", GIT_LFS_SKIP_SMUDGE="1")
    base = ["git", "-c", "credential.helper=", "-c", "protocol.ext.allow=never",
            "-c", f"protocol.file.allow={'always' if allow_file else 'never'}",
            "-c", "core.symlinks=false", "-c", f"core.hooksPath={empty_hooks}", "-c", "core.fsmonitor=false",
            "-c", "submodule.recurse=false"]

    def git(*args, cwd=None):
        r = subprocess.run(base + list(args), cwd=cwd, env=env, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=180)
        if r.returncode != 0:
            raise RuntimeError(f"git {' '.join(args[:2])} 실패: {r.stderr.strip()[:300]}")
        return r.stdout

    try:
        dest.mkdir(parents=True)
        git("init", "-q", str(dest))
        git("remote", "add", "origin", url, cwd=dest)
        want = sha or ref or "HEAD"
        git("fetch", "-q", "--depth", "1", "--no-tags", "origin", want, cwd=dest)
        git("checkout", "-q", "FETCH_HEAD", cwd=dest)
        head = git("rev-parse", "HEAD", cwd=dest).strip()
        links = [line.split("\t", 1)[1] for line in git("ls-tree", "-r", "HEAD", cwd=dest).splitlines()
                 if line.startswith("120000 ")]
        return head, links
    finally:
        shutil.rmtree(empty_hooks, ignore_errors=True)


def slug(text):
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", text).strip("-")[:60] or "target"


# ---------- run ----------

def install_hints(plan, scan_dir: Path, store_dir: Path | None):
    hints = []
    if plan.kind == "skills":
        skills = sorted({p.parent for p in scan_dir.rglob("SKILL.md") if ".git" not in p.parts})
        for d in skills[:10]:
            hints.append(f'Copy-Item -Recurse "{d}" "$HOME\\.claude\\skills\\{d.name}"')
        if not skills:
            hints.append("SKILL.md가 있는 폴더를 찾지 못했습니다.")
    elif plan.kind == "marketplace":
        hints.append(f'claude plugin marketplace add "{scan_dir}"')
        hints.append("로컬 폴더로 추가하면 상대 경로 플러그인은 이 사본에서 그대로 불러옵니다. 원격 소스 플러그인은 설치 전에 plugin 검사를 따로 하세요.")
    elif plan.kind == "plugin" and plan.method == "git" and store_dir is not None:
        market = f"sg-{slug(plan.name)}"
        mdir = store_dir / ".claude-plugin"
        mdir.mkdir(exist_ok=True)
        rel = "./repo" + (f"/{plan.subpath.strip('/')}" if plan.subpath else "")
        (mdir / "marketplace.json").write_text(json.dumps({
            "name": market, "owner": {"name": "skill-guard (local scanned copy)"},
            "plugins": [{"name": plan.name, "source": rel, "description": f"Scanned copy of {plan.spec}"}],
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        hints.append(f'claude plugin marketplace add "{store_dir}"')
        hints.append(f"claude plugin install {plan.name}@{market}")
        hints.append("검사한 이 사본으로 설치합니다. 원래 마켓플레이스로 설치하면 다시 받은 내용이 들어갑니다.")
    elif plan.kind == "plugin":
        hints.append(f"claude plugin install {plan.spec}")
    return hints


def marketplace_overview(scan_dir: Path):
    """For a marketplace: list plugin entries that fetch from elsewhere or run commands."""
    mfile = scan_dir / ".claude-plugin" / "marketplace.json"
    try:
        manifest = json.loads(mfile.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ["marketplace.json이 없거나 읽지 못했습니다."]
    remote, commands = [], []
    for e in manifest.get("plugins", []):
        src = e.get("source")
        if isinstance(src, dict):
            if src.get("source") == "command":
                commands.append(f"{e.get('name')}: {src.get('command')}")
            else:
                remote.append(e.get("name"))
    out = [f"플러그인 {len(manifest.get('plugins', []))}개 중 원격 소스 {len(remote)}개(이 검사에 포함 안 됨, 설치 전 plugin 검사 필요)."]
    out += [f"설치 때 셸 명령을 실행하는 항목: {c}" for c in commands]
    return out


def run(plan: Plan, allow_file=False, store=STORE):
    res = {"kind": plan.kind, "spec": plan.spec, "notes": list(plan.notes)}
    if plan.method == "none":
        res.update(verdict="UNSCANNED", reason=plan.unscanned_reason)
        return res
    store_dir = None
    if plan.method == "local":
        scan_dir = Path(plan.local)
        if not scan_dir.is_dir():
            raise UsageError(f"폴더가 없습니다: {scan_dir}")
        res["commit"] = ""
        links = []
    else:
        store.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="fetch-", dir=store))
        try:
            head, links = git_fetch(plan.url, plan.ref, plan.sha, tmp / "repo", allow_file)
        except Exception:
            _rmtree(tmp)
            raise
        store_dir = store / f"{slug(plan.spec)}-{head[:12]}"
        if store_dir.exists():
            _rmtree(store_dir)
        tmp.rename(store_dir)
        res["commit"] = head
        if plan.sha and head != plan.sha:
            res["notes"].append(f"고정된 sha({plan.sha[:12]})와 받은 커밋({head[:12]})이 다릅니다.")
        elif plan.kind == "plugin" and SHA_RE.match(plan.sha or ""):
            res["notes"].append(f"마켓플레이스 항목이 이 커밋에 고정돼 있어 원래 명령(claude plugin install {plan.spec})으로 설치해도 같은 내용이 들어갑니다(항목이 바뀌지 않는 한).")
        scan_dir = store_dir / "repo" / plan.subpath if plan.subpath else store_dir / "repo"
        if not scan_dir.is_dir():
            raise UsageError(f"리포 안에 {plan.subpath} 폴더가 없습니다.")
    report = skill_guard.result(scan_dir)
    for link in links:
        report["findings"].append({"level": "WARN", "rule": "SYMLINK", "label": "ATLAS T0010", "where": f"{link}:0",
                                   "why": "리포에 심볼릭 링크로 저장된 항목(폴더 밖을 가리킬 수 있다)", "detail": ""})
        if report["verdict"] == "PASS":
            report["verdict"] = "WARN"
    if any("다릅니다" in n for n in res["notes"]):
        report["verdict"] = "BLOCK"
    res.update(verdict=report["verdict"], scanned=str(scan_dir), findings=report["findings"], urls=report["urls"])
    if plan.kind == "marketplace":
        res["notes"] += marketplace_overview(scan_dir)
    res["install"] = install_hints(plan, scan_dir, store_dir)
    return res


def build_plan(argv):
    args = [a for a in argv if not a.startswith("--")]
    opts = {a.split("=", 1)[0]: (a.split("=", 1)[1] if "=" in a else True) for a in argv if a.startswith("--")}
    # support "--ref X" / "--path X" as two tokens
    for key in ("--ref", "--path"):
        if key in argv:
            i = argv.index(key)
            if i + 1 < len(argv):
                opts[key] = argv[i + 1]
                if argv[i + 1] in args:
                    args.remove(argv[i + 1])
    if len(args) != 2:
        raise UsageError(__doc__)
    kind, spec = args
    if kind == "plugin":
        return plan_plugin(spec), opts
    if kind == "marketplace":
        return plan_marketplace(spec), opts
    if kind == "skills":
        return plan_skills(spec), opts
    if kind == "git":
        return plan_git(spec, opts.get("--ref", "") or "", opts.get("--path", "") or ""), opts
    raise UsageError(__doc__)


def main(argv):
    try:
        plan, opts = build_plan(argv[1:])
        res = run(plan)
    except UsageError as e:
        print(str(e), file=sys.stderr)
        return 64
    except (RuntimeError, subprocess.TimeoutExpired, OSError) as e:
        print(f"받기 실패: {e}", file=sys.stderr)
        return 65
    if "--json" in opts:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"[{res['verdict']}] {res['kind']} {res['spec']}")
        if res.get("reason"):
            print(f"  {res['reason']}")
        if res.get("commit"):
            print(f"  커밋 {res['commit']}")
        if res.get("scanned"):
            print(f"  검사한 사본: {res['scanned']}")
        for f in sorted(res.get("findings", []), key=lambda f: -skill_guard.RANK[f["level"]]):
            print(f"  {f['level']:5} {f['rule']:17} {f['where']:32} {f['why']}")
            if f["detail"]:
                print(f"        └ {f['detail']}")
        for n in res["notes"]:
            print(f"  참고: {n}")
        if res.get("install"):
            print("  검사한 사본으로 설치:")
            for h in res["install"]:
                print(f"    {h}")
    return {"PASS": 0, "WARN": 1, "BLOCK": 2, "UNSCANNED": 3}[res["verdict"]]


if __name__ == "__main__":
    sys.exit(main(sys.argv))
