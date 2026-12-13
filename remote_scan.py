"""remote_scan: fetch what a remote skill/plugin install would download, scan it, keep the scanned copy.

Usage:
  python -I remote_scan.py plugin <name@marketplace> [--json]
  python -I remote_scan.py marketplace <owner/repo[#ref|@ref] | git URL | local dir> [--json]
  python -I remote_scan.py skills <owner/repo[@ref] | GitHub/GitLab URL [/tree/<ref>/<path>] | git URL | local dir> [--json]
  python -I remote_scan.py git <git URL> [--ref REF] [--path SUBDIR] [--json]

Fetching uses git only, with credentials, hooks, symlinks, LFS and the ext/file protocols turned off.
ssh addresses are refused (git would sign in with your keys). Nothing from the target is executed. Scanned copies are kept in ~/.skill-guard/scanned/ so that the
install can be done from the exact copy that was scanned.
Exit code: 0 PASS, 1 WARN, 2 BLOCK, 3 UNSCANNED (source type not fetchable here), 64 usage, 65 fetch failed,
70 the scan itself failed (no verdict).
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
from i18n import t  # noqa: E402

HOME = Path.home()
PLUGINS_ROOT = Path(os.environ.get("CLAUDE_CODE_PLUGIN_CACHE_DIR") or HOME / ".claude" / "plugins")
STORE = HOME / ".skill-guard" / "scanned"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SAFE_NAME = re.compile(r"[\w.-]+(?: [\w.-]+)*")  # a folder name that is safe to print inside a command
# PowerShell also ends a single-quoted string at the typographic quotes
_PS_UNSAFE = re.compile("['‘’‚‛\\x00-\\x1f\\x7f]")


class UsageError(Exception):
    pass


class FetchError(Exception):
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
    """Refuse URL forms that can run commands, read local files or sign in as the user."""
    if not isinstance(url, str) or not url or url.startswith("-") or re.search(r"[\s\x00-\x1f\x7f]", url):
        raise UsageError(t("rs.bad_url", url=repr(url)))
    if url.lower().startswith(("ext::", "fd::")) or "::" in url.split("/")[0]:
        raise UsageError(t("rs.exec_transport", url=url))
    if url.lower().startswith("file:"):
        if not allow_file:
            raise UsageError(t("rs.file_url", url=url))
        return url
    if re.match(r"^ssh://", url, re.I) or re.match(r"^[\w.-]+@[\w.-]+:", url):
        raise UsageError(t("rs.ssh_url", url=url))  # ssh uses the user's keys: "credentials off" would not hold
    if re.match(r"^(https?|git)://", url, re.I):
        return url
    raise UsageError(t("rs.not_git", url=url))


def check_ref(value):
    """A ref or commit is passed to git as an argument, so it must not read as an option."""
    if not isinstance(value, str) or value.startswith("-") or re.search(r"[\s\x00-\x1f\x7f]", value):
        raise UsageError(t("rs.bad_ref", ref=repr(value)))
    return value


def check_subpath(sub):
    """A folder inside the fetched repository: relative and without `..`. Returns it normalised."""
    if not isinstance(sub, str):
        raise UsageError(t("rs.subpath_outside", path=repr(sub)))
    parts = [x for x in re.split(r"[\\/]+", sub) if x not in ("", ".")]
    if sub.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", sub) or ".." in parts:
        raise UsageError(t("rs.subpath_outside", path=sub))
    return "/".join(parts)


def ps_quote(text):
    """Single-quoted PowerShell literal (no $(...) expansion), or None when the text could end the quotes."""
    text = str(text)
    return None if _PS_UNSAFE.search(text) else f"'{text}'"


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
    plan.unscanned_reason = t("rs.market_url")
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
    plan.unscanned_reason = t("rs.unsupported_form")
    return plan


def plan_plugin(spec, plugins_root=PLUGINS_ROOT):
    name, at, market = spec.partition("@")
    if not at or not name or not market:
        raise UsageError(t("rs.plugin_form"))
    plan = Plan("plugin", spec, name=name)
    known_file = plugins_root / "known_marketplaces.json"
    try:
        known = json.loads(known_file.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        known = None
    if not isinstance(known, dict):
        raise UsageError(t("rs.known_unreadable", path=known_file))
    if market not in known:
        raise UsageError(t("rs.market_missing", market=market))
    location = known[market].get("installLocation") if isinstance(known[market], dict) else None
    if not isinstance(location, str) or not location:
        raise UsageError(t("rs.unreadable", path=known_file))
    root = Path(location)
    mfile = root / ".claude-plugin" / "marketplace.json"
    try:
        manifest = json.loads(mfile.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        manifest = None
    if not isinstance(manifest, dict):
        raise UsageError(t("rs.unreadable", path=mfile))
    plugins = manifest.get("plugins")
    entry = next((e for e in (plugins if isinstance(plugins, list) else [])
                  if isinstance(e, dict) and e.get("name") == name), None)
    if entry is None:
        raise UsageError(t("rs.plugin_missing", market=market, name=name))
    for key in ("headersHelper",):
        if key in entry:
            plan.notes.append(t("rs.entry_key", key=key, value=entry[key]))
    src = entry.get("source")
    metadata = manifest.get("metadata")
    plugin_root = metadata.get("pluginRoot") if isinstance(metadata, dict) else ""
    plugin_root = plugin_root if isinstance(plugin_root, str) else ""
    if isinstance(src, str):
        # without a pluginRoot a bare "plugins/x" is relative to the marketplace root
        rel = src if src.startswith(".") or not plugin_root else f"{plugin_root.rstrip('/')}/{src}"
        target = (root / rel).resolve()
        if root.resolve() not in target.parents and target != root.resolve():
            raise UsageError(t("rs.rel_outside", src=src))
        plan.method, plan.local = "local", str(target)
        plan.notes.append(t("rs.scanned_in_place"))
        return plan
    if not isinstance(src, dict):
        raise UsageError(t("rs.unknown_source", src=repr(src)))
    kind = src.get("source")
    plan.ref, plan.sha = check_ref(src.get("ref") or ""), check_ref(src.get("sha") or "")
    if kind == "github":
        repo = src.get("repo")
        if not isinstance(repo, str) or not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
            raise UsageError(t("rs.unknown_source", src=repr(src)))
        plan.url = f"https://github.com/{repo}.git"
    elif kind == "url":
        plan.url = check_git_url(src.get("url") or "")
    elif kind == "git-subdir":
        u = src.get("url") or ""
        short = github_shorthand(u) if isinstance(u, str) and "://" not in u else None
        plan.url = short[0] if short else check_git_url(u)
        plan.subpath = check_subpath(src.get("path") or "")
    elif kind == "command":
        plan.method = "none"
        plan.unscanned_reason = t("rs.command_source", command=src.get("command", ""))
    else:
        plan.method = "none"
        plan.unscanned_reason = t("rs.unsupported_kind", kind=kind)
    if plan.method == "git" and not SHA_RE.match(plan.sha.lower()):
        plan.notes.append(t("rs.not_pinned"))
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
    check_ref(ref)
    check_ref(sha)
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
            raise FetchError(t("rs.git_failed", args=args[0], err=r.stderr.strip()[:300]))
        return r.stdout

    try:
        dest.mkdir(parents=True)
        git("init", "-q", str(dest))
        git("remote", "add", "origin", url, cwd=dest)
        want = sha or ref or "HEAD"
        git("fetch", "-q", "--depth", "1", "--no-tags", "--", "origin", want, cwd=dest)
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
    # Folder names come from the fetched repository and end up in a command the user pastes:
    # single quotes only (PowerShell expands $(...) inside double quotes), and no command at all
    # for a name outside SAFE_NAME.
    hints = []
    if plan.kind == "skills":
        skills = sorted({p.parent for p in scan_dir.rglob("SKILL.md") if ".git" not in p.relative_to(scan_dir).parts})
        for d in skills[:10]:
            parts = d.relative_to(scan_dir).parts
            if parts:
                name = d.name
            elif plan.method == "git" and not plan.subpath:  # SKILL.md at the repository root: the folder is "repo"
                name = slug(re.sub(r"\.git$", "", plan.url.rstrip("/").rsplit("/", 1)[-1]))
            else:
                name = scan_dir.name
            quoted = ps_quote(d)
            if (quoted is None or not all(SAFE_NAME.fullmatch(x) for x in parts) or not SAFE_NAME.fullmatch(name)
                    or not name.strip(".")):
                hints.append(t("rs.unsafe_name", name=skill_guard.clean(name)))
                continue
            hints.append(f"Copy-Item -Recurse -LiteralPath {quoted} -Destination (Join-Path $HOME '.claude\\skills\\{name}')")
            if (d / ".git").exists():
                hints.append(t("rs.hint_root_git"))
        if not skills:
            hints.append(t("rs.no_skill_md"))
    elif plan.kind == "marketplace":
        quoted = ps_quote(scan_dir)
        hints.append(f"claude plugin marketplace add {quoted}" if quoted
                     else t("rs.unsafe_name", name=skill_guard.clean(scan_dir)))
        hints.append(t("rs.hint_market_local"))
    elif plan.kind == "plugin" and plan.method == "git" and store_dir is not None:
        market = f"sg-{slug(plan.name)}"
        mdir = store_dir / ".claude-plugin"
        mdir.mkdir(exist_ok=True)
        sub = check_subpath(plan.subpath)
        rel = "./repo" + (f"/{sub}" if sub else "")
        (mdir / "marketplace.json").write_text(json.dumps({
            "name": market, "owner": {"name": "skill-guard (local scanned copy)"},
            "plugins": [{"name": plan.name, "source": rel, "description": f"Scanned copy of {plan.spec}"}],
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        quoted = ps_quote(store_dir)
        if quoted and SAFE_NAME.fullmatch(plan.name):
            hints.append(f"claude plugin marketplace add {quoted}")
            hints.append(f"claude plugin install {plan.name}@{market}")
            hints.append(t("rs.hint_scanned_copy"))
        else:
            hints.append(t("rs.unsafe_name", name=skill_guard.clean(plan.name)))
    elif plan.kind == "plugin":
        hints.append(f"claude plugin install {plan.spec}")
    return hints


def marketplace_overview(scan_dir: Path):
    """For a marketplace: list plugin entries that fetch from elsewhere or run commands."""
    mfile = scan_dir / ".claude-plugin" / "marketplace.json"
    try:
        manifest = json.loads(mfile.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        manifest = None
    plugins = manifest.get("plugins", []) if isinstance(manifest, dict) else None
    if not isinstance(plugins, list):
        return [t("rs.no_market_json")]
    remote, commands = [], []
    for e in plugins:
        src = e.get("source") if isinstance(e, dict) else None
        if isinstance(src, dict):
            if src.get("source") == "command":
                commands.append(f"{e.get('name')}: {src.get('command')}")
            else:
                remote.append(e.get("name"))
    out = [t("rs.market_overview", total=len(plugins), remote=len(remote))]
    out += [t("rs.market_command", entry=c) for c in commands]
    return out


def run(plan: Plan, allow_file=False, store=STORE):
    res = {"kind": plan.kind, "spec": plan.spec, "notes": list(plan.notes)}
    if plan.method == "none":
        res.update(verdict="UNSCANNED", reason=plan.unscanned_reason)
        return res
    store_dir = None
    sha_mismatch = False
    if plan.method == "local":
        scan_dir = Path(plan.local)
        if not scan_dir.is_dir():
            raise UsageError(t("rs.no_folder", path=scan_dir))
        res["commit"] = ""
        links = []
    else:
        pinned = check_ref(plan.sha)
        if re.fullmatch(r"[0-9A-Fa-f]{40}", pinned):
            pinned = pinned.lower()  # the same commit, however it is written
        sub = check_subpath(plan.subpath)  # before anything is fetched
        store.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="fetch-", dir=store))
        try:
            head, links = git_fetch(plan.url, plan.ref, pinned, tmp / "repo", allow_file)
        except Exception:
            _rmtree(tmp)
            raise
        store_dir = store / f"{slug(plan.spec)}-{head[:12]}"
        if store_dir.exists():
            _rmtree(store_dir)
        tmp.rename(store_dir)
        res["commit"] = head
        if pinned and head != pinned:
            sha_mismatch = True
            res["notes"].append(t("rs.sha_mismatch", pinned=pinned[:12], head=head[:12]))
        elif plan.kind == "plugin" and SHA_RE.match(pinned):
            res["notes"].append(t("rs.pinned_same", spec=plan.spec))
        repo = (store_dir / "repo").resolve()
        scan_dir = (repo / sub).resolve() if sub else repo
        if scan_dir != repo and repo not in scan_dir.parents:
            raise UsageError(t("rs.subpath_outside", path=plan.subpath))
        if not scan_dir.is_dir():
            raise UsageError(t("rs.no_subpath", path=plan.subpath))
    report = skill_guard.result(scan_dir)
    for link in links:
        report["findings"].append({"level": "WARN", "rule": "SYMLINK", "label": "ATLAS T0010", "where": f"{link}:0",
                                   "why": t("why.SYMLINK.repo"), "detail": ""})
        if report["verdict"] == "PASS":
            report["verdict"] = "WARN"
    if sha_mismatch:
        report["verdict"] = "BLOCK"
    res.update(verdict=report["verdict"], scanned=str(scan_dir), findings=report["findings"], urls=report["urls"])
    if plan.kind == "marketplace":
        res["notes"] += marketplace_overview(scan_dir)
    res["install"] = install_hints(plan, scan_dir, store_dir)
    return res


def build_plan(argv):
    args, opts, i = [], {}, 0
    while i < len(argv):
        a = argv[i]
        if a in ("--ref", "--path"):  # "--ref X": the next token is the value, whatever it looks like
            if i + 1 >= len(argv):
                raise UsageError(__doc__)
            opts[a] = argv[i + 1]
            i += 1
        elif a.startswith(("--ref=", "--path=")):
            opts[a.split("=", 1)[0]] = a.split("=", 1)[1]
        elif a == "--json":
            opts[a] = True
        elif a.startswith("--"):
            raise UsageError(__doc__)
        else:
            args.append(a)
        i += 1
    if len(args) != 2:
        raise UsageError(__doc__)
    kind, spec = args
    if kind != "git" and ("--ref" in opts or "--path" in opts):
        raise UsageError(__doc__)  # an option that would be ignored is an error, not a silent no-op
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
    skill_guard.utf8_output()
    clean = skill_guard.clean  # notes and reasons quote text from the target
    try:
        plan, opts = build_plan(argv[1:])
        res = run(plan)
    except UsageError as e:
        print("\n".join(clean(line) for line in str(e).split("\n")), file=sys.stderr)
        return 64
    except (FetchError, subprocess.TimeoutExpired, OSError) as e:
        print(t("rs.fetch_failed", err=clean(e)[:400]), file=sys.stderr)
        return 65
    except Exception as e:  # exit 1 would read as WARN: say that there is no verdict
        print("remote_scan: " + t("sg.crash", err=f"{type(e).__name__}: {clean(e)[:200]}"), file=sys.stderr)
        return 70
    if "--json" in opts:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(clean(f"[{res['verdict']}] {res['kind']} {res['spec']}"))
        if res.get("reason"):
            print(clean(f"  {res['reason']}"))
        if res.get("commit"):
            print(t("rs.commit", commit=res["commit"]))
        if res.get("scanned"):
            print(clean(t("rs.scanned", path=res["scanned"])))
        for f in sorted(res.get("findings", []), key=lambda f: -skill_guard.RANK[f["level"]]):
            print(f"  {f['level']:5} {f['rule']:17} {f['where']:32} {f['why']}")
            if f["detail"]:
                print(f"        └ {f['detail']}")
        for n in res["notes"]:
            print(clean(t("rs.note", note=n)))
        if res.get("install"):
            print(t("rs.install_from"))
            for h in res["install"]:
                print(clean(f"    {h}"))
    return {"PASS": 0, "WARN": 1, "BLOCK": 2, "UNSCANNED": 3}[res["verdict"]]


if __name__ == "__main__":
    sys.exit(main(sys.argv))
