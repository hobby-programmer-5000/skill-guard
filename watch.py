"""watch: detect changes to installed skills, plugins, marketplaces, MCP servers and hook settings after install.

Catches "rug pull" style changes: content or config that changes after it was reviewed.
Usage:
  python -I watch.py baseline [--force]     record the current state as reviewed
  python -I watch.py check [--json|--quiet|--hook] compare with the baseline, rescan what changed
  python -I watch.py accept <id>... | --all  mark reviewed changes as the new baseline
  python -I watch.py list
Exit code for check: 0 no change, 1 changed (also when something was removed), 2 changed with a new
BLOCK finding, a new install-time command or a scan that failed, 64 usage / no baseline, 70 watch itself
failed. With --hook the exit code is always 0 and a failure is reported as a message.

Stores only paths, hashes and scan findings in ~/.skill-guard/baseline.json. For MCP servers and
settings it stores one hash per field, never the values (they may hold tokens).
"""
import hashlib
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # our own folder only (python -I drops it)
import skill_guard  # noqa: E402
from i18n import t  # noqa: E402

HOME = Path.home()
SKIP_DIRS = {".git", "__pycache__", ".trash"}
# settings keys that run commands, load code, or widen permissions
SETTINGS_KEYS = ("hooks", "enabledPlugins", "extraKnownMarketplaces", "permissions", "env", "apiKeyHelper",
                 "statusLine", "enableAllProjectMcpServers", "enabledMcpjsonServers", "disabledMcpjsonServers",
                 "defaultMode", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper", "forceLoginMethod")


class Config:
    def __init__(self, home=HOME, store=None):
        self.home = Path(home)
        self.claude = self.home / ".claude"
        self.skill_roots = [self.claude / "skills", self.home / ".agents" / "skills"]
        self.plugins = Path(os.environ.get("CLAUDE_CODE_PLUGIN_CACHE_DIR") or self.claude / "plugins") \
            if home == HOME else self.claude / "plugins"
        self.claude_json = self.home / ".claude.json"
        self.settings = [self.claude / "settings.json", self.claude / "settings.local.json"]
        self.hooks_dir = self.claude / "hooks"
        self.baseline = Path(store) if store else self.home / ".skill-guard" / "baseline.json"


# ---------- hashing ----------

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha(p: Path) -> str:
    """Same digest as sha(p.read_bytes()), read in pieces: a huge file must not fill the memory."""
    h = hashlib.sha256()
    with p.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def canon(obj) -> str:
    # surrogatepass: a JSON file can hold a lone surrogate ("\udc80"), which plain UTF-8 refuses
    return sha(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8", "surrogatepass"))


def as_dict(obj) -> dict:
    """Config files are written by other programs: a wrong type is treated as empty, not as a crash."""
    return obj if isinstance(obj, dict) else {}


IN_USE_RE = re.compile(r"^(.*/)?\.in_use/(\d+)$")


def is_runtime_marker(rel: str, p: Path) -> bool:
    """Claude Code writes .in_use/<pid> = {"pid": <pid>, "procStartFt": "..."} while a plugin is in use.
    Only that exact shape is ignored, so the folder cannot be used to hide other files."""
    m = IN_USE_RE.match(rel)
    if not m:
        return False
    try:
        if p.stat().st_size > 256:
            return False
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return (isinstance(data, dict) and set(data) <= {"pid", "procStartFt"}
            and str(data.get("pid")) == m.group(2))


def tree_manifest(root: Path, skip=()):
    """{relative path: sha256} for every file under root; links (symlinks, junctions) recorded by target, not followed."""
    out = {}
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = list(d.iterdir())
        except OSError:
            continue
        for p in entries:
            rel = p.relative_to(root).as_posix()
            try:
                if skill_guard.is_link(p):
                    out[rel] = "link:" + os.readlink(p)
                elif p.is_dir():
                    if p.name not in SKIP_DIRS and rel not in skip:
                        stack.append(p)
                elif p.is_file():
                    if is_runtime_marker(rel, p):
                        continue
                    out[rel] = file_sha(p)
                else:  # device name, pipe, socket: opening one can block for ever
                    out[rel] = "special"
            except OSError:
                out[rel] = "unreadable"
    return out


def field_hashes(obj: dict):
    return {k: canon(v) for k, v in sorted(obj.items())}


def read_json(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return None


def finding_keys(findings):
    # line numbers shift on harmless edits, so a finding is identified by rule, file and matched text
    return sorted({f"{f['level']}|{f['rule']}|{f['where'].rsplit(':', 1)[0]}|{f['detail']}" for f in findings})


# ---------- collecting the current state ----------

def collect(cfg: Config, scan=True, prev=None):
    """prev: baseline items; unchanged trees reuse their stored scan instead of scanning again."""
    items = {}
    prev = prev or {}

    def tree_item(iid, kind, label, path: Path, extra=None, skip=()):
        item = {"kind": kind, "label": label, "path": str(path), "manifest": tree_manifest(path, skip)}
        old = prev.get(iid)
        if old and old.get("manifest") == item["manifest"] and "verdict" in old:
            item["verdict"], item["findings"] = old["verdict"], old["findings"]
        elif scan:
            try:
                res = skill_guard.result(path)
                item["verdict"], item["findings"] = res["verdict"], finding_keys(res["findings"])
            except Exception as e:  # reported as a change that needs review, never as "nothing new"
                item["verdict"], item["findings"], item["scan_error"] = "ERROR", [], type(e).__name__
        item.update(extra or {})
        items[iid] = item

    seen = set()
    for root in cfg.skill_roots:
        try:
            dirs = sorted(d for d in root.iterdir() if d.is_dir() and d.name not in SKIP_DIRS)
        except OSError:
            continue
        for d in dirs:
            try:
                real = d.resolve()
            except (OSError, RuntimeError):  # a link that points at itself
                real = d
            if real in seen:
                continue
            seen.add(real)
            tree_item(f"skill:{real.as_posix()}", "skill", d.name, real)

    installed = as_dict(read_json(cfg.plugins / "installed_plugins.json"))
    for pid, entries in as_dict(installed.get("plugins")).items():
        for e in entries if isinstance(entries, list) else [entries]:
            location = e.get("installPath") if isinstance(e, dict) else None
            if isinstance(location, str) and location and Path(location).is_dir():
                tree_item(f"plugin:{pid}:{e.get('scope', '')}", "plugin", pid, Path(location),
                          {"version": e.get("version", ""), "commit": e.get("gitCommitSha", "")})

    known = as_dict(read_json(cfg.plugins / "known_marketplaces.json"))
    for name, info in known.items():
        location = info.get("installLocation") if isinstance(info, dict) else None
        location = location if isinstance(location, str) else ""
        manifest = as_dict(read_json(Path(location) / ".claude-plugin" / "marketplace.json")) if location else {}
        plugins = manifest.get("plugins")
        entries = {}
        for i, e in enumerate(plugins if isinstance(plugins, list) else []):
            if isinstance(e, dict) and isinstance(e.get("name"), str):
                entries[e["name"]] = e.get("source")
            else:  # not a usable entry: kept under its position, so that a change to it still shows
                entries[f"#{i}"] = e
        items[f"marketplace:{name}"] = {
            "kind": "marketplace", "label": name, "path": location,
            "source": canon(info.get("source") if isinstance(info, dict) else info),
            "entries": {n: canon(s) for n, s in entries.items()},
            "commands": sorted(n for n, s in entries.items() if isinstance(s, dict) and s.get("source") == "command"),
            "pinned": sorted(n for n, s in entries.items() if isinstance(s, dict) and len(str(s.get("sha", ""))) == 40),
        }

    def mcp_items(prefix, servers, where, path):
        for name, conf in as_dict(servers).items():
            items[f"{prefix}:{name}"] = {"kind": "mcp", "label": f"{name} ({where})", "path": str(path),
                                         "fields": field_hashes(conf if isinstance(conf, dict) else {"value": conf})}

    cj = as_dict(read_json(cfg.claude_json))
    mcp_items("mcp:user", cj.get("mcpServers"), "user", cfg.claude_json)
    for proj, pconf in as_dict(cj.get("projects")).items():
        mcp_items(f"mcp:project:{proj}", as_dict(pconf).get("mcpServers"), proj, cfg.claude_json)
        try:
            mcp_file = Path(proj) / ".mcp.json"
            found = mcp_file.is_absolute() and mcp_file.is_file()  # a relative key would be read from the current folder
        except (OSError, ValueError):
            found = False
        if found:
            mcp_items(f"mcp:file:{mcp_file.as_posix()}", as_dict(read_json(mcp_file)).get("mcpServers"), mcp_file, mcp_file)

    for sfile in cfg.settings:
        data = read_json(sfile)
        if isinstance(data, dict):
            picked = {k: data[k] for k in SETTINGS_KEYS if k in data}
            if isinstance(data.get("hooks"), dict):  # one field per hook event, to say which event changed
                picked.pop("hooks")
                picked.update({f"hooks.{ev}": v for ev, v in data["hooks"].items()})
            items[f"settings:{sfile.name}"] = {"kind": "settings", "label": sfile.name, "path": str(sfile),
                                               "fields": field_hashes(picked)}

    if cfg.hooks_dir.is_dir():
        items["hookscripts"] = {"kind": "hookscripts", "label": "hook scripts", "path": str(cfg.hooks_dir),
                                "manifest": tree_manifest(cfg.hooks_dir, skip=("state",))}
    return items


# ---------- comparing ----------

def diff_dict(old: dict, new: dict):
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = sorted(k for k in set(old) & set(new) if old[k] != new[k])
    return added, removed, changed


def compare(base: dict, cur: dict):
    changes = []
    for iid in sorted(set(base) | set(cur)):
        b, c = base.get(iid), cur.get(iid)
        if b is None:
            ch = {"id": iid, "status": "new", "kind": c["kind"], "label": c["label"], "path": c["path"], "details": []}
            if "verdict" in c:
                ch["verdict"] = c["verdict"]
                ch["new_findings"] = c["findings"]
            if c["kind"] == "marketplace" and c["commands"]:
                ch["new_commands"] = sorted(c["commands"])
                ch["details"].append(t("w.market_command", names=", ".join(c["commands"])))
            if c.get("scan_error"):
                ch["scan_failed"] = True
                ch["details"].append(t("w.unreadable", err=c["scan_error"]))
            changes.append(ch)
            continue
        if c is None:
            changes.append({"id": iid, "status": "removed", "kind": b["kind"], "label": b["label"], "path": b["path"], "details": []})
            continue
        details, new_commands = [], []
        if "manifest" in b:
            a, r, m = diff_dict(b["manifest"], c["manifest"])
            if a or r or m:
                details += ([t("w.file_added", x=x) for x in a[:10]] + [t("w.file_removed", x=x) for x in r[:10]]
                            + [t("w.file_changed", x=x) for x in m[:10]])
                if max(len(a), len(r), len(m)) > 10:  # any of the three lists above was cut
                    details.append(t("w.partial", a=len(a), r=len(r), m=len(m)))
        if "fields" in b:
            a, r, m = diff_dict(b["fields"], c["fields"])
            details += ([t("w.field_added", x=x) for x in a] + [t("w.field_removed", x=x) for x in r]
                        + [t("w.field_changed", x=x) for x in m])
        if b.get("version") != c.get("version"):
            details.append(t("w.version", old=b.get("version"), new=c.get("version")))
        if b["kind"] == "marketplace":
            if b["source"] != c["source"]:
                details.append(t("w.market_source"))
            a, r, m = diff_dict(b["entries"], c["entries"])
            details += [t("w.entry_added", x=x) for x in a[:10]] + [t("w.entry_removed", x=x) for x in r[:10]]
            details += [t("w.entry_source", x=x) for x in m[:20]]
            if len(a) > 10 or len(r) > 10 or len(m) > 20:
                details.append(t("w.partial", a=len(a), r=len(r), m=len(m)))
            new_commands = sorted(set(c["commands"]) - set(b["commands"]))
            for n in new_commands:
                details.append(t("w.new_command", x=n))
            for n in sorted(set(b["pinned"]) - set(c["pinned"])):
                if n in c["entries"]:
                    details.append(t("w.unpinned", x=n))
        if c.get("scan_error"):
            details.append(t("w.unreadable", err=c["scan_error"]))
        if not details:
            continue
        ch = {"id": iid, "status": "changed", "kind": c["kind"], "label": c["label"], "path": c["path"], "details": details}
        if new_commands:
            ch["new_commands"] = new_commands
        if c.get("scan_error"):
            ch["scan_failed"] = True
        if "verdict" in c:
            ch["verdict"] = c["verdict"]
            ch["new_findings"] = sorted(set(c["findings"]) - set(b.get("findings", [])))
        changes.append(ch)
    return changes


def severity(changes):
    worst = 0
    for ch in changes:
        worst = max(worst, 1)  # a removed item is a change too (a deleted settings file drops its hooks)
        if any(f.startswith("BLOCK|") for f in ch.get("new_findings", [])):
            worst = 2
        if ch.get("new_commands") or ch.get("scan_failed"):
            worst = 2
    return worst


# ---------- storage ----------

def load(cfg):
    data = read_json(cfg.baseline)
    return data if isinstance(data, dict) and "items" in data else None


def save(cfg, items):
    cfg.baseline.parent.mkdir(parents=True, exist_ok=True)
    tmp = cfg.baseline.with_suffix(".tmp")
    # ensure_ascii: a file name with a lone surrogate cannot be written as UTF-8, but it can as \udc80
    tmp.write_text(json.dumps({"updated": datetime.now().astimezone().isoformat(timespec="seconds"), "items": items},
                              ensure_ascii=True, indent=1), encoding="utf-8")
    tmp.replace(cfg.baseline)


# ---------- commands ----------

def summarize(changes):
    """Lines for people and for the session context. Names and details come from files that
    someone else wrote, so control characters are escaped before they reach a terminal."""
    clean = skill_guard.clean
    lines = []
    for ch in changes:
        head = t("w.status." + ch["status"])
        verdict = f" [{ch['verdict']}]" if "verdict" in ch else ""
        lines.append(clean(f"{head}{verdict} {ch['kind']} {ch['label']}  ({ch['id']})"))
        lines += [clean(f"    {d}") for d in ch["details"]]
        for f in ch.get("new_findings", [])[:8]:
            level, rule, where, detail = f.split("|", 3)
            lines.append(clean(t("w.new_finding", level=level, rule=rule, where=where)
                               + (f" └ {detail[:80]}" if detail else "")))
    return lines


def cmd_check(cfg, opts):
    base = load(cfg)
    if base is None:
        print(t("w.no_baseline_hint"), file=sys.stderr)
        return 64
    changes = compare(base["items"], collect(cfg, prev=base["items"]))
    sev = severity(changes)
    if "--json" in opts:
        print(json.dumps({"baseline": base.get("updated"), "severity": sev, "changes": changes}, ensure_ascii=False, indent=2))
    elif "--hook" in opts:
        # SessionStart hook output: a visible one-liner for the user, details as context for Claude.
        if changes:
            n_block = sum(1 for ch in changes if any(f.startswith("BLOCK|") for f in ch.get("new_findings", [])))
            msg = t("w.hook_msg", n=len(changes), blocks=t("w.hook_blocks", n=n_block) if n_block else "")
            ctx = t("w.hook_ctx") + "\n" + t("w.hook_data") + "\n" + "\n".join(summarize(changes))
            print(json.dumps({"systemMessage": msg,
                              "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": ctx}},
                             ensure_ascii=True))  # plain ASCII: readable whatever encoding the pipe has
        return 0  # never block session start
    elif "--quiet" in opts:
        if changes:
            n_block = sum(1 for ch in changes if any(f.startswith("BLOCK|") for f in ch.get("new_findings", [])))
            print(t("w.quiet", n=len(changes), updated=base.get("updated"),
                    blocks=t("w.quiet_blocks", n=n_block) if n_block else ""))
    else:
        print(t("w.baseline_at", updated=base.get("updated")))
        print("\n".join(summarize(changes)) if changes else t("w.no_change"))
        if changes:
            print(t("w.accept_hint"))
    return sev


def cmd_baseline(cfg, opts):
    if load(cfg) is not None and "--force" not in opts:
        print(t("w.baseline_exists"), file=sys.stderr)
        return 64
    items = collect(cfg)
    save(cfg, items)
    counts = {}
    for it in items.values():
        counts[it["kind"]] = counts.get(it["kind"], 0) + 1
    print(t("w.baseline_saved", path=cfg.baseline, counts=", ".join(f"{k} {v}" for k, v in sorted(counts.items()))))
    blocks = [it["label"] for it in items.values() if it.get("verdict") == "BLOCK"]
    if blocks:
        print(skill_guard.clean(t("w.baseline_blocks", labels=", ".join(blocks))))
    return 0


def cmd_accept(cfg, ids, opts):
    base = load(cfg)
    if base is None:
        print(t("w.no_baseline"), file=sys.stderr)
        return 64
    cur = collect(cfg, prev=base["items"])
    items = base["items"]
    targets = set(base["items"]) | set(cur) if "--all" in opts else set(ids)
    if not targets:
        print(t("w.accept_usage"), file=sys.stderr)
        return 64
    unknown = [iid for iid in targets if iid not in items and iid not in cur]
    if unknown:
        print(t("w.unknown_ids", ids=", ".join(unknown)), file=sys.stderr)
        return 64
    for iid in targets:
        if iid in cur:
            items[iid] = cur[iid]
        else:
            items.pop(iid, None)
    save(cfg, items)
    print(t("w.accepted", n=len(targets)))
    return 0


def cmd_list(cfg):
    base = load(cfg)
    if base is None:
        print(t("w.no_baseline"), file=sys.stderr)
        return 64
    for iid, it in sorted(base["items"].items()):
        print(skill_guard.clean(f"{it['kind']:12} {it.get('verdict', '-'):5} {it['label']:40} {iid}"))
    return 0


def main(argv, cfg=None):
    skill_guard.utf8_output()
    opts = {a for a in argv[1:] if a.startswith("--")}
    try:
        return dispatch(argv, cfg or Config(), opts)
    except Exception as e:
        err = f"{type(e).__name__}: {skill_guard.clean(e)[:200]}"
        if "--hook" in opts:  # never block session start, and never fail without a word either
            print(json.dumps({"systemMessage": t("w.hook_failed", err=err)}, ensure_ascii=True))
            return 0
        print("watch: " + t("sg.crash", err=err), file=sys.stderr)
        return 70


def dispatch(argv, cfg, opts):
    args = [a for a in argv[1:] if not a.startswith("--")]
    if not args:
        print(__doc__)
        return 64
    cmd, rest = args[0], args[1:]
    if cmd == "baseline":
        return cmd_baseline(cfg, opts)
    if cmd == "check":
        return cmd_check(cfg, opts)
    if cmd == "accept":
        return cmd_accept(cfg, rest, opts)
    if cmd == "list":
        return cmd_list(cfg)
    print(__doc__)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv))
