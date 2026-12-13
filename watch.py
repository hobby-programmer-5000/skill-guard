"""watch: detect changes to installed skills, plugins, marketplaces, MCP servers and hook settings after install.

Catches "rug pull" style changes: content or config that changes after it was reviewed.
Usage:
  python -I watch.py baseline [--force]     record the current state as reviewed
  python -I watch.py check [--json|--quiet|--hook] compare with the baseline, rescan what changed
  python -I watch.py accept <id>... | --all  mark reviewed changes as the new baseline
  python -I watch.py list
Exit code for check: 0 no change, 1 changed, 2 changed with a new BLOCK finding or a new
install-time command, 64 usage / no baseline.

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


def canon(obj) -> str:
    return sha(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8"))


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
    """{relative path: sha256} for every file under root; symlinks recorded by target, not followed."""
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
            if p.is_symlink():
                out[rel] = "link:" + os.readlink(p)
            elif p.is_dir():
                if p.name not in SKIP_DIRS and rel not in skip:
                    stack.append(p)
            elif p.is_file():
                if is_runtime_marker(rel, p):
                    continue
                try:
                    out[rel] = sha(p.read_bytes())
                except OSError:
                    out[rel] = "unreadable"
    return out


def field_hashes(obj: dict):
    return {k: canon(v) for k, v in sorted(obj.items())}


def read_json(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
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
            res = skill_guard.result(path)
            item["verdict"], item["findings"] = res["verdict"], finding_keys(res["findings"])
        item.update(extra or {})
        items[iid] = item

    seen = set()
    for root in cfg.skill_roots:
        if not root.is_dir():
            continue
        for d in sorted(root.iterdir()):
            if not d.is_dir() or d.name in SKIP_DIRS:
                continue
            real = d.resolve()
            if real in seen:
                continue
            seen.add(real)
            tree_item(f"skill:{real.as_posix()}", "skill", d.name, real)

    installed = read_json(cfg.plugins / "installed_plugins.json") or {}
    for pid, entries in (installed.get("plugins") or {}).items():
        for e in entries if isinstance(entries, list) else [entries]:
            path = Path(e.get("installPath", ""))
            if path.is_dir():
                tree_item(f"plugin:{pid}:{e.get('scope', '')}", "plugin", pid, path,
                          {"version": e.get("version", ""), "commit": e.get("gitCommitSha", "")})

    known = read_json(cfg.plugins / "known_marketplaces.json") or {}
    for name, info in known.items():
        manifest = read_json(Path(info.get("installLocation", "")) / ".claude-plugin" / "marketplace.json") or {}
        entries = {e.get("name"): e.get("source") for e in manifest.get("plugins", []) if isinstance(e, dict)}
        items[f"marketplace:{name}"] = {
            "kind": "marketplace", "label": name, "path": info.get("installLocation", ""),
            "source": canon(info.get("source")),
            "entries": {n: canon(s) for n, s in entries.items()},
            "commands": sorted(n for n, s in entries.items() if isinstance(s, dict) and s.get("source") == "command"),
            "pinned": sorted(n for n, s in entries.items() if isinstance(s, dict) and len(str(s.get("sha", ""))) == 40),
        }

    cj = read_json(cfg.claude_json) or {}
    for name, conf in (cj.get("mcpServers") or {}).items():
        items[f"mcp:user:{name}"] = {"kind": "mcp", "label": f"{name} (user)", "path": str(cfg.claude_json),
                                     "fields": field_hashes(conf if isinstance(conf, dict) else {"value": conf})}
    for proj, pconf in (cj.get("projects") or {}).items():
        for name, conf in ((pconf or {}).get("mcpServers") or {}).items():
            items[f"mcp:project:{proj}:{name}"] = {"kind": "mcp", "label": f"{name} ({proj})", "path": str(cfg.claude_json),
                                                   "fields": field_hashes(conf if isinstance(conf, dict) else {"value": conf})}
        mcp_file = Path(proj) / ".mcp.json"
        data = read_json(mcp_file) if mcp_file.is_file() else None
        for name, conf in ((data or {}).get("mcpServers") or {}).items():
            items[f"mcp:file:{mcp_file.as_posix()}:{name}"] = {"kind": "mcp", "label": f"{name} ({mcp_file})", "path": str(mcp_file),
                                                               "fields": field_hashes(conf if isinstance(conf, dict) else {"value": conf})}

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
                ch["details"].append(f"설치 때 셸 명령을 실행하는 항목: {', '.join(c['commands'])}")
            changes.append(ch)
            continue
        if c is None:
            changes.append({"id": iid, "status": "removed", "kind": b["kind"], "label": b["label"], "path": b["path"], "details": []})
            continue
        details = []
        if "manifest" in b:
            a, r, m = diff_dict(b["manifest"], c["manifest"])
            if a or r or m:
                details += [f"파일 추가 {x}" for x in a[:10]] + [f"파일 삭제 {x}" for x in r[:10]] + [f"파일 변경 {x}" for x in m[:10]]
                if len(a) + len(r) + len(m) > 30:
                    details.append(f"(추가 {len(a)}, 삭제 {len(r)}, 변경 {len(m)} 중 일부만 표시)")
        if "fields" in b:
            a, r, m = diff_dict(b["fields"], c["fields"])
            details += [f"필드 추가 {x}" for x in a] + [f"필드 삭제 {x}" for x in r] + [f"필드 변경 {x}" for x in m]
        if b.get("version") != c.get("version"):
            details.append(f"버전 {b.get('version')} → {c.get('version')}")
        if b["kind"] == "marketplace":
            if b["source"] != c["source"]:
                details.append("마켓플레이스 출처 자체가 바뀜")
            a, r, m = diff_dict(b["entries"], c["entries"])
            details += [f"플러그인 항목 추가 {x}" for x in a[:10]] + [f"플러그인 항목 삭제 {x}" for x in r[:10]]
            details += [f"플러그인 소스 변경 {x}" for x in m[:20]]
            for n in sorted(set(c["commands"]) - set(b["commands"])):
                details.append(f"설치 때 셸 명령을 실행하는 항목이 새로 생김: {n}")
            for n in sorted(set(b["pinned"]) - set(c["pinned"])):
                if n in c["entries"]:
                    details.append(f"커밋 고정이 풀림: {n}")
        if not details:
            continue
        ch = {"id": iid, "status": "changed", "kind": c["kind"], "label": c["label"], "path": c["path"], "details": details}
        if "verdict" in c:
            ch["verdict"] = c["verdict"]
            ch["new_findings"] = sorted(set(c["findings"]) - set(b.get("findings", [])))
        changes.append(ch)
    return changes


def severity(changes):
    worst = 0
    for ch in changes:
        if ch["status"] == "removed":
            continue
        worst = max(worst, 1)
        if any(f.startswith("BLOCK|") for f in ch.get("new_findings", [])):
            worst = 2
        if any("셸 명령을 실행하는 항목" in d for d in ch["details"]):
            worst = 2
    return worst


# ---------- storage ----------

def load(cfg):
    data = read_json(cfg.baseline)
    return data if isinstance(data, dict) and "items" in data else None


def save(cfg, items):
    cfg.baseline.parent.mkdir(parents=True, exist_ok=True)
    tmp = cfg.baseline.with_suffix(".tmp")
    tmp.write_text(json.dumps({"updated": datetime.now().astimezone().isoformat(timespec="seconds"), "items": items},
                              ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(cfg.baseline)


# ---------- commands ----------

def summarize(changes):
    lines = []
    for ch in changes:
        head = {"new": "새로 생김", "changed": "바뀜", "removed": "없어짐"}[ch["status"]]
        verdict = f" [{ch['verdict']}]" if "verdict" in ch else ""
        lines.append(f"{head}{verdict} {ch['kind']} {ch['label']}  ({ch['id']})")
        lines += [f"    {d}" for d in ch["details"]]
        for f in ch.get("new_findings", [])[:8]:
            level, rule, where, detail = f.split("|", 3)
            lines.append(f"    새 신호 {level} {rule} {where}" + (f" └ {detail[:80]}" if detail else ""))
    return lines


def cmd_check(cfg, opts):
    base = load(cfg)
    if base is None:
        print("기준선이 없습니다. 먼저 검토한 뒤 `watch.py baseline`을 돌리세요.", file=sys.stderr)
        return 64
    changes = compare(base["items"], collect(cfg, prev=base["items"]))
    sev = severity(changes)
    if "--json" in opts:
        print(json.dumps({"baseline": base.get("updated"), "severity": sev, "changes": changes}, ensure_ascii=False, indent=2))
    elif "--hook" in opts:
        # SessionStart hook output: a visible one-liner for the user, details as context for Claude.
        if changes:
            n_block = sum(1 for ch in changes if any(f.startswith("BLOCK|") for f in ch.get("new_findings", [])))
            msg = (f"skill-guard: 설치된 스킬·플러그인·설정 중 {len(changes)}개가 기준선 이후 바뀌었습니다"
                   + (f"(새 BLOCK 신호 {n_block}개)" if n_block else "") + ". 검토 전에는 그 스킬·플러그인을 쓰지 마세요.")
            ctx = ("skill-guard watch가 기준선 이후 바뀐 항목을 찾았습니다. 사용자에게 알리고, 검토가 끝나기 전에는 "
                   "해당 스킬·플러그인·MCP 서버를 쓰지 마세요. 받아들이기(accept)는 사용자가 정합니다.\n" + "\n".join(summarize(changes)))
            print(json.dumps({"systemMessage": msg,
                              "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": ctx}},
                             ensure_ascii=False))
        return 0  # never block session start
    elif "--quiet" in opts:
        if changes:
            n_block = sum(1 for ch in changes if any(f.startswith("BLOCK|") for f in ch.get("new_findings", [])))
            print(f"skill-guard watch: 기준선({base.get('updated')}) 이후 바뀐 항목 {len(changes)}개"
                  + (f", 새 BLOCK 신호가 있는 항목 {n_block}개" if n_block else "")
                  + ". 자세히: python -I ~/skill-guard/watch.py check")
    else:
        print(f"기준선: {base.get('updated')}")
        print("\n".join(summarize(changes)) if changes else "바뀐 것 없음.")
        if changes:
            print("\n검토한 뒤 받아들이려면: python -I watch.py accept <id> 또는 --all")
    return sev


def cmd_baseline(cfg, opts):
    if load(cfg) is not None and "--force" not in opts:
        print("기준선이 이미 있습니다. 바뀐 것은 check → accept로 받아들이고, 처음부터 다시 잡으려면 --force.", file=sys.stderr)
        return 64
    items = collect(cfg)
    save(cfg, items)
    counts = {}
    for it in items.values():
        counts[it["kind"]] = counts.get(it["kind"], 0) + 1
    print(f"기준선 저장: {cfg.baseline}  " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    blocks = [it["label"] for it in items.values() if it.get("verdict") == "BLOCK"]
    if blocks:
        print(f"주의: 기준선에 BLOCK 판정 항목이 있습니다: {', '.join(blocks)}. 검토 없이 받아들인 것이 아닌지 확인하세요.")
    return 0


def cmd_accept(cfg, ids, opts):
    base = load(cfg)
    if base is None:
        print("기준선이 없습니다.", file=sys.stderr)
        return 64
    cur = collect(cfg, prev=base["items"])
    items = base["items"]
    targets = set(base["items"]) | set(cur) if "--all" in opts else set(ids)
    if not targets:
        print("받아들일 id를 주거나 --all을 쓰세요.", file=sys.stderr)
        return 64
    unknown = [t for t in targets if t not in items and t not in cur]
    if unknown:
        print(f"없는 id: {', '.join(unknown)}", file=sys.stderr)
        return 64
    for t in targets:
        if t in cur:
            items[t] = cur[t]
        else:
            items.pop(t, None)
    save(cfg, items)
    print(f"받아들임: {len(targets)}개")
    return 0


def cmd_list(cfg):
    base = load(cfg)
    if base is None:
        print("기준선이 없습니다.", file=sys.stderr)
        return 64
    for iid, it in sorted(base["items"].items()):
        print(f"{it['kind']:12} {it.get('verdict', '-'):5} {it['label']:40} {iid}")
    return 0


def main(argv, cfg=None):
    cfg = cfg or Config()
    args = [a for a in argv[1:] if not a.startswith("--")]
    opts = {a for a in argv[1:] if a.startswith("--")}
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
