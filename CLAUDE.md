# skill-guard

Static pre-install scanner for agent skills, plugins and MCP server folders. Read `PROGRESS.md` next.

## Rules
- The scanner only reads. It never executes, imports, installs or fetches anything from the target. Keep it that way: no `subprocess`, `importlib`, `exec`, network calls in `skill_guard.py`.
- Python standard library only. Run the scanner with `python -I`.
- Every rule change needs a test in `test_skill_guard.py`. A false positive found on a real skill becomes a regression test.
- Judge by content, not by path. Do not exempt folders such as `tests/`: an exemption becomes a hiding place.
- Rules that cannot tell an instruction from a quotation stay WARN. BLOCK is only for signals that ordinary skills do not contain.
- Fixtures under `fixtures/` use inert strings only (reserved addresses such as 203.0.113.0/24, `.invalid` domains). No working payloads.
- `remote_scan.py` is the only file that touches the network, and only through git with credentials, hooks, symlinks, LFS and the `ext::`/`file://` protocols disabled (`file://` only in tests via `allow_file`). Non-git sources (`npm`, `archive`, `command`, direct downloads) are reported as UNSCANNED, never fetched another way.
- Scanned copies stay in `~/.skill-guard/scanned/<spec>-<sha12>/` so the install can use the exact scanned copy (plugins get a local marketplace wrapper `sg-<name>`).
- The hook never downloads. For remote installs it prints the exact `remote_scan.py` command.
- `watch.py` stores paths, hashes and scan findings only. MCP and settings values are stored as per-field hashes, never as values. It must never block session start.
- The hook integration lives in `~/.claude/hooks/external-code-guard.js`. It must keep `permissionDecision: 'ask'` whatever the scan says; the scan only adds evidence.
- `build.bat` runs the tests and the fixture smoke check. Run it before calling a change done.
