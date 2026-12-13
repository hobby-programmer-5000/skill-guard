# skill-guard

Static pre-install scanner for agent skills, plugins and MCP server folders. Read `PROGRESS.md` next if it exists (local working notes, not in the repository).

## Rules
- The scanner only reads. It never executes, imports, installs or fetches anything from the target. Keep it that way: no `subprocess`, `importlib`, `exec`, network calls in `skill_guard.py`.
- Python standard library only. Run the scanner with `python -I`.
- Text shown to the user lives in `i18n.py` (en, ko), never in the three scripts (the usage text in the module docstrings is English only). Do not branch on message text; use a flag. Do not name a variable `t`: it is the text function.
- Every rule change needs a test in `test_skill_guard.py`. A false positive found on a real skill becomes a regression test.
- Judge by content, not by path. Do not exempt folders such as `tests/`: an exemption becomes a hiding place.
- Rules that cannot tell an instruction from a quotation stay WARN. BLOCK is only for signals that ordinary skills do not contain.
- Fixtures under `fixtures/` use inert strings only (reserved addresses such as 203.0.113.0/24, `.invalid` domains). No working payloads.
- `remote_scan.py` is the only file that touches the network, and only through git with credentials, hooks, symlinks, LFS and the `ext::`/`file://` protocols disabled (`file://` only in tests via `allow_file`). `ssh` addresses are refused: they would use the user's keys. Non-git sources (`npm`, `archive`, `command`, direct downloads) are reported as UNSCANNED, never fetched another way.
- Scanned copies stay in `~/.skill-guard/scanned/<spec>-<sha12>/` so the install can use the exact scanned copy (plugins get a local marketplace wrapper `sg-<name>`).
- The hook never downloads. For remote installs it prints the exact `remote_scan.py` command.
- `watch.py` stores paths, hashes and scan findings only. MCP and settings values are stored as per-field hashes, never as values. It must never block session start.
- The hook integration lives in `~/.claude/hooks/external-code-guard.js` (the author's own setup, not in this repository). It must keep `permissionDecision: 'ask'` whatever the scan says; the scan only adds evidence.
- Everything read from a target is hostile input: file content, file names, JSON types. A file that cannot be read becomes an `UNREADABLE` finding, a failure of the scan itself exits 70, and neither may look like `PASS` or `WARN`. Text from the target passes through `skill_guard.clean()` before it is printed, and never goes into a command inside double quotes.
- Regexes run on whole lines of untrusted text: no unbounded gaps, no back-references, and no unbounded repeat that another repeat can follow (`(?:-\S+\s+)*` took 20 seconds on a 16 KB line; `\s*\(?\s*` is quadratic on a run of spaces). A rule that needs two places on a line is written as code (`download_then_run`, `head_then_tail` with the entries in `SPLIT`); a tail is tried at each place it can start, because a search for all matches skips a tail that begins inside another. Code must not look at the whole line or file once per match either (`RAW-IP-URL` did). A change to these rules needs a case in `test_long_lines_stay_linear` or `test_long_files_stay_linear`.
- A file is scanned in every reading that a shell or agent could give it (`views()`, `logical_lines()`): NUL bytes removed and as spaces, a lone carriage return as a line break and removed, both UTF-8 and the encoding its byte order mark names, a line continued inside a word with and without the space. Shells disagree (bash skips a NUL, cmd ends the word there), so a new reading is added next to the old ones, never in place of one. Readings are merged by rule, level, line and matched text. Never open something that is not a regular file (`is_file()`): a device name blocks for ever.
- A fix is compared with the version before it on random inputs (old findings must still be there) and on the installed skills (nothing gone, nothing new) before it is called done: two fixes of the first review made detection worse.
- Each line rule lists plain words next to its regex (`RULES`), and the regex runs only on lines that hold one of them. When a regex gains an alternative, add its word and a sample in `WordsBeforeRegex.SAMPLES`, or the alternative never runs.
- Whether a file is text is decided by content (`load()`), not by a list of extensions. The hook gives a scan 10 seconds: after a change to what is read or to the rules, time the largest installed skills in a fresh process.
- `build.bat` runs the tests and the fixture smoke check. Run it before calling a change done.
