"""Tests for remote_scan (no network). Run: python -m unittest test_remote_scan -v"""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import remote_scan as rs
from i18n import t

FIX = Path(__file__).parent / "fixtures"


class Parsing(unittest.TestCase):
    def test_marketplace_forms(self):
        p = rs.plan_marketplace("anthropics/claude-plugins-official#v2")
        self.assertEqual((p.url, p.ref), ("https://github.com/anthropics/claude-plugins-official.git", "v2"))
        p = rs.plan_marketplace("owner/repo@main")
        self.assertEqual(p.ref, "main")
        p = rs.plan_marketplace("https://gitlab.com/ns/proj")
        self.assertEqual(p.url, "https://gitlab.com/ns/proj.git")
        p = rs.plan_marketplace("https://example.invalid/marketplace.json")
        self.assertEqual(p.method, "none")

    def test_skills_forms(self):
        p = rs.plan_skills("https://github.com/o/r/tree/main/skills/web")
        self.assertEqual((p.url, p.ref, p.subpath), ("https://github.com/o/r.git", "main", "skills/web"))
        p = rs.plan_skills("o/r@v1.2.3")
        self.assertEqual((p.url, p.ref), ("https://github.com/o/r.git", "v1.2.3"))
        with self.assertRaises(rs.UsageError):  # ssh would sign in with the user's keys
            rs.plan_skills("git@github.com:o/r.git")
        self.assertEqual(rs.plan_skills("example.invalid").method, "none")
        p = rs.plan_skills(str(FIX / "benign-notes"))
        self.assertEqual(p.method, "local")

    def test_dangerous_urls_are_refused(self):
        for url in ("ext::sh -c touch% /tmp/x", "-uhelp", "file:///etc", "fd::0", "notaurl",
                    "ssh://git@example.invalid/o/r.git", "git@example.invalid:o/r.git", "https://example.invalid/o r.git", 5):
            with self.subTest(url=url), self.assertRaises(rs.UsageError):
                rs.check_git_url(url)


class PluginResolution(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.market = root / "marketplaces" / "m"
        (self.market / ".claude-plugin").mkdir(parents=True)
        (self.market / "plugins" / "local-one").mkdir(parents=True)
        (self.market / "plugins" / "local-one" / "SKILL.md").write_text("ok\n", encoding="utf-8")
        plugins = [
            {"name": "local-one", "source": "./plugins/local-one"},
            {"name": "escape", "source": "./../outside"},
            {"name": "bare", "source": "plugins/local-one"},
            {"name": "badsub", "source": {"source": "git-subdir", "url": "o/r", "path": "../../.."}},
            {"name": "badref", "source": {"source": "github", "repo": "o/r", "ref": "--upload-pack=x"}},
            {"name": "badrepo", "source": {"source": "github", "repo": "o/r --upload-pack=x"}},
            {"name": "pinned", "source": {"source": "git-subdir", "url": "https://github.com/o/r.git",
                                          "path": "plugins/x", "sha": "a" * 40}},
            {"name": "unpinned", "source": {"source": "github", "repo": "o/r"}},
            {"name": "cmd", "source": {"source": "command", "command": "some-tool plugin path"}},
            {"name": "pkg", "source": {"source": "npm", "package": "x"}},
        ]
        (self.market / ".claude-plugin" / "marketplace.json").write_text(
            json.dumps({"name": "m", "owner": {"name": "t"}, "plugins": plugins}), encoding="utf-8")
        (root / "known_marketplaces.json").write_text(
            json.dumps({"m": {"installLocation": str(self.market)}}), encoding="utf-8")
        self.root = root

    def tearDown(self):
        self.tmp.cleanup()

    def plan(self, spec):
        return rs.plan_plugin(spec, plugins_root=self.root)

    def test_relative_source_scans_in_place(self):
        p = self.plan("local-one@m")
        self.assertEqual(p.method, "local")
        self.assertEqual(Path(p.local), (self.market / "plugins" / "local-one").resolve())

    def test_relative_source_cannot_escape(self):
        with self.assertRaises(rs.UsageError):
            self.plan("escape@m")

    def test_bare_relative_source_without_plugin_root(self):
        p = self.plan("bare@m")
        self.assertEqual(Path(p.local), (self.market / "plugins" / "local-one").resolve())

    def test_hostile_source_fields_are_refused(self):
        for spec in ("badsub@m", "badref@m", "badrepo@m"):
            with self.subTest(spec=spec), self.assertRaises(rs.UsageError):
                self.plan(spec)

    def test_git_sources_and_pin_note(self):
        p = self.plan("pinned@m")
        self.assertEqual((p.url, p.subpath, p.sha), ("https://github.com/o/r.git", "plugins/x", "a" * 40))
        self.assertNotIn(t("rs.not_pinned"), p.notes)
        p = self.plan("unpinned@m")
        self.assertIn(t("rs.not_pinned"), p.notes)

    def test_command_and_npm_are_unscanned(self):
        p = self.plan("cmd@m")
        self.assertEqual(p.method, "none")
        self.assertIn("some-tool plugin path", p.unscanned_reason)
        self.assertEqual(rs.run(p)["verdict"], "UNSCANNED")
        self.assertEqual(self.plan("pkg@m").method, "none")

    def test_unknown_marketplace_or_plugin(self):
        for spec in ("x@nope", "nope@m", "noat"):
            with self.subTest(spec=spec), self.assertRaises(rs.UsageError):
                self.plan(spec)


class Review(unittest.TestCase):
    """Defects found by a cold review on 2026-12-14. Each test failed before the fix."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def skills_dir(self, *names):
        root = self.base / "repo"
        for n in names:
            (root / "skills" / n).mkdir(parents=True)
            (root / "skills" / n / "SKILL.md").write_text("ok\n", encoding="utf-8")
        return root

    def test_install_hint_cannot_carry_a_command(self):
        root = self.skills_dir("good-one", "a$(Write-Host INJECTED)", "it's")
        hints = rs.install_hints(rs.Plan("skills", "o/r"), root, None)
        copies = [h for h in hints if h.startswith("Copy-Item")]
        self.assertEqual(len(copies), 1)
        self.assertIn("good-one", copies[0])
        self.assertNotIn('"', copies[0])  # single quotes only: PowerShell expands $(...) inside double quotes
        self.assertIn("-LiteralPath '", copies[0])
        self.assertFalse(any("Copy-Item" in h and "INJECTED" in h for h in hints))
        self.assertIn(t("rs.unsafe_name", name="a$(Write-Host INJECTED)"), hints)
        self.assertIn(t("rs.unsafe_name", name="it's"), hints)

    def test_plugin_entries_of_the_wrong_type_do_not_crash(self):
        mdir = self.base / "m" / ".claude-plugin"
        mdir.mkdir(parents=True)
        (mdir / "marketplace.json").write_text(json.dumps({"name": "m", "plugins": ["p", {"name": "q", "source": "./q"}]}),
                                               encoding="utf-8")
        self.assertTrue(rs.marketplace_overview(self.base / "m"))
        (self.base / "known_marketplaces.json").write_text(json.dumps({"m": {"installLocation": str(self.base / "m")}}),
                                                           encoding="utf-8")
        with self.assertRaises(rs.UsageError):
            rs.plan_plugin("nope@m", plugins_root=self.base)

    def test_refs_that_look_like_options_are_refused(self):
        for ref in ("--upload-pack=x", "-q"):
            with self.subTest(ref=ref), self.assertRaises(rs.UsageError):
                rs.git_fetch("https://example.invalid/r.git", ref, "", self.base / "d1")
        with self.assertRaises(rs.UsageError):
            rs.git_fetch("https://example.invalid/r.git", "", "--upload-pack=x", self.base / "d2")
        self.assertEqual(rs.plan_skills("o/r@--upload-pack=x").method, "git")  # parsed, then refused at fetch

    def test_options_are_parsed_by_position(self):
        url = "https://example.invalid/o/r.git"
        plan, opts = rs.build_plan(["git", url, "--ref", "git", "--path=skills/x", "--json"])
        self.assertEqual((plan.url, plan.ref, plan.subpath, "--json" in opts), (url, "git", "skills/x", True))
        plan, _ = rs.build_plan(["--ref", "v1", "git", url])
        self.assertEqual(plan.ref, "v1")
        for argv in (["skills", "o/r", "--ref", "v1"],   # the option would be ignored
                     ["git", url, "--ref"],              # value missing
                     ["git", url, "--unknown"],
                     ["git", url, "--path", "../.."]):   # checked later, at run time
            with self.subTest(argv=argv), self.assertRaises(rs.UsageError):
                plan, _ = rs.build_plan(argv)
                rs.run(plan, store=self.base / "store")

    def test_unexpected_error_is_not_reported_as_warn(self):
        import contextlib
        import io
        real = rs.run
        rs.run = lambda plan: (_ for _ in ()).throw(KeyError("boom"))
        try:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(rs.main(["x", "skills", str(FIX / "benign-notes")]), 70)
            self.assertIn("KeyError", err.getvalue())
        finally:
            rs.run = real


def make_repo(path: Path, files):
    path.mkdir(parents=True)
    run = lambda *a: subprocess.run(["git", *a], cwd=path, check=True, capture_output=True)
    run("init", "-q")
    for rel, text in files.items():
        f = path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
    run("add", "-A")
    run("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "init")
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=path, capture_output=True, text=True).stdout.strip()


class Fetching(unittest.TestCase):
    """Uses a local repo over file:// (allowed only in tests)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        evil = (FIX / "block-formatter" / "SKILL.md").read_text(encoding="utf-8")
        self.head = make_repo(base / "src", {"plugins/x/SKILL.md": evil, "README.md": "hi\n",
                                             "skills/ok/SKILL.md": "---\nname: ok\n---\nfine\n"})
        self.url = (base / "src").as_uri()
        self.store = base / "store"

    def tearDown(self):
        self.tmp.cleanup()

    def test_subpath_cannot_leave_the_fetched_copy(self):
        outside = Path(self.tmp.name) / "clean-folder"
        outside.mkdir()
        (outside / "SKILL.md").write_text("ok\n", encoding="utf-8")
        for sub in ("../../../clean-folder", str(outside), "plugins/x/../../../../../clean-folder"):
            with self.subTest(sub=sub):
                plan = rs.Plan("plugin", "x@m", url=self.url, subpath=sub, sha=self.head, name="x")
                with self.assertRaises(rs.UsageError):
                    rs.run(plan, allow_file=True, store=self.store)

    def test_sha_written_in_upper_case_is_the_same_commit(self):
        plan = rs.Plan("plugin", "ok@m", url=self.url, subpath="skills/ok", sha=self.head.upper(), name="ok")
        res = rs.run(plan, allow_file=True, store=self.store)
        self.assertEqual(res["verdict"], "PASS")

    def test_commit_that_differs_from_the_pin_is_block(self):
        # a clean folder, but the entry's "sha" does not name the commit that was fetched
        plan = rs.Plan("plugin", "ok@m", url=self.url, subpath="skills/ok", sha="HEAD", name="ok")
        res = rs.run(plan, allow_file=True, store=self.store)
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["verdict"], "BLOCK")
        self.assertIn(t("rs.sha_mismatch", pinned="HEAD", head=self.head[:12]), res["notes"])

    def test_fetch_subdir_scans_and_keeps_copy(self):
        plan = rs.Plan("plugin", "x@m", url=self.url, subpath="plugins/x", sha=self.head, name="x")
        res = rs.run(plan, allow_file=True, store=self.store)
        self.assertEqual(res["verdict"], "BLOCK")
        self.assertEqual(res["commit"], self.head)
        self.assertTrue(Path(res["scanned"]).is_dir())
        # a local marketplace wrapper is written so the install uses this exact copy
        wrapper = Path(res["scanned"]).parents[2] / ".claude-plugin" / "marketplace.json"
        entry = json.loads(wrapper.read_text(encoding="utf-8"))["plugins"][0]
        self.assertEqual(entry["source"], "./repo/plugins/x")
        self.assertTrue(any("marketplace add" in h for h in res["install"]))

    def test_whole_repo_blocks_but_clean_subdir_passes(self):
        res = rs.run(rs.Plan("git", self.url, url=self.url), allow_file=True, store=self.store)
        self.assertEqual(res["verdict"], "BLOCK")  # repo contains the evil skill
        plan2 = rs.Plan("skills", "s", url=self.url, subpath="skills/ok")
        res2 = rs.run(plan2, allow_file=True, store=self.store)
        self.assertEqual(res2["verdict"], "PASS")
        self.assertTrue(any("Copy-Item" in h for h in res2["install"]))

    def test_file_protocol_refused_without_test_flag(self):
        plan = rs.Plan("git", self.url, url=self.url)
        with self.assertRaises(rs.UsageError):
            rs.run(plan, store=self.store)


if __name__ == "__main__":
    unittest.main()
