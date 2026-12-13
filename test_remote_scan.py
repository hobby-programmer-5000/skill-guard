"""Tests for remote_scan (no network). Run: python -m unittest test_remote_scan -v"""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import remote_scan as rs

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
        p = rs.plan_skills("git@github.com:o/r.git")
        self.assertEqual(p.url, "git@github.com:o/r.git")
        self.assertEqual(rs.plan_skills("example.invalid").method, "none")
        p = rs.plan_skills(str(FIX / "benign-notes"))
        self.assertEqual(p.method, "local")

    def test_dangerous_urls_are_refused(self):
        for url in ("ext::sh -c touch% /tmp/x", "-uhelp", "file:///etc", "fd::0", "notaurl"):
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

    def test_git_sources_and_pin_note(self):
        p = self.plan("pinned@m")
        self.assertEqual((p.url, p.subpath, p.sha), ("https://github.com/o/r.git", "plugins/x", "a" * 40))
        self.assertFalse(any("고정돼 있지 않습니다" in n for n in p.notes))
        p = self.plan("unpinned@m")
        self.assertTrue(any("고정돼 있지 않습니다" in n for n in p.notes))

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
