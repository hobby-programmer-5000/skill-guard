"""Tests for the output strings. Run: python -m unittest test_i18n -v"""
import ast
import io
import os
import re
import string
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import i18n
import skill_guard as sg

HERE = Path(__file__).parent
HANGUL = re.compile("[가-힣]")
SOURCES = ("skill_guard.py", "remote_scan.py", "watch.py", "intel.py")


def placeholders(text):
    return sorted(name for _, name, _, _ in string.Formatter().parse(text) if name)


class Lang:
    """Switch the output language for one block, then put it back."""

    def __init__(self, code):
        self.code = code

    def __enter__(self):
        self.before = i18n.lang()
        i18n.set_lang(self.code)

    def __exit__(self, *exc):
        i18n.set_lang(self.before)


class Strings(unittest.TestCase):
    def test_every_key_has_both_languages_with_the_same_placeholders(self):
        for key, texts in i18n.STRINGS.items():
            with self.subTest(key=key):
                self.assertEqual(set(texts), set(i18n.LANGS))
                self.assertEqual(placeholders(texts["en"]), placeholders(texts["ko"]))
                self.assertFalse(HANGUL.search(texts["en"]))

    def test_every_key_used_in_the_code_exists(self):
        used = set()
        for name in SOURCES:
            src = (HERE / name).read_text(encoding="utf-8")
            used |= set(re.findall(r'\bt\(\s*"([\w.-]+)"', src))
            used |= set(re.findall(r'"((?:why|w|rs|sg)\.[\w.-]+)" if ', src))
            used |= set(re.findall(r' else "((?:why|w|rs|sg)\.[\w.-]+)"', src))
        used -= {"why.", "w.status."}  # prefixes completed at run time, checked below
        self.assertTrue(used)
        self.assertEqual(used - set(i18n.STRINGS), set())
        for rule_id, *_ in sg.RULES:
            self.assertIn("why." + rule_id, i18n.STRINGS)
        for status in ("new", "changed", "removed"):
            self.assertIn("w.status." + status, i18n.STRINGS)

    def test_calls_pass_exactly_the_placeholders_of_their_text(self):
        checked = 0
        for name in SOURCES:
            tree = ast.parse((HERE / name).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "t"):
                    continue
                first = node.args[0]
                options = [first.body, first.orelse] if isinstance(first, ast.IfExp) else [first]
                keys = [o.value for o in options if isinstance(o, ast.Constant)]
                if len(keys) != len(options):
                    continue  # key completed at run time ("why." + rule id): those texts take no values
                passed = sorted(k.arg for k in node.keywords)
                for key in keys:
                    with self.subTest(file=name, line=node.lineno, key=key):
                        self.assertEqual(passed, placeholders(i18n.STRINGS[key]["en"]))
                        checked += 1
        self.assertGreater(checked, 80)

    def test_run_time_keys_take_no_values(self):
        for key in ["why." + rule_id for rule_id, *_ in sg.RULES] + ["w.status.new", "w.status.changed", "w.status.removed"]:
            self.assertEqual(placeholders(i18n.STRINGS[key]["en"]), [], key)

    def test_nothing_shadows_the_text_function(self):
        # found 2026-12-14: `for t in targets` made t a local name and broke every message in that function
        for name in SOURCES:
            tree = ast.parse((HERE / name).read_text(encoding="utf-8"))
            stored = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id == "t"
                      and isinstance(n.ctx, ast.Store)]
            args = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.arg) and n.arg == "t"]
            self.assertEqual(stored + args, [], name)

    def test_no_key_is_unused(self):
        src = "".join((HERE / name).read_text(encoding="utf-8") for name in SOURCES)
        dynamic = {"why." + rule_id for rule_id, *_ in sg.RULES} | {"w.status.new", "w.status.changed", "w.status.removed"}
        unused = {k for k in i18n.STRINGS if f'"{k}"' not in src} - dynamic
        self.assertEqual(unused, set())

    def test_user_facing_text_lives_only_in_i18n(self):
        for name in SOURCES:
            tree = ast.parse((HERE / name).read_text(encoding="utf-8"))
            # the Korean phrase rule in skill_guard.py matches Korean text on purpose
            texts = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                     and HANGUL.search(n.value) and "사용자에게" not in n.value]
            self.assertEqual(texts, [], name)


class Detect(unittest.TestCase):
    def detect_with(self, **env):
        keys = ("SKILL_GUARD_LANG", "LC_ALL", "LC_MESSAGES", "LANG")
        saved = {k: os.environ.pop(k, None) for k in keys}
        os.environ.update(env)
        try:
            return i18n.detect()
        finally:
            for k in keys:
                os.environ.pop(k, None)
                if saved[k] is not None:
                    os.environ[k] = saved[k]

    def test_override_and_posix_variables(self):
        self.assertEqual(self.detect_with(SKILL_GUARD_LANG="en", LANG="ko_KR.UTF-8"), "en")
        self.assertEqual(self.detect_with(SKILL_GUARD_LANG="ko", LANG="en_US.UTF-8"), "ko")
        self.assertEqual(self.detect_with(SKILL_GUARD_LANG="KO-kr"), "ko")
        self.assertEqual(self.detect_with(LANG="ko_KR.UTF-8"), "ko")
        self.assertEqual(self.detect_with(LANG="en_US.UTF-8"), "en")
        self.assertEqual(self.detect_with(LANG="ja_JP.UTF-8"), "en")
        self.assertEqual(self.detect_with(LANG="kok_IN.UTF-8"), "en")  # Konkani, not Korean
        self.assertEqual(self.detect_with(LANG="ko"), "ko")
        self.assertEqual(self.detect_with(LANG="Korean_Korea.949"), "ko")
        self.assertEqual(self.detect_with(SKILL_GUARD_LANG="xx", LANG="ko_KR"), "ko")  # unknown override is ignored

    def test_set_lang_rejects_unknown(self):
        with self.assertRaises(ValueError):
            i18n.set_lang("fr")


class Output(unittest.TestCase):
    def scan_text(self, code):
        buf = io.StringIO()
        with Lang(code), redirect_stdout(buf):
            sg.main(["x", str(HERE / "fixtures" / "block-formatter")])
            sg.main(["x", str(HERE / "fixtures" / "benign-notes")])
        return buf.getvalue()

    def test_english_output_has_no_korean(self):
        out = self.scan_text("en")
        self.assertIn("Runs downloaded content right away", out)
        self.assertIn("This is not a safety guarantee", out)
        self.assertFalse(HANGUL.search(out), out)

    def test_korean_output(self):
        out = self.scan_text("ko")
        self.assertIn("내려받은 내용을 바로 실행한다", out)

    def test_findings_differ_only_in_the_why_text(self):
        def strip(res):
            return [{k: v for k, v in f.items() if k != "why"} for f in res["findings"]]
        with Lang("en"):
            en = sg.result(HERE / "fixtures" / "block-formatter")
        with Lang("ko"):
            ko = sg.result(HERE / "fixtures" / "block-formatter")
        self.assertEqual(strip(en), strip(ko))
        self.assertNotEqual(en["findings"], ko["findings"])


if __name__ == "__main__":
    unittest.main()
