"""intel: check that the scanner catches the attack techniques that are going around.

Each file in techniques/ describes one published technique as an inert sample: the files of a
skill or repository that uses it, written with reserved addresses only. This script builds each
sample in a temporary folder, scans it with skill_guard and compares the result with what the
entry asks for. An entry marked "gap" is a technique that the rules do not catch yet.
Usage:
  python -I intel.py [--json]
Status of a technique: CAUGHT, GAP (a known gap), LOST (it was caught and is not any more),
FIXED (it is marked as a gap and is caught now: remove the mark), SKIPPED (the sample cannot be
built on this system or account: a link it needs, or a name that the system does not take; so
nothing was checked).
Exit code: 0 every technique is caught, 1 there is a GAP, FIXED or SKIPPED, 2 there is a LOST,
64 usage, no entries or an entry that is not valid, 70 the check itself failed.

A sample is never run, and nothing is fetched. Entries are written by hand or by the procedure
in techniques/README.md, and read by a person before they are committed.
"""
import ipaddress
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))  # our own folder only (python -I drops it)
import skill_guard as sg  # noqa: E402
from i18n import t  # noqa: E402

FOLDER = Path(__file__).resolve().parent / "techniques"
OPTIONAL = {"links", "rules", "gap"}
REQUIRED = {"id", "name", "seen", "added", "sources", "summary", "files", "want"}
STATUSES = ("CAUGHT", "GAP", "LOST", "FIXED", "SKIPPED")

MAX_ENTRY_BYTES = 256 * 1024  # the JSON file of one entry
MAX_SAMPLE_BYTES = 64 * 1024  # all files of one sample together
MAX_FILES = 20
MAX_LINKS = 10
# Bytes of a path as UTF-8: a name of 100 Korean letters is 303 bytes, and Linux takes 255.
# Short, so that the path under the temporary folder stays below the 260 characters of Windows.
MAX_PATH = 120

ID_RE = re.compile(r"[a-z0-9]{1,20}(?:-[a-z0-9]{1,20}){0,5}")
RULE_RE = re.compile(r"[A-Z]{2,12}(?:-[A-Z]{2,12}){0,3}")
SEEN_RE = re.compile(r"\d{4}-\d{2}(?:-\d{2})?")
ADDED_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
# Names that Windows opens as a device, whatever follows the first dot: writing to them does
# not make a file. The ports also count with a superscript digit.
DEVICES = ({"con", "prn", "aux", "nul", "conin$", "conout$"}
           | {f"{name}{n}" for name in ("com", "lpt") for n in "0123456789\u00b9\u00b2\u00b3"})

# Addresses that lead nowhere (RFC 2606, 5737, 3849, 6761) and this computer itself.
RESERVED_NAMES = (".invalid", ".example", ".test", ".localhost", ".example.com", ".example.net", ".example.org")
RESERVED_HOSTS = {"localhost", "example.com", "example.net", "example.org"}
RESERVED_NETS = [ipaddress.ip_network(net) for net in
                 ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8", "2001:db8::/32", "::1/128")]
HOST_RE = re.compile(r"[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,20}")
ANY_URL = re.compile(r"[a-z][a-z0-9+.-]{1,15}://[^\s)\"'<>`]{1,300}", re.IGNORECASE)
# A browser and Node read "https:\\host", "https:/host" and "https:host" as "https://host".
LOOSE_URL = re.compile(r"(?<![a-z0-9+.-])(?:https?|wss?|ftp):(?!//)[^\s)\"'<>`]{1,80}", re.IGNORECASE)
BARE_IP = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?!\.?\d)")
QUOTES = "\"'`"
ENDS = " \t\r\n,;)]}<>|&+"  # what may follow an address that has no path yet, also after a quote


class Bad(Exception):
    """An entry that is not valid. The text is a fixed English word (and the address, for an
    address): it names the part of the entry to look at."""


def inert_host(host):
    host = host.rstrip(".").lower()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # letters, digits, dots and hyphens only: programs do not agree on a name with anything
        # else in it ("evil.tld\.example.com" is evil.tld to a browser and to Node)
        return bool(HOST_RE.fullmatch(host)) and (host in RESERVED_HOSTS or host.endswith(RESERVED_NAMES))
    return any(ip in net for net in RESERVED_NETS)


def live_address(text):
    """The first address in the text that is not a reserved one, or None. An address that
    programs read in different ways counts as live: a scheme without "//", a backslash in the
    host, a host that the text after a quote can make longer ("https://example.com''@evil.tld"
    is one word to a shell). A four-part number counts as an address unless "v" stands before it.

    Not seen: a host written without a scheme (`curl name.tld/x`), and an address that the
    sample puts together when it runs. That is for the person who reads the entry."""
    m = LOOSE_URL.search(text)
    if m:
        return m.group()[:80]
    for m in ANY_URL.finditer(text):
        url = m.group()
        try:
            parts = urlsplit(url)
            host = parts.hostname
        except ValueError:
            return url[:80]
        if not host or "\\" in parts.netloc or not inert_host(host):
            return url[:80]
        if not any(c in url.split("://", 1)[1] for c in "/?#"):  # the host may not be whole yet
            at = m.end()
            while at < len(text) and text[at] in QUOTES:
                at += 1
            if text[at:at + 1] not in ENDS:  # "" at the end of the text is in every string
                return text[m.start():at + 20][:80]
    for m in BARE_IP.finditer(text):
        at = m.start()
        version = text[at - 1:at] in ("v", "V") and not text[max(at - 2, 0):at - 1].isalnum()
        if not version and not inert_host(m.group(1)):
            return m.group(1)
    return None


def parts_of(rel):
    """A path inside the sample as a tuple of names, or Bad: nothing that leaves the sample,
    and no name that Windows reads as something else."""
    try:
        fits = isinstance(rel, str) and 0 < len(rel.encode("utf-8")) <= MAX_PATH
    except UnicodeEncodeError:  # half of a surrogate pair: no file system takes it
        fits = False
    if not fits or rel.startswith("/"):
        raise Bad("path")
    parts = tuple(rel.split("/"))
    for part in parts:
        if (part in ("", ".", "..") or part[-1] in ". " or part.split(".")[0].rstrip(" ").lower() in DEVICES
                or any(ord(c) < 32 or c in '\\:<>"|?*' for c in part)):
            raise Bad("path")
    return parts


def text_of(data, key, most):
    value = data[key]
    if not isinstance(value, str) or not 0 < len(value) <= most:
        raise Bad(key)
    return value


def entry(path):
    """Read and check one entry. Everything in it may come from a page that an attacker wrote."""
    try:
        if not path.is_file() or path.stat().st_size > MAX_ENTRY_BYTES:
            raise Bad("size")
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        raise Bad("JSON") from None
    if not isinstance(data, dict) or not REQUIRED <= set(data) <= REQUIRED | OPTIONAL:
        raise Bad("keys")
    if data["id"] != path.stem or not ID_RE.fullmatch(text_of(data, "id", 125)):
        raise Bad("id")
    text_of(data, "name", 100)
    text_of(data, "summary", 1000)
    if not SEEN_RE.fullmatch(text_of(data, "seen", 10)) or not ADDED_RE.fullmatch(text_of(data, "added", 10)):
        raise Bad("date")
    sources = data["sources"]
    if (not isinstance(sources, list) or not 0 < len(sources) <= 10 or not all(
            isinstance(s, str) and s.startswith("https://") and len(s) <= 300 and not re.search(r"\s", s) for s in sources)):
        raise Bad("sources")
    if not isinstance(data["want"], str) or data["want"] not in sg.RANK:  # a list cannot be looked up
        raise Bad("want")
    rules = data.get("rules", [])
    if not isinstance(rules, list) or len(rules) > 10 or not all(isinstance(r, str) and RULE_RE.fullmatch(r) for r in rules):
        raise Bad("rules")
    if data.get("gap", True) is not True:  # no mark means "caught": false would be a second way to say it
        raise Bad("gap")

    files = data["files"]
    if not isinstance(files, dict) or not 0 < len(files) <= MAX_FILES:
        raise Bad("files")
    names, folders, size = set(), set(), 0
    for rel, text in files.items():
        parts = tuple(p.lower() for p in parts_of(rel))  # Windows has one file for two spellings
        if not isinstance(text, str) or parts in names:
            raise Bad("files")
        try:
            size += len(text.encode("utf-8"))
        except UnicodeEncodeError:
            raise Bad("files") from None
        names.add(parts)
        folders |= {parts[:n] for n in range(1, len(parts))}
        address = live_address(text)
        if address:
            raise Bad("address " + address)
    if size > MAX_SAMPLE_BYTES or names & folders:
        raise Bad("files")

    links = data.get("links", {})
    if not isinstance(links, dict) or len(links) > MAX_LINKS:
        raise Bad("links")
    made = set()
    for rel, target in links.items():
        parts = tuple(p.lower() for p in parts_of(rel))
        dest = tuple(p.lower() for p in parts_of(target))
        taken = parts in names | folders | made or any(parts[:n] in names | made for n in range(1, len(parts)))
        if taken or dest not in names | folders:  # a link points at a file or folder of the sample, never outside
            raise Bad("links")
        made.add(parts)
    return data


def load(folder):
    """(entries, [(file name, what is wrong)]) for the *.json files of the folder, in name order."""
    items, bad = [], []
    for path in sorted(folder.glob("*.json")):
        try:
            items.append(entry(path))
        except Bad as e:
            bad.append((path.name, str(e)))
    return items, bad


def link(p, dest):
    """Make p a link to dest. False when this system or account cannot: a symbolic link on
    Windows needs a right that an ordinary account lacks, and a junction only points at a folder."""
    try:
        os.symlink(os.path.relpath(dest, p.parent), p, target_is_directory=dest.is_dir())
        return True
    except (OSError, NotImplementedError):
        if sys.platform != "win32" or not dest.is_dir():
            return False
    try:
        import _winapi
        _winapi.CreateJunction(str(dest), str(p))
    except (ImportError, AttributeError, OSError):
        return False
    return True


def build(item, root):
    """Write the sample under root. False when one of its links cannot be made here."""
    for rel, text in item["files"].items():
        p = root.joinpath(*rel.split("/"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))
    for rel, target in item.get("links", {}).items():
        p = root.joinpath(*rel.split("/"))
        p.parent.mkdir(parents=True, exist_ok=True)
        if not link(p, root.joinpath(*target.split("/"))):
            return False
    return True


def row(item, res, error=None):
    """What the scan of one sample means for its entry. res is None when the sample was not
    built; error is then what the system said, or None when it was a link that could not be made."""
    out = {"id": item["id"], "name": sg.clean(item["name"]), "status": "SKIPPED", "want": item["want"],
           "verdict": None, "rules": [], "missing": [], "error": sg.clean(error)[:200] if error else None}
    if res is None:
        return out
    fired = {f["rule"] for f in res["findings"]}
    missing = sorted(set(item.get("rules", [])) - fired)
    caught = sg.RANK.get(res["verdict"], 0) >= sg.RANK[item["want"]] and not missing
    if "gap" in item:
        status = "FIXED" if caught else "GAP"
    else:
        status = "CAUGHT" if caught else "LOST"
    out.update(status=status, verdict=res["verdict"], rules=sorted(fired), missing=missing)
    return out


def check(items):
    rows = []
    for item in items:
        with tempfile.TemporaryDirectory(prefix="sg-intel-") as tmp:
            root = Path(tmp) / "sample"
            root.mkdir()
            try:
                built, error = build(item, root), None
            except OSError as e:  # a name that this system does not take: the other samples are still checked
                built, error = False, f"{type(e).__name__}: {e.strerror or e}"
            rows.append(row(item, sg.result(root) if built else None, error))
    return rows


def main(argv):
    sg.utf8_output()
    if [a for a in argv[1:] if a != "--json"]:
        print(__doc__)
        return 64
    try:
        items, bad = load(FOLDER)
        for name, what in bad:
            print("intel: " + t("in.bad_entry", file=sg.clean(name), what=sg.clean(what)), file=sys.stderr)
        if not bad and not items:
            print("intel: " + t("in.none", path=FOLDER), file=sys.stderr)
        if bad or not items:
            return 64
        rows = check(items)
    except Exception as e:  # exit 1 would read as "a known gap": say that there is no result
        print("intel: " + t("in.crash", err=f"{type(e).__name__}: {sg.clean(e)[:200]}"), file=sys.stderr)
        return 70
    counts = {status: sum(r["status"] == status for r in rows) for status in STATUSES}
    if "--json" in argv:
        print(json.dumps({"techniques": rows, "counts": counts}, ensure_ascii=False, indent=2))
    else:
        print(t("in.header"))
        for r in rows:
            print(f"  {r['status']:7} {r['id']:40} {r['verdict'] or '-':5} / {r['want']:5}  {', '.join(r['rules'])}")
            if r["missing"]:
                print("        └ " + t("in.missing", rules=", ".join(r["missing"])))
            if r["error"]:
                print("        └ " + t("in.unbuilt", err=r["error"]))
        print(t("in.summary", caught=counts["CAUGHT"], gap=counts["GAP"], lost=counts["LOST"],
                fixed=counts["FIXED"], skipped=counts["SKIPPED"]))
        if counts["LOST"]:
            print(t("in.lost"))
        if counts["FIXED"]:
            print(t("in.fixed"))
        if counts["SKIPPED"]:
            print(t("in.skipped"))
    if counts["LOST"]:
        return 2
    return 1 if counts["GAP"] or counts["FIXED"] or counts["SKIPPED"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
