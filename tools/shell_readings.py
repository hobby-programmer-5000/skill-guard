"""Show what the shells on this machine do with the bytes that the scanner reads in more than
one way (views() and logical_lines() in skill_guard.py): NUL bytes, a carriage return without a
line feed, a byte order mark, a line continued inside a word.

Usage: python tools/shell_readings.py
The scripts it runs only echo a word. Nothing is checked: read the table. CI prints it for
Linux and macOS. cmd and PowerShell are not covered (Windows: see the comments in views())."""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CASES = [
    ("NUL inside a word, line 2", b"echo first\nec\0ho SECOND\n"),
    ("NUL inside a word, line 1", b"ec\0ho FIRST\necho second\n"),
    ("NUL between two words", b"echo first\necho\0SECOND\n"),
    ("CR alone between two commands", b"echo A\recho B\n"),
    ("CR alone inside a word", b"ec\rho A\n"),
    ("CR LF line ends", b"echo A\r\necho B\r\n"),
    ("backslash, line feed inside a word", b"ec\\\nho JOINED\n"),
    ("backslash, CR LF inside a word", b"ec\\\r\nho JOINED\n"),
    ("UTF-8 byte order mark first", b"\xef\xbb\xbfecho first\necho SECOND\n"),
    ("UTF-16 text with a byte order mark", "echo first\necho SECOND\n".encode("utf-16")),
    ("program header, then a line", b"MZ\x90\x00\x03\necho AFTER\n"),
    ("form feed and vertical tab between words", b"echo\x0cFF\necho\x0bVT\n"),
]


def main():
    shells = [s for s in ("bash", "sh", "dash", "zsh") if shutil.which(s)]
    for shell in shells:
        version = subprocess.run([shell, "--version"], capture_output=True, timeout=10).stdout.decode("utf-8", "replace").splitlines()
        print(f"== {shell} ({shutil.which(shell)}) {version[0] if version else ''}")
        for label, data in CASES:
            with tempfile.TemporaryDirectory() as tmp:
                script = Path(tmp) / "s.sh"
                script.write_bytes(data)
                done = subprocess.run([shell, str(script)], capture_output=True, stdin=subprocess.DEVNULL, timeout=10, cwd=tmp)
            err = done.stderr.replace(str(script).encode(), b"s.sh")[:70]
            print(f"  {label:42} exit {done.returncode:3}  out={done.stdout!r}  err={err!r}")
    return 0 if shells else 1


if __name__ == "__main__":
    sys.exit(main())
