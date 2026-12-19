"""Byte-level regex renames over git-tracked files, preserving line endings.

Usage: python3 rn.py RULES.json [--dry] [--root DIR] -- PATHSPEC...
RULES.json: [[pattern, replacement], ...] (Python re syntax, applied in order).
Pathspecs go to `git ls-files`; prefix with :! to exclude.
"""
import json
import re
import subprocess
import sys
from pathlib import Path


def main():
    args = sys.argv[1:]
    dry = "--dry" in args
    if dry:
        args.remove("--dry")
    root = Path.cwd()
    if "--root" in args:
        i = args.index("--root")
        root = Path(args[i + 1])
        del args[i:i + 2]
    sep = args.index("--")
    rules_file, specs = args[0], args[sep + 1:]
    rules = [(re.compile(p.encode()), r.encode()) for p, r in json.loads(Path(rules_file).read_text())]
    files = subprocess.run(["git", "ls-files", "-z", "--", *specs], cwd=root, check=True,
                           stdout=subprocess.PIPE).stdout.split(b"\0")
    total = 0
    for name in filter(None, files):
        path = root / name.decode()
        if not path.is_file():
            continue
        data = path.read_bytes()
        if b"\0" in data[:4096]:
            continue
        new = data
        count = 0
        for pattern, repl in rules:
            new, n = pattern.subn(repl, new)
            count += n
        if count:
            total += count
            print(f"{count:5d} {name.decode()}")
            if not dry:
                path.write_bytes(new)
    print(f"total {total}")


if __name__ == "__main__":
    main()
