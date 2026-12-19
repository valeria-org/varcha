"""Rewrite uses of renamed struct fields reported as rustc errors.

Usage: python3 fieldfix.py MAP.json [ROOT=]LOG.jsonl ... [--dry]
MAP.json: {"old_field": "new_field"}.
Handles E0609 (no field on type), E0560 (struct has no field named) and E0026
(pattern does not have a field named). Shorthand fields become `new: old`.
"""
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

CODES = {"E0609", "E0560", "E0026", "E0559"}
FIELD = re.compile(r"field named `(\w+)`|no field `(\w+)`|does not have a field named `(\w+)`")


def main():
    args = [a for a in sys.argv[1:] if a != "--dry"]
    dry = "--dry" in sys.argv
    mapping = json.loads(Path(args[0]).read_text())
    edits = defaultdict(dict)
    other = set()
    for spec in args[1:]:
        root, _, log = spec.rpartition("=")
        root = Path(root or ".")
        for line in Path(log).read_text(errors="replace").splitlines():
            if not line.startswith("{"):
                continue
            item = json.loads(line)
            if item.get("reason") != "compiler-message":
                continue
            msg = item["message"]
            if msg["level"] != "error":
                continue
            code = (msg.get("code") or {}).get("code")
            m = FIELD.search(msg["message"])
            if code not in CODES or not m:
                if msg["spans"]:
                    other.add(msg["rendered"].splitlines()[0] + " @ " + msg["spans"][0]["file_name"]
                              + ":" + str(msg["spans"][0]["line_start"]))
                continue
            old = next(g for g in m.groups() if g)
            if old not in mapping:
                other.add(msg["message"])
                continue
            for s in msg["spans"]:
                if s["is_primary"]:
                    file = (root / s["file_name"]).resolve()
                    edits[str(file)][(s["byte_start"], s["byte_end"])] = (old, mapping[old])
    total = 0
    for file, spans in sorted(edits.items()):
        data = Path(file).read_bytes()
        out = data
        for (start, end), (old, new) in sorted(spans.items(), reverse=True):
            text = out[start:end].decode()
            hits = list(re.finditer(rf"\b{re.escape(old)}\b", text))
            if not hits:
                print(f"NOHIT {file}:{start} {text!r}")
                continue
            h = hits[-1]
            repl = new
            if text == old:
                before = out[:start].rstrip()[-1:]
                after = out[end:].lstrip()[:1]
                if before in (b"{", b",") and after in (b",", b"}"):
                    repl = f"{new}: {old}"
                    print(f"SHORTHAND {file}:{out[:start].count(b'\n') + 1}")
            text = text[:h.start()] + repl + text[h.end():]
            out = out[:start] + text.encode() + out[end:]
            total += 1
        if not dry and out != data:
            Path(file).write_bytes(out)
        print(f"{len(spans):5d} {file}")
    print(f"total {total}")
    for o in sorted(other):
        print("OTHER", o)


if __name__ == "__main__":
    main()
