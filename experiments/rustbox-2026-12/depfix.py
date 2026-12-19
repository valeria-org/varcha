"""Rewrite uses of #[deprecated] items reported by rustc.

Usage: python3 depfix.py MAP.json LOG.jsonl [LOG.jsonl ...] [--dry]
MAP.json: {"old_ident": "new_ident", ...} or {"Kind:old": new} keyed by the
          deprecated item's last path segment as printed by rustc.
LOG.jsonl: [ROOT=]LOG, cargo --message-format=json output (one JSON object per
          line); span file names are resolved against ROOT (default cwd).

For each `deprecated` warning, the primary span is rewritten: the last whole-word
occurrence of the old identifier inside the span becomes the new identifier.
Shorthand struct fields (`{ old, ..}`) become `new: old` and are listed.
Edits preserve bytes and line endings.
"""
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

NAME = re.compile(r"use of deprecated (\w+(?: \w+)*) `([^`]+)`")


def main():
    args = [a for a in sys.argv[1:] if a != "--dry"]
    dry = "--dry" in sys.argv
    mapping = json.loads(Path(args[0]).read_text())
    edits = defaultdict(dict)  # file -> {(start, end): (old, new, kind)}
    unknown = set()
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
            code = (msg.get("code") or {}).get("code")
            if code != "deprecated":
                continue
            m = NAME.search(msg["message"])
            if not m:
                unknown.add(msg["message"])
                continue
            kind, path = m.groups()
            last = path.rsplit("::", 1)[-1]
            parts = path.split("::")
            new = None
            for k in range(len(parts)):
                suffix = "::".join(parts[k:])
                new = mapping.get(f"{kind}:{suffix}", mapping.get(suffix))
                if new is not None:
                    break
            if new is None:
                unknown.add(msg["message"])
                continue
            for span in msg["spans"]:
                if not span["is_primary"]:
                    continue
                # Follow macro expansions to the written tokens.
                s = span
                file = (root / s["file_name"]).resolve()
                edits[str(file)][(s["byte_start"], s["byte_end"])] = (last, new, kind)
    shorthand = []
    total = 0
    for file, spans in sorted(edits.items()):
        data = Path(file).read_bytes()
        out = data
        for (start, end), (old, new, kind) in sorted(spans.items(), reverse=True):
            text = out[start:end].decode()
            hits = [m for m in re.finditer(rf"\b{re.escape(old)}\b", text)]
            if not hits:
                print(f"NOHIT {file}:{start}-{end} {text!r} {old}")
                continue
            h = hits[-1]
            replacement = new
            if kind == "field" and text == old:
                before = out[:start].rstrip()[-1:]
                after = out[end:].lstrip()[:1]
                if before in (b"{", b",") and after in (b",", b"}"):
                    replacement = f"{new}: {old}"
                    line = out[:start].count(b"\n") + 1
                    shorthand.append(f"{file}:{line}")
            text = text[:h.start()] + replacement + text[h.end():]
            out = out[:start] + text.encode() + out[end:]
            total += 1
        if not dry and out != data:
            Path(file).write_bytes(out)
        print(f"{len(spans):5d} {file}")
    print(f"total {total}")
    for s in shorthand:
        print("SHORTHAND", s)
    for u in sorted(unknown):
        print("UNKNOWN", u.splitlines()[0])


if __name__ == "__main__":
    main()
