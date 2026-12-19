"""Insert doc lines before uniquely matching code lines, preserving the file's line ending.
Usage: insert.py FILE SPEC  where SPEC is a python file defining DOCS = [(anchor_line_stripped, [doc lines without indentation or ///]), ...]
The doc lines take the anchor line's indentation."""
import sys, runpy
path, spec = sys.argv[1], sys.argv[2]
docs = runpy.run_path(spec)["DOCS"]
b = open(path, "rb").read()
crlf = b.count(b"\r\n")
lines = b.split(b"\n")
nl = "\r\n" if crlf else "\n"
text = [l.decode() for l in lines]
# strip CR for matching
for anchor, doc in docs:
    nth = None
    if isinstance(anchor, tuple):
        anchor, nth = anchor
    idx = [i for i, l in enumerate(text) if l.rstrip("\r").strip() == anchor]
    if nth is not None and len(idx) > nth:
        idx = [idx[nth]]
    if len(idx) != 1:
        sys.exit(f"anchor {anchor!r} matched {len(idx)} times")
    i = idx[0]
    while i > 0 and text[i - 1].strip().startswith("#["):
        i -= 1
    if i > 0 and text[i - 1].strip().startswith("///"):
        sys.exit(f"anchor {anchor!r} already documented")
    indent = text[i][: len(text[i]) - len(text[i].lstrip())]
    new = [indent + ("/// " + d if d else "///") + ("\r" if crlf else "") for d in doc]
    text[i:i] = new
out = "\n".join(text).encode()
open(path, "wb").write(out)
print(f"{path}: inserted {sum(len(d) for _, d in docs)} lines for {len(docs)} items, crlf={bool(crlf)}")
