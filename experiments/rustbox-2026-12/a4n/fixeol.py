# Usage (from the repo root): python3 fixeol.py  -> normalizes every modified tracked file
# to the line-ending style of its HEAD version (CRLF or LF). New files are left alone.
import subprocess, sys
files = subprocess.run(["git", "diff", "--name-only", "HEAD"], capture_output=True, text=True, check=True).stdout.split()
for f in files:
    try:
        old = subprocess.run(["git", "show", f"HEAD:{f}"], capture_output=True, check=True).stdout
    except subprocess.CalledProcessError:
        continue
    crlf = old.count(b"\r\n")
    lf = old.count(b"\n")
    style = "crlf" if crlf and crlf >= lf - 1 else ("lf" if crlf == 0 else "mixed")
    data = open(f, "rb").read()
    if style == "mixed":
        print("MIXED in HEAD, left alone:", f)
        continue
    norm = data.replace(b"\r\n", b"\n")
    if style == "crlf":
        norm = norm.replace(b"\n", b"\r\n")
    if norm != data:
        open(f, "wb").write(norm)
        print("fixed", f, style)
    else:
        print("ok", f, style)
