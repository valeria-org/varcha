# disdiff.py A B PREFIX: compare the normalized machine code of every function whose demangled name starts with PREFIX.
import subprocess, sys, re
def syms(path):
    out = subprocess.run(["nm", "-C", "-S", path], capture_output=True, text=True).stdout
    d = {}
    for line in out.splitlines():
        p = line.split(" ", 3)
        if len(p) == 4 and p[2] in "tT" and p[3].startswith(sys.argv[3]):
            name = p[3].replace(", varcha_x86::print::Listing>", ">")
            d.setdefault(name, []).append((int(p[0], 16), int(p[1], 16)))
    return d
def code(path, a, n):
    out = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-C", f"--start-address={a}", f"--stop-address={a+n}", path], capture_output=True, text=True).stdout
    lines = [l.split("\t", 1)[1] for l in out.splitlines() if re.match(r"^\s*[0-9a-f]+:\t", l)]
    return [re.sub(r"<[^>]*>", "<>", re.sub(r"\b[0-9a-f]{5,}\b|0x[0-9a-f]{5,}", "A", l)) for l in lines]
A, B = syms(sys.argv[1]), syms(sys.argv[2])
same = diff = 0
for name in sorted(set(A) | set(B)):
    if name not in A or name not in B:
        print("only in", "A" if name in A else "B", name); continue
    if len(A[name]) != len(B[name]):
        print("count differs", name); diff += 1; continue
    ca = [code(sys.argv[1], a, n) for a, n in A[name]]
    cb = [code(sys.argv[2], a, n) for a, n in B[name]]
    if sorted(map(tuple, ca)) == sorted(map(tuple, cb)):
        same += 1
    else:
        diff += 1
        print("differs", name, [len(c) for c in ca], [len(c) for c in cb])
print("identical", same, "different", diff)
