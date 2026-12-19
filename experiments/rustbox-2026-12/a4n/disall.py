# disall.py A B: compare the normalized machine code of every function symbol in two binaries.
import subprocess, sys, re, collections
def load(path):
    syms = {}
    for line in subprocess.run(["nm", "-C", "-S", path], capture_output=True, text=True).stdout.splitlines():
        p = line.split(" ", 3)
        if len(p) == 4 and p[2] in "tTwW" and p[0] and p[1]:
            syms[int(p[0], 16)] = (p[3].replace(", varcha_x86::print::Listing>", ">"), int(p[1], 16))
    dis = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-j", ".text", path], capture_output=True, text=True).stdout
    insns = []
    for l in dis.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\t(.*)$", l)
        if m:
            insns.append((int(m.group(1), 16), re.sub(r"#.*$", "", re.sub(r"-?0x[0-9a-f]+\(%rip\)", "R(%rip)", re.sub(r"<[^>]*>", "<>", re.sub(r"\b[0-9a-f]{5,}\b|0x[0-9a-f]{5,}", "A", m.group(2)))))))
    funcs = collections.defaultdict(list)
    starts = sorted(syms)
    import bisect
    for addr, text in insns:
        k = bisect.bisect_right(starts, addr) - 1
        if k >= 0:
            s = starts[k]; name, size = syms[s]
            if addr < s + size:
                funcs[name].append(text)
    return {n: tuple(v) for n, v in funcs.items()}
A, B = load(sys.argv[1]), load(sys.argv[2])
same = [n for n in A if n in B and A[n] == B[n]]
diff = [n for n in A if n in B and A[n] != B[n]]
print("functions in both:", len(same) + len(diff), "identical:", len(same), "different:", len(diff))
for n in diff: print("  differs:", n, len(A[n]), len(B[n]))
print("only in A:", len([n for n in A if n not in B]), "only in B:", len([n for n in B if n not in A]))
for n in [n for n in B if n not in A][:10]: print("  only in B:", n)
for n in [n for n in A if n not in B][:10]: print("  only in A:", n)
