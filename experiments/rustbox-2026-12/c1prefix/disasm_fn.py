"""dis.py BIN SYMBOL-SUBSTRING [OUT]: disassemble one function with addresses made relative
to its start (jump targets too) and absolute data addresses replaced by symbol names."""
import subprocess, sys, re
binp, sym = sys.argv[1], sys.argv[2]
out = subprocess.run(["nm", "-C", "--size-sort", "-S", binp], capture_output=True, text=True).stdout
cands = [l for l in out.splitlines() if l.split(" ", 3)[-1] == sym]
assert len(cands) == 1, cands
addr, size = (int(x, 16) for x in cands[0].split()[:2])
d = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-C", f"--start-address={addr:#x}",
                    f"--stop-address={addr+size:#x}", binp], capture_output=True, text=True).stdout
lines = []
for l in d.splitlines():
    m = re.match(r"\s+([0-9a-f]+):\s+(.*)", l)
    if not m: continue
    a = int(m.group(1), 16); ins = m.group(2)
    def rel(mm):
        t = int(mm.group(1), 16)
        return f"+{t-addr:#x}" if addr <= t < addr + size else "EXT"
    ins = re.sub(r"\b([0-9a-f]{6,})\b(?= <)", rel, ins)
    ins = re.sub(r"<[^>]*>", lambda mm: mm.group(0) if "+" not in mm.group(0) or sym not in mm.group(0) else "", ins)
    ins = re.sub(r"\s*#.*$", "", ins)
    ins = re.sub(r"0x[0-9a-f]+\(%rip\)", "X(%rip)", ins)
    lines.append(f"{a-addr:5x}  {ins}")
o = "\n".join(lines) + "\n"
if len(sys.argv) > 3: open(sys.argv[3], "w").write(o)
else: sys.stdout.write(o)
