"""Generate the 16/32-bit streams as benchmarks/zydis/run.py does (paired=True)."""
import importlib.util, sys
from pathlib import Path
from hashlib import sha256
import csv
root, tests, out = map(Path, sys.argv[1:4])
spec = importlib.util.spec_from_file_location("legacy", root / "benchmarks/x86-legacy/run.py")
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
g.OUT = out
out.mkdir(parents=True, exist_ok=True)
g.workloads(tests, paired=True)
pins = {r["stream"]: r for r in csv.DictReader(open(root / "benchmarks/zydis/streams.csv"))}
for name in ("floating16", "floating32", "compiler16", "compiler32"):
    data = (out / f"{name}.bin").read_bytes()
    ok = sha256(data).hexdigest() == pins[name]["sha256"] and len(data) == int(pins[name]["bytes"])
    print(name, len(data), "pin ok" if ok else "PIN MISMATCH")
