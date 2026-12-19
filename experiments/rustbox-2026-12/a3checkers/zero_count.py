import varcha as v
from dataclasses import replace
p = replace(v.Profile.default(v.Target.X86), mode=64)
for hx in ["c1e600", "c1e620", "0fa4ce00", "0fa4ce20", "0fa4ce01", "480fa4ce00", "0fa418 00".replace(" ", ""), "c12000"]:
    i = v.decode(p, bytes.fromhex(hx))
    e = i.effects
    print(hx, i.format(), "reads", bin(e.reads), "writes", bin(e.writes))
