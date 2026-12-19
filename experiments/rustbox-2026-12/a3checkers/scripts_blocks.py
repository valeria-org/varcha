import sys
from pathlib import Path
tools = Path(sys.argv[1]); sys.path.insert(0, str(tools))
import check_x86_blocks as b
sys.path.pop(0)
import varcha as v
for key, source in b.tests(Path(sys.argv[2])):
    if key != "ip_rel_64.ip_rel_fwd_bwd":
        continue
    row = b.fixture(key, source)
    items = list(v.Decoder(row.profile, row.original, row.ip))
    plain = v.assemble([v.Block(row.base, items)], branches=row.policy)
    print("ip", hex(row.ip), "base", hex(row.base), "policy", row.policy)
    print("fixups", [(hex(f.target), f) for f in plain.fixups])
    for i in items:
        print(hex(i.ip), i.format())
