import sys
p = sys.argv[1]
s = open(p).read()
a = "clippy with warnings denied and `rustfmt`. FULLCHECK3"
assert s.count(a) == 1
b = "clippy with warnings denied and `rustfmt`. The full verification at `dfc47c8`, whose code is the round's end, passed: `tools/verify.py` (1,896 tests passed by the count of test-result lines, the freestanding consumers linked), the C and C++ clients (507 parity rows, 512 profile bit positions), the ABI 6 layout check (303 functions, 119 records), the Python tests (436), the A64 oracle (5,910,594 cases, digest `81e58656…`, 0 differences), `check` as above, the 74 fuzz reproducers and the clippy cross-checks for the two Windows targets with Rust 1.99.0 and 1.97.1."
s = s.replace(a, b)
open(p, "w").write(s)
