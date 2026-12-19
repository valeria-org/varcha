import sys
p = sys.argv[1]
s = open(p).read()
a = "(`lengths 17338476 errors 370920 streams 1325386 mismatches 0`). FULLCHECK4"
assert s.count(a) == 1
b = "(`lengths 17338476 errors 370920 streams 1325386 mismatches 0`). The full verification at `04e3b23`, whose code is the round's end, passed: `tools/verify.py` (1,896 tests passed by the count of test-result lines; the freestanding consumers linked at 2,037,912 bytes for `aarch64-unknown-none` and 1,910,424 for `x86_64-unknown-none`, the sizes measured above), the C and C++ clients (507 parity rows, 512 profile bit positions), the ABI 6 layout check (303 functions, 119 records), the Python tests (436), the A64 oracle (5,910,594 cases, digest `81e58656…`, 0 differences), `check` as above, the 74 fuzz reproducers and the clippy cross-checks for the two Windows targets with Rust 1.99.0 and 1.97.1."
s = s.replace(a, b)
open(p, "w").write(s)
