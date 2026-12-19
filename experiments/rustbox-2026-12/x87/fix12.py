import sys
p = sys.argv[1]
s = open(p).read()
a = "and clippy with warnings denied passed. FULLCHECK5"
assert s.count(a) == 1
s = s.replace(a, "and clippy with warnings denied passed. The full verification at `1f125ad` passed: `tools/verify.py` (1,896 tests passed by the count of test-result lines; the freestanding consumers linked at 2,037,912 bytes for `aarch64-unknown-none` and 1,910,424 for `x86_64-unknown-none`, as before the step), the C and C++ clients (507 parity rows, 512 profile bit positions), the ABI 6 layout check (303 functions, 119 records), the Python tests (436), the A64 oracle (5,910,594 cases, digest `81e58656…`, 0 differences), `check` as above, the 74 fuzz reproducers and the clippy cross-checks for the two Windows targets with Rust 1.99.0 and 1.97.1.")
open(p, "w").write(s)
