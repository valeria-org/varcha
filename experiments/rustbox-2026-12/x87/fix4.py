import sys
p = sys.argv[1]
s = open(p).read()
a = "After step 4: `cargo test -p varcha-x86` (433 tests passed), `check` (`ok 13713930 matching-errors 5804182 mismatches 0`), the length scan's `lengths` check (`lengths 17338476 errors 370920 streams 1325386 mismatches 0`), clippy with warnings denied and `rustfmt`."
assert s.count(a) == 1
b = a + " The full verification at `a1d4d1d`, whose code is the round's end, passed: `tools/verify.py` (1,894 tests passed by the count of test-result lines, the freestanding consumers linked), the C and C++ clients (507 parity rows, 512 profile bit positions), the ABI 6 layout check (303 functions, 119 records), the Python tests (436), the A64 oracle (5,910,594 cases, digest `81e58656…`, 0 differences), `check` as above, the 74 fuzz reproducers and the clippy cross-checks for the two Windows targets with Rust 1.99.0 and 1.97.1."
s = s.replace(a, b)
open(p, "w").write(s)
