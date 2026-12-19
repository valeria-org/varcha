import sys
p = sys.argv[1]
s = open(p).read()
for a, b in [("### 52. x87 in the compact view", "### 3. x87 in the compact view"),
             ("### 53. Long-mode x87 heads and WAIT", "### 4. Long-mode x87 heads and WAIT"),
             ("After step 53: `cargo test", "After step 4: `cargo test")]:
    assert s.count(a) == 1, a
    s = s.replace(a, b)
open(p, "w").write(s)
