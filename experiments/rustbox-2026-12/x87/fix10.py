import sys
p = sys.argv[1]
s = open(p).read()
a = "kept out of the tree as the patch of the round's notes."
assert s.count(a) == 1
s = s.replace(a, "kept out of the tree as [ool-small-frame.patch](x87/ool-small-frame.patch), which applies to `9b449c0`.")
open(p, "w").write(s)
