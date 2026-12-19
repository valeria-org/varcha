import sys
p = sys.argv[1]
s = open(p).read()
a = "The patches are in the round's notes for a decision."
assert s.count(a) == 1
s = s.replace(a, "Each variant changes only the named tables from `const NAME: &[T; N] = &{` to `static NAME: [T; N] = {`, so the choice is the coordinator's to make in a line per table.")
open(p, "w").write(s)
