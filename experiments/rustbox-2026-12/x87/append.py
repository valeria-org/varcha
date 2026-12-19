import sys
doc, sec = sys.argv[1], sys.argv[2]
s = open(doc).read()
add = open(sec).read()
open(doc, "w").write(s.rstrip("\n") + "\n" + add)
