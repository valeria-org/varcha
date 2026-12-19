import sys
p = sys.argv[1]
s = open(p).read()
pairs = [
("none with a REX prefix, beside 16 heads with an operand-size override from the 16-bit integer function.",
 "none with a REX prefix, beside 14 heads with an operand-size override from the 16-bit integer function and the alignment padding."),
("timing on core 6, counting on core 7, load 1.9 to 3.2.", "timing on core 6, counting on core 7, load 1.9 to 4.3."),
("and the length scan leaves 19 of the stream's 260 heads to the summary reader, the 16 with an operand-size override,",
 "and the length scan leaves 17 of the stream's 260 heads to the summary reader, the 14 with an operand-size override,"),
("* The length scan's 16 operand-size heads of `floating64` go to the summary reader,",
 "* The length scan's 14 operand-size heads of `floating64` go to the summary reader,"),
("* **The other streams.** Their loops are the code of `75f4f76`; in the standing every time moved by at most 3% either way except `compact`, whose x87 streams gained, and C1, C2 and C3 keep their readings.",
 "* **The other streams.** Their loops are the code of `75f4f76`; in the standing their times moved by at most 4% either way (mixed's summary 3.58 to 3.44, `floating32`'s `stream` 3.90 to 4.03), as placement alone moves them, `compact` on the x87 streams aside, and C1, C2 and C3 keep their readings."),
(" FULLCHECK", ""),
]
for a, b in pairs:
    assert s.count(a) == 1, a[:50]
    s = s.replace(a, b)
open(p, "w").write(s)
