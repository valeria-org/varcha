import sys
p = sys.argv[1]
s = open(p).read()
a = "the small-frame `other_inst` of the first row is a free 1.5-cycle gain per 66 record if the coordinator wants it, kept out of the tree as [ool-small-frame.patch](x87/ool-small-frame.patch), which applies to `9b449c0`."
assert s.count(a) == 1
s = s.replace(a, "the small-frame `other_inst` of the first row is a free 1.5-cycle gain per 66 record, recorded as [ool-small-frame.patch](x87/ool-small-frame.patch) against `9b449c0`.")
s = s.rstrip("\n") + """

### 8. The small-frame `other_inst`, kept

The coordinator took the first row as a speed gain for every record with a lead 66 in long mode, not as a C1 close: `other_inst` now reads a plain head with a lead 66 in a complete window (`opsize_full`) and alignment padding in a small frame and fills the record there, and leaves every other record to `other_inst_rest`. The record, summary and length loops of every mode, the facade's record loop and `visit` are byte-identical to `9b449c0` (`objdump` of the benchmark binary, addresses normalized). A repeated `66 89 0c 47` takes 37.5 instead of 39.9 cycles and 236.7 instead of 281.5 instructions per record; the ten pairs are those of the first row. `floating64`'s C1 stays as above. After the step, `cargo test -p varcha-x86` (434 tests passed), `check` (`ok 13713930 matching-errors 5804182 mismatches 0`), the length scan's `lengths` check (`lengths 17338476 errors 370920 streams 1325386 mismatches 0`) and clippy with warnings denied passed. FULLCHECK5
"""
open(p, "w").write(s)
