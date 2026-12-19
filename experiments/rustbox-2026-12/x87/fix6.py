import sys
p = sys.argv[1]
s = open(p).read()
pairs = [
("| floating16 | `main` | 37.73 | 43.02 | 53.90 | 37.31 | 48.27 | 1.11–1.19 | 1.42–1.46 | 1.09–1.13 |",
 "| floating16 | `main` | 37.15 | 42.75 | 53.35 | 36.41 | 47.67 | 1.14–1.15 | 1.46–1.47 | 1.11–1.12 |"),
("| floating32 | `main` | 31.79 | 36.53 | 46.34 | 32.44 | 42.20 | 1.11–1.35 | 1.40–1.67 | 1.07–1.28 |",
 "| floating32 | `main` | 31.53 | 36.10 | 45.68 | 31.99 | 41.65 | 1.14–1.15 | 1.43 | 1.10–1.11 |"),
("| compiler16 | `main` | 6.46 | 6.31 | 16.55 | 39.03 | 48.45 | 0.95–1.06 | 0.41–0.44 | 0.33–0.35 |",
 "| compiler16 | `main` | 6.41 | 6.21 | 16.23 | 38.47 | 48.01 | 0.97–0.99 | 0.41–0.43 | 0.33–0.34 |"),
("| compiler32 | `main` | 4.75 | 5.42 | 14.82 | 33.28 | 41.42 | 1.10–1.38 | 0.43–0.53 | 0.34–0.42 |",
 "| compiler32 | `main` | 4.69 | 4.95 | 13.87 | 32.78 | 40.97 | 1.05–1.10 | 0.42–0.43 | 0.34–0.35 |"),
("* **C6** passes on both x87 streams. Six rotations at a load of about 3, medians in ns per instruction, ratios within rotations:",
 "* **C6** passes on both x87 streams. Six rotations at a load of about 3, medians in ns per instruction, ratios within rotations. The `main` rows come from three rotations of the third round (load 0.9) with a library built by rustc 1.100.1, against that session's Zydis run: the first runs' `main` library had been built outside `varcha-ws` by rustc 1.98.0 (see the third section)."),
("The interface's cost per x87 record fell with the record: at `main` the C batch took 5.3 and 4.7 ns more than the Rust loop, now −0.2 and −0.3 ns.",
 "The interface's cost per x87 record fell with the record: at `main` the C batch took 5.6 and 4.6 ns more than the Rust loop, now −0.2 and −0.3 ns."),
("C decoding with header and operands takes 17.52 ns on `floating64` (53.76 at `75f4f76`), 0.40–0.42 times Zydis's visible operands (41.77) and 0.33 times its full decoding (52.73), from 1.23–1.29 and 1.01–1.02; the C batch is 1.07–1.11 times the Rust packed loop (0.99–1.01 at `75f4f76`, when both took the general reader).",
 "C decoding with header and operands takes 17.52 ns on `floating64`, 0.40–0.42 times Zydis's visible operands (41.77) and 0.33 times its full decoding (52.73); the C batch is 1.07–1.11 times the Rust packed loop. At `75f4f76`, with the library built by rustc 1.100.1 (third section), it took 52.75 ns, 1.31–1.32 and 1.03–1.04 times Zydis's, and the batch 1.03 times the Rust loop, when both took the general reader."),
]
for a, b in pairs:
    assert s.count(a) == 1, a[:60]
    s = s.replace(a, b)
open(p, "w").write(s)
