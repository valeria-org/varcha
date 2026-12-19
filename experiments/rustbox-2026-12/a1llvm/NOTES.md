# A1 LLVM re-run notes (15 December 2026)

Worktree /home/claude/projects/varcha-ws/varcha-a3, branch owner/a1-llvm from fa653b9.
LLVM trees: /home/claude/projects/varcha-ws/llvm-mc-a8d64261 (HEAD a8d64261bc4d45209be621bd01a4349aa99e50dd), data only.
iced: /home/claude/projects/varcha-ws/iced (eb021de2c). gas: /home/claude/projects/refs/gas-i386/i386 (3e4ea664).
XED ZIP: /home/claude/projects/refs/xed/xed-65b44abb...zip, mbuild c40618ac ZIP beside it.

## Plan
1. cargo build --release -p varcha-c (CARGO_INCREMENTAL=0, E-cores) -> libvarcha.so
2. venv in target/ with .pth to bindings/python (keeps python -I), VARCHA_LIBRARY set
3. XED extract + build into target/xed-src, adapter with clang
4. check_xed_inventory.py with real --llvm --llvm-dis
5. consumers (as frozen/consumers.sh) + operand + family clients
6. check_avx_census.py --llvm --llvm-dis --patterns; vector_select with VARCHA_AVX_CENSUS
7. check_xed_more.py --llvm
8. Rust llvm_x86_files_* / binutils_i386_files_* (references.py --llvm-x86 subset)

## Log
- libvarcha.so: cargo build --release --offline -p varcha-c (rustc 1.100.1), ok.
- venv target/venv-a1 (--without-pip) + varcha-worktree.pth -> bindings/python; python -I works with VARCHA_LIBRARY.
- XED: ZIP sha256 db5ac8f4... (as before); mbuild c40618ac; extracted to target/xed-src/{xed,mbuild};
  `python3 -B mfile.py --shared --no-werror -j 12` (GCC 15) 18 s rc 0. Adapter clang 21.1.8 same flags.
  --table sha = SLOTS_SHA 061036978f... dgen files differ from main's xed-linux only in ###FILE path comments.
- check_xed_inventory.py with real --llvm/--llvm-dis: rc 0, 33 s. DB/SLOTS/POOL/RESULT pass. All figures as frozen log.
  inputs.tsv byte-identical to bench-data x86/xed-inventory/inputs.tsv (sha 71bb8f7d...).
  forms/slots/witnesses differ from the 14 Dec bench-data (later Varcha changes: reserved-bf16-sae, data32 push text) - same as frozen run.
- consumers.sh (a1llvm/consumers.sh): all rc 0. vector-cpuid, vector-witnesses, scalar, rex2, xed, apx-census,
  xed-more (no llvm), redundant: logs identical to frozen/c-*.log (modulo timing lines).
  operand client: table/totals exact as XED-INVENTORY.md. family client: FAMILIES.md table exact.
- check_xed_more.py --llvm: 5226/5226 LLVM examples, 14915 feature comparisons; XED 648/652 (+4 strict-invalid NOPs). = XED-MORE.md.
- check_avx_census.py --llvm --llvm-dis: pass, table = AVX-CENSUS.md (925/925, 5920+14, 1196/2121), 443+61=504 typed forms. TSV target/avx-census.tsv (926 lines).
- Rust fixtures (cargo test -p varcha -p varcha-arm -p varcha-x86 --features varcha/all,varcha/std -- --ignored llvm_x86_files_ binutils_i386_files_): 11 passed (6 LLVM, 5 GNU), 49 s.
- DIFFERENCE 1: vector_select reference::iced_vector_selection with VARCHA_AVX_CENSUS: expected (1115,0,26) got (1113,2,26).
  The 2 unavailable = census literal rows 62f57f1868d3 / 62f57f186ad3 (reserved-bf16-sae, made unavailable by 7c16162).
  Stale test expectation, never re-run since (needs VARCHA_LLVM_X86). Reviewed class reserved-bf16-sae. Test now asserts
  (1113,2,26) and that the unavailable rows are exactly those two literals with invalid_operand diagnostics. Passes.
  VECTOR-SELECT.md row "XED, GNU and LLVM additions 1,115 | 0" and "54,927 checked inputs" need update -> 1,113 | 2, 54,925.
- Haruspex default and --all-records on this tree: identical to frozen logs.
- references.py --llvm --llvm-x86 --binutils-i386 running in background (references.log).
- Census selection count: scripts/count_selection.py (wraps check_selection, checker unchanged) -> 5932 + 190 = 6122.
  coverage/x86.psv row 35 (6124) and EVIDENCE.md (6,124; 54,927) stale since 7c16162 -> corrected; row 209 1115 -> 1113.
- Docs edited: VECTOR-SELECT.md (CRLF kept), AVX-CENSUS.md (CRLF kept), XED-MORE.md, EVIDENCE.md, coverage/x86.psv. coverage.py rc 0.
- references.py --llvm --llvm-x86 --binutils-i386 (full): rc 1, 191 s. Stops in varcha-arm effects_ledger:
  llvm_implicit_state needs VARCHA_LLVM_RECORDS (runner does not pass it); qemu_sve_fp_status needs qemu-system-aarch64 (not installed).
  Both A64, outside A1. 16 tests passed before that. -> running x86 part separately (refs-x86.sh, --no-fail-fast).
- Commit dbd1610: vector_select reference fix + VECTOR-SELECT/EVIDENCE/coverage rows 35, 209.
- refs-x86.sh (x86 part of references.py, --no-fail-fast): ignored tests rc 0 (69 ok, 275 s, includes llvm-mc 21.1.8 tests);
  check_format, check_memory, check_stack, check_encoder rc 0; check_decoder plain rc 0 (7 iced ledger categories, 101 diffs);
  each --*-effects flag alone rc 0 except --fixed01-effects.
  FAIL check_info + check_decoder --fixed01-effects: stale since 31b593a (A3 round 2), not A1. Probe (temp edit, reverted):
    VMRUN 16/32 (flags written), VMLAUNCH/VMRESUME 32/64 (flags written), INT3/INT n/INT1 64 + INTO 32 (flags image read, IF clear),
    SHLD/SHRD imm masked-zero count 64 (writes 0), then check_info/usage.rs VEX gather dest 'R' vs 'r' (ConditionalRead).
    All already reviewed in benchmarks/comparison check_effects (flags/vm-entry, flags/interrupt, ...). Reported, not fixed (A3).
  FAIL check_selection (XED witnesses): structural 10 vs 4, 93527, 129853 -> stale since 7c16162. Fixed in 7d09fbd + SCALAR-SELECT.md, coverage row 210.
- Commits: dbd1610 (vector_select), 7d09fbd (check_selection), 7d86e40 (evidence pages).
- fullcheck a1llvm started at 7d86e40 (logs/full-a1llvm). Pending after it: narrow AVX-CENSUS.md "every figure ... on this page" wording (doc-only).
- fullcheck at 7d86e40: all rc 0 (copy in a1llvm/fullcheck-7d86e40-summary.txt). verify 1890 passed 0 failed; oracle 81e58656, 0 differences;
  packed ok 13713930 / 5804182 / 0; fuzz 74 pass; windows 8 rc=0.
- 58f9f3b: AVX-CENSUS.md wording (doc only). fullcheck re-run at 58f9f3b in progress.
- fullcheck at 58f9f3b (final): all rc 0, same figures as at 7d86e40.
