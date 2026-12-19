# A3 checkers follow-up (15 December 2026)
Branch owner/a3-checkers in varcha-a3: dbac735 merge of main 6fde1b2, d4c54c6 checkers + docs.
- shld0.c probe (E-cores 8,12,16,19): 32-bit SHLD/SHRD count 0 (imm 0, imm 32, CL 0) clears RSI[63:32]; mem form faults on RO page. -> open product bug (31b593a).
- check_info: flags direct 12148 -> 12110; VM entry flags 10, interrupt flags image 4, OPEN BUG 24. usage: direct 11718 -> 11694,
  regs 12225 -> 12197, mem 11900 -> 11888, possible 12213/12234/12443 -> 12189/12222/12431; masked memory 401 -> 385 + VEX gather destination 16 + OPEN BUG 24.
- check_decoder --fixed01-effects: 165 rows, 10 via flags/vm-entry (2/4/4). All effects options pass.
- check_system: flags/vm-entry on 48/48/816 accepted fixed selectors.
- check_xed_effects: two verdicts (R40, M8, 28 witnesses each) relabelled OPEN PRODUCT BUG; output otherwise identical.
- Sweep (sweep.sh): all pass except check_system (fixed) and tools/check_x86_blocks.py (ip_rel_64.ip_rel_fwd_bwd fixup targets, different cause, not fixed).
## Fix round (coordinator: fix both)
- 00cb8fc merge main 13b4210. 541571a: effects.rs drops the zero-count no-write branch; tools/check_shld_zero.rs probe (E-cores 8,13,19:
  RSI upper cleared, flags preserved both patterns, RO memory faults for count 0 and 1, load ok). usage test updated.
  check_info: direct 12134 (290/903/10941), usage back to 11718/12209/11900, possible 12213/12234/12443. XED client 118 classes (was 120), total 146.
  Digest: 2054 of 15,990,780 records differ (SHLD/SHRD only); packed 15,660,821 compared, 0 differ. Ledger test (incl. ignored) passes, EFFECTS.psv unchanged.
  check_effects, check_bddisasm_mxcsr, masked_memory identical to before; check_decoder all flags, check_system, check_simd0f, check_amx, far_usage pass. x86 tests 651 pass.
- 7ecaff3: check_x86_blocks stale since cf7952d (built cf7952d~1 = 26049ce passes, cf7952d fails). Targets match iced's new_data (0x8000000000000026/...0000). Checker updated; stats unchanged.
- packed check zeroes effects before comparing (benchmarks/inst/src/bin/check.rs:27).
- fullcheck a3fix at 7ecaff3: all rc 0; oracle 81e58656 0 differences; packed ok 13713930/5804182/0; verify 1890 passed.
