# microMIPS scalar profiles

Select one of the six presets below. Addresses are byte addresses without an ISA-mode bit. A wide instruction stores the more significant halfword first in both byte orders. For instance, `0x22465ff4` is `22 46 5f f4` in big-endian mode and `46 22 f4 5f` in little-endian mode. A short form ID carries its fixed bits in the high halfword. The same bytes or ID may mean something else on another release.

The pre-R6 model uses the [microMIPS32](https://docs.alexrp.com/mips/micromips32_insns_v5_04.pdf) and [microMIPS64](https://docs.alexrp.com/mips/micromips64_insns_v5_04.pdf) 5.04 encoding supplements. For R6, see the [32-bit manual](https://docs.alexrp.com/mips/micromips32_insns_v6_05.pdf) and [MD00594 revision 6.05, chapter 11](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=455). The profiles specify encoding choices and model potential effects. They do not emulate privilege checks, memory translations or implementation-dependent coprocessor behavior.

The [integer selector inventory](INTEGER.md) separates the 45 pre-R6 and 54 R6 microMIPS64-only integer selectors from the wider signature totals below. It includes a test for the DSRA32 and DINSM encoding discrepancy.

## Construction and effects

- Pass the decoded ID and typed operands to `micro::from_code`. This reconstructs the selected width and release without source bytes or incoming slot state. Checked encoding validates edited widths, banks, reserved fields, immediate scales, ties and address ranges. Original replay remains independent. For a delayed instruction decode its emitted bytes to obtain the pending state, then decode the following instruction using that state. Move both through `encode_pair` or the layout API.
- LWM16/SWM16, LWM32/SWM32 and LDM/SDM have an immediate GPR mask and a memory operand. Use `micro::multiple(profile, ip, code, mask, base, displacement)` with a signed byte displacement. Wide lists encode one through eight consecutive registers beginning with $16, optionally $30 after all eight, and independently $31. A single $31 also works. Short lists use $29 as base and require $31 and one through four consecutive saved registers. Their offsets are multiples of four from 0 to 60. All list and pair transfers are excluded from legacy delay slots.
- LWP/SWP and LDP/SDP explicitly name the first GPR. The next GPR is implicit. Register 31 as first, a pair load with base equal to the first register, and a list load with a base in the list set `UNPREDICTABLE`. These inputs remain inspectable and replayable, and fail checked reconstruction. The [manual](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=90) calls some 64-bit results undefined. An unassigned list field fails decoding.
- With `info`, `micro::effects` expands implicit register pairs, lists, address calculation, link writes and SP/RA updates. `gpr_read` and `gpr_written` omit constant register zero. `register_mask` identifies list, pair and paired-reservation data registers, including zero. `memory_bits` spans the whole operand, `element_bits` the individual transfer and `count` the elements. The footprint is a potential access. Merges use the full width and set `partial`. Hints and SYNCI still read the address registers while reporting zero data width. Conditional stores can fail. The separate `fp_effects` query reports FP state.
- CP0 and CP2 use [the shared register banks](src/standard/system.rs). CP0 exposes the three-bit selector. CP2 register moves have two operands in microMIPS. The raw COP2 operation retains its 23-bit payload. Pre-R6 BC2F and BC2T use condition IDs, while R6 BC2EQZC and BC2NEZC use CP2 data registers. `COP2`, `EVA`, `XPA`, pre-R6 `LLB` and pre-R6 `TLBINV` are optional. Missing options preserve the structure with `available = false` and reject checked emission. XPA adds high CP0 moves. TLBINV adds TLBINV and TLBINVF. Varcha keeps the latter separate from EVA even though GNU groups them. The R6 profiles assume TLB invalidation and ERETNC. The MIPS16 profiles reject all five options.
- `standard::PcRelative::build` also accepts microMIPS. Pre-R6 ADDIUPC uses a compact GPR and a 23-bit signed field. R6 PCREL uses a full GPR. Pass absolute byte addresses. ADDIUPC and LWPC align PC down to a word, LDPC to eight bytes and ALUIPC to 64 KiB. AUIPC uses PC directly. For [LWUPC](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=307) both the description and operation use PC directly despite a note about natural alignment. The difference is visible at halfword-only aligned IPs. Layout preserves materialized addresses even when they coincide with the source block. Use an explicit reference to request rebinding.

### C, C++17 and Python

The additive ABI uses `va_mips_micro_make`, `va_mips_micro_multiple`, `va_mips_micro_effects` and `va_mips_micro_access`. The two builders produce owned operand fields. Initialize the output instruction's size first. In C++ use `mips_micro_make`, `mips_micro_multiple` and `instruction::mips_micro_effects`. The PC-relative builder uses the existing `VA_MIPS_*` PCREL selectors in both modes. Profile option names include `xpa` (bit 19) and `tlbinv` (bit 20).

```python
import varcha as va

p = va.Profile.named(va.Target.MIPS, "micromips64r6")
i = va.mips_micro_multiple(0x20005000, 0x80030000, 6, -12, profile=p)
assert i.format() == "lwm32 $16, $17, $31, -12($6)"
assert i.mips_micro_effects().memory_bits == 96
copy = va.mips_micro_make(i.code, *i.operands, profile=p)
assert copy.encode() == bytes.fromhex("46 22 f4 5f")
load = va.MipsPcRelative.LDPC.build(7, 0x1008, profile=p, ip=0x1006)
assert load.encode(0x1008) == bytes.fromhex("f8 78 00 00")
```

## Independent inventory

Run the [installed-package checker](../../tools/check_micromips.py) on the [pinned GNU binutils 2.45 source](https://github.com/RTEMS/sourceware-mirror-binutils-gdb/blob/2bc7af1ff7732451b6a7b09462a815c3284f9613/opcodes/micromips-opc.c). Keep `check_mips.py` beside it. The SHA-256 after LF normalization is `32840784764c65a649211ac3225749625a8489fb7c5ecef895dbea41a90fd2ec`. The checker reads inert data. It does not build binutils or run decoded instructions.

```text
python -I tools/check_micromips.py path/to/opcodes/micromips-opc.c --tsv micro.tsv --all-narrow
cargo test -p varcha-mips --all-features --test micro_extra
cargo test -p varcha-mips --all-features --test micro_extra_llvm -- --ignored --nocapture
cargo test -p varcha --features mips,relocate --test mips_micro
```

GNU has 1,351 non-macro rows. The pre-R6 selection includes all 485 I1 signatures, one I36 row for ERETNC, 16 EVA, four XPA and two TLBINV signatures. MIPS64 adds 76 I3 rows. GNU's table predates the R6 rearrangement. For R6 the checker retains unchanged wide signatures and separately checks the manual's short fields, moved and additional wide selectors, branch register splits, upper immediates, PCREL, reservation pairs and FP conditions. This is a scoped inventory. It samples wide encodings and does not establish a complete R6 denominator.

Each GNU signature has two field assignments, including duplicates for fixed words and aliases. The table counts manual samples and statuses **per byte order**. Form IDs include disabled forms. The optional TSV lists each assignment once after both byte orders agree. The custom rows enable COP2, EVA, LLB, XPA and TLBINV, plus FR=1 and paired single before R6.

| Profile | GNU rows | Manual samples | Distinct words | Form IDs | Enabled | Disabled | Unsupported |
|---|---:|---:|---:|---:|---:|---:|---:|
| micromips32 | 508 | 0 | 869 | 347 | 804 | 212 | 0 |
| micromips32-fp64 | 508 | 0 | 869 | 347 | 832 | 184 | 0 |
| micromips32-ps | 508 | 0 | 869 | 347 | 940 | 76 | 0 |
| micromips64 | 584 | 0 | 981 | 398 | 980 | 188 | 0 |
| micromips32r6 | 199 | 430 | 756 | 313 | 766 | 62 | 0 |
| micromips64r6 | 260 | 470 | 882 | 373 | 924 | 66 | 0 |
| custom32 | 508 | 0 | 869 | 347 | 1,016 | 0 | 0 |
| custom64 | 584 | 0 | 981 | 398 | 1,168 | 0 | 0 |
| custom32r6 | 199 | 430 | 756 | 313 | 828 | 0 | 0 |
| custom64r6 | 260 | 470 | 882 | 373 | 990 | 0 | 0 |

All 20,072 checks passed, split into 18,496 enabled and 1,576 decoded with disabled features. The latter include 704 [floating-point cases](FCSR.md) whose operand views require a wide bank or paired single. Enabled rows compare independently extracted operands, mnemonic and length, replay, canonical encoding and typed reconstruction. The text, effects and flow comparisons on reconstructed forms check internal consistency. Disabled rows must replay and reject both checked encoding and assembly. Separately, `--all-narrow` checks all 24,576 short prefixes per release in both byte orders. It accepts 20,608 pre-R6 and 20,480 R6 per order, leaving 3,968 and 4,096 unassigned in scope. This adds 98,304 decisions.

The excluded 767 GNU signatures are MSA and MSA64 (532), D32 and D33 (161), MT32 (51), IVIRT and IVIRT64 (16), XPAVZ (4) and MC (3). These features can reuse otherwise assigned fields. The supported profiles also omit implementation-defined UDI suboperations, MIPS-3D and processor-specific CP2 instruction semantics.

### Independent assembly and conflicting sources

The [LLVM comparison](tests/micro_extra_llvm.rs) uses `LLVM_BIN` with MIPS-enabled llc and llvm-objcopy. LLVM 23.1.5 matched 47 handwritten MIPS32r5 and 64 MIPS32r6 statements in each byte order, 222 total. It checks normalized text, typed rebuilds, emitted bytes and LLVM reassembly. The assembler here lacks microMIPS64. The [manual regression tests](tests/micro_extra.rs) cover the following differences separately.

- [JIALC and JIC](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=272) use majors 40 and 32. The 6.05 manual and [QEMU 10.2.0](https://github.com/qemu/qemu/blob/v10.2.0/target/mips/tcg/micromips_translate.c.inc#L2865-L2895) agree. LLVM 23 reverses the pair.
- [LSA and DLSA](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=300) use the operation's destination-first order `rd, rs, rt, shift`. The format line and LLVM's LSA place `rt` first. The DLSA low nine bits use 0x100 from table 11.14 because 0x104 in the drawing collides with DINSM. [ALIGN and DALIGN](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=134) take `rd, rs, rt, bp` with `rs` in bits 20–16 as drawn. LLVM reverses the ALIGN sources.
- [DVP](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=246) and [EVP](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=254) use bits 25–21 for the optional destination per both 6.05 manuals. LLVM places it at 20–16. Only the zero-destination cases enter the LLVM comparison. R6 CLZ retains selector 0x5b3c per table 11.6. LLVM 23 emits a word in the SRLV space for CLZ.
- The [6.05 revision history](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=476) explicitly changes CACHE, PREF, LL/SC and LLD/SCD to signed nine-bit offsets and the four CP2 transfers to signed eleven-bit offsets. The checker uses these sizes with zero reserved bits. The LLVM comparison uses positive CACHE and PREF offsets because LLVM retains the earlier twelve-bit negative encoding.
