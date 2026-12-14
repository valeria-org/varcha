# External differential fuzzer

`varcha-fuzz` checks the x86 (16-, 32- and 64-bit) and A64 backends against independent decoders and assemblers. It covers release gates D1 and D2 in the [ledger](../STATUS.md). Results of the recorded campaign are in [RESULTS.md](RESULTS.md).

The fuzzer is a separate Cargo workspace like the [comparison workspace](../benchmarks/comparison/Cargo.toml). It path-depends on `crates/disasm` with `targets, format, info, encode, std`. No product crate depends on it, so product crates keep zero third-party dependencies. The oracle crates come from the local registry cache, pinned in [Cargo.lock](Cargo.lock): iced-x86 1.22.0, yaxpeax-x86 2.2.1 and yaxpeax-arch 0.3.3. LLVM 21.1.0 is used without bindings. `LLVM-C.dll` is loaded at run time with `LoadLibraryW` and `GetProcAddress`, and `llvm-mc.exe` from the same directory reassembles listings. Intel XED v2026.11.29, the kit built from source for the [XED inventory](../backends/x86/XED-INVENTORY.md), is a fourth x86 oracle. Its `xed.dll` is loaded the same way, and all of its unsafe code is in [xed.rs](src/xed.rs). XED never enters a product crate. The harness runs on Windows and on Linux ([below](#linux)). Windows uses Win32 calls for library loading and CPU accounting. Linux uses `dlopen` and `dlsym`, the thread CPU clock and the resource usage of each llvm-mc child, declared directly in [llvm.rs](src/llvm.rs), [xed.rs](src/xed.rs) and [cpu.rs](src/cpu.rs) without a crate. Unsafe code is confined to these three files.

## Build

Run from the repository root:

```sh
cd fuzz
CARGO_TARGET_DIR=../target cargo build --release --frozen
```

The release profile keeps optimisation but enables debug assertions and overflow checks, so arithmetic faults in the product crates become panics. It unwinds so `catch_unwind` can record them. Output goes to the repository's `target/` directory. Set `TMP` and `TEMP` to a directory under `target/` if the system drive is short of space. llvm-mc batch files go to `--out DIR/tmp`, which defaults to `target/fuzz/tmp`.

### Linux

The same command builds the Linux binary `target/release/varcha-fuzz`. It uses the system LLVM 21.1.8 (`llvm-21` packages): `/usr/lib/llvm-21/lib/libLLVM.so.21.1` for LLVM-C and `/usr/lib/llvm-21/bin/llvm-mc`. llvm-mc is found as `../bin/llvm-mc` from the library's directory, joined without resolving links, because the distribution's `lib/libLLVM.so.21.1` links to `/usr/lib/x86_64-linux-gnu`. llvm-mc batch files go to `--out DIR/tmp` as on Windows. `TMPDIR` (else `/tmp`) takes the place of `TMP` and `TEMP` as the system temporary directory.

The XED oracle needs a shared kit of the same XED commit. Build it out of tree into the main checkout's `target/xed-linux`, so that every worktree finds it:

```sh
cd XED_SOURCE/xed      # Intel XED 65b44abb914477fa25fbe78f0dcc6abd4d6586f1 (v2026.11.29), mbuild as ../mbuild
PYTHONDONTWRITEBYTECODE=1 python3 -B mfile.py --shared --no-werror -j 8 \
    --build-dir=VARCHA/target/xed-linux/obj --install-dir=VARCHA/target/xed-linux/kit install
```

`VARCHA` is the absolute path of the main checkout. This is the default ISA configuration and shared build of the [XED inventory](../backends/x86/XED-INVENTORY.md#how-to-reproduce), built with GCC 15.2 and Python 3.14. The kit on rustbox was built from the XED and mbuild checkouts of the local mishegos tree (`src/worker/xed/xed` and `src/worker/xed/mbuild`), which use mbuild v2025.11.23 (c40618acd549e6ae2569a84eaf0407f64dc7b6b2) instead of the inventory's pinned 1b437e409221a2b5703b4d8896baa20d43e4ba1a. mbuild is the build driver; the tables come from XED's own generator. The kit's headers give the values that [xed.rs](src/xed.rs) expects: `XED_MAX_INST_TABLE_NODES` 11268, `sizeof(xed_decoded_inst_t)` 216 with the length at offset 190 and the template at 192, and `sizeof(xed_inst_t)` 12 with the IFORM at offset 6. Its layout check passes and `xed_get_version` reports v2026.11.29. The library is `target/xed-linux/kit/lib/libxed.so`.

On rustbox `replay` passes all 74 reproducers, as on Windows. For each of the 69 `case` reproducers LLVM 21.1.8 gives the length and text recorded from 21.1.0 in its evidence, and llvm-mc 21.1.8 still rejects the five recorded AT&T listings with the recorded error. Varcha's current listings of those five inputs reassemble.

## Run

```sh
B=target/release/varcha-fuzz.exe    # Linux: B=target/release/varcha-fuzz
$B run --family x86 --mode 64 --gen mix --seed 1 --time 600 --threads 2 \
       --corpus D:/binsnake/disassemblers/varcha/target/inputs
$B run --family a64 --gen structured --seed 1 --iters 1000000 --threads 2
$B case --family x86 --mode 16 --bytes 660f37        # one input, verbose
$B case --family a64 --gen random --case-seed 0x1234 # regenerate a seeded case
$B replay                                            # every fuzz/regressions/*.repro
$B mishegos --records FILE.tsv.zst ...               # mishegos triage, see mishegos/README.md
```

| Option | Meaning |
|---|---|
| `--family x86\|a64`, `--mode 16\|32\|64` | Target. A64 is always 64. |
| `--gen random\|structured\|corpus\|mix` | Generator. `mix` picks one of the three for each case. |
| `--seed N` | Campaign seed. Case seeds are derived from it, the worker and the iteration. |
| `--iters N` or `--time S` | Stop after N cases or S seconds of wall time. |
| `--threads N` | Worker threads, each with its own decoders and LLVM contexts. |
| `--corpus DIR` | x86 streams as `NAME.bin` with `NAME.widths` (one length byte per instruction). The default is `target/inputs` in this checkout or, from a git worktree, in the main checkout. |
| `--a64-corpus F1,F2` | Little-endian A64 word files. |
| `--stream-every N` | Also check a generated sequence at every split for about one case in N. The default is 16. |
| `--asm-batch N`, `--no-asm` | Listings per llvm-mc batch (default 8000), or skip reassembly. |
| `--out DIR`, `--regressions DIR` | Summary directory (default `target/fuzz`) and reproducer directory (default `fuzz/regressions`). |
| `--llvm-dll PATH`, `--llvm-lib PATH` | Defaults to `C:/LLVM21/bin/LLVM-C.dll`. `llvm-mc.exe` must be next to it. On Linux the default is `/usr/lib/llvm-21/lib/libLLVM.so.21.1` and llvm-mc must be `../bin/llvm-mc` from the library's directory. |
| `--xed-dll PATH`, `--xed-lib PATH`, `--no-xed` | XED library for the x86 oracle, or none. The default is the kit's `target/wip-x86scope27/xed/obj/wkit/bin/xed.dll` in this checkout, in the main checkout of a git worktree or in `D:/binsnake/disassemblers/varcha`, if present. On Linux it is `target/xed-linux/kit/lib/libxed.so` in this checkout or in the main checkout. Without a library the XED checks are skipped. A library that fails to load or fails the layout check stops the run. |
| `--dump PATH` | Write every unexplained finding before deduplication, one line each. Used for triage. |

`run` writes `summary-FAMILY-MODE-GEN-SEED.md` to `--out`. It contains the case count, wall time, worker and llvm-mc CPU seconds, the XED version and path for x86, every counter and the reproducers. It exits with status 1 if any finding is unexplained. [campaign.sh](campaign.sh) runs the recorded campaign: three generators for each of x86-64, x86-32, x86-16 and A64. [campaign-xed.sh](campaign-xed.sh) runs the x86 configurations with the XED oracle, pinned with `start /affinity` to cores 0 and 2. Both scripts run from the repository root under Git Bash on Windows or bash on Linux and pick `varcha-fuzz.exe` or `varcha-fuzz` by `uname -s`. Inputs default to `target/inputs` and `target/fp71/corpus` of the main checkout, which they find through `git rev-parse --git-common-dir`, so they also work from a worktree. On Linux both pin every run with `taskset -c "$CPUS"`, where `CPUS` defaults to 8-19, the efficiency cores of rustbox (cores 0–7 are kept for benchmarks), and set `TMPDIR` to `target/tmp`.

## Reproduce a failure

Each unexplained finding is minimised and written to `fuzz/regressions/` as a text `.repro` file, at most one per category and signature and 40 per category. The signature is the mnemonic and both verdicts. For A64 it also includes the form ID. The file records the kind (`case`, `stream` or `asm`), family, mode, IP, bytes, syntax, category key and signature, generator, case seed, campaign seed and the evidence from every oracle. Minimisation greedily drops trailing bytes, then single bytes, then zeroes bytes while the same category and signature still occur. `replay` runs every file and prints `OPEN` while the failure still occurs and `FIXED` once it does not. It exits with status 1 while any file is open. `case --bytes HEX [--ip N]` prints all oracle outputs for one input and also checks it as a stream.

## Generators

All randomness comes from a self-contained SplitMix64 and xoshiro256** generator ([rng.rs](src/rng.rs)). A case is fully determined by its family, mode, generator and 64-bit case seed. The IP is drawn from the same seed: 0x1000, just below wraparound in the mode's address width, or random (four-byte aligned on A64).

* **x86 random:** 15–20 uniform bytes, or 1–6 bytes in one case in eight for truncation.
* **x86 structured** ([gen_x86.rs](src/gen_x86.rs)): 0–14 legacy prefixes, including repeated, conflicting and illegal LOCK, REP, segment, 66 and 67, and REX bytes before and after them. Encodings cover legacy maps 0, 0F, 0F38 and 0F3A with optional REX, REX2 with either map bit, VEX2 and VEX3, and EVEX with maps 0–7 (including APX map 4, FP16 maps 5 and 6, APX B4 and inverted X4/U bits). They also cover XOP maps 8–0A and 3DNow! with documented and random suffixes. ModRM, SIB and displacement sizes follow the address width, followed by a random immediate. Outside 64-bit mode the generator usually sets the VEX/EVEX selector bits that distinguish them from LDS, LES and BOUND. The bytes are padded with random data so that the decoder determines the length, except that one case in ten is truncated.
* **x86 corpus:** one instruction from the pinned streams (`target/inputs/*.bin`: backend, cpp, holdout, mixed), with 0–3 mutations. Mutations flip bits, replace or duplicate bytes, insert legacy or REX prefixes, delete bytes or truncate. The original following bytes are appended as a realistic tail.
* **A64 random:** uniform 32-bit words.
* **A64 structured** ([gen_a64.rs](src/gen_a64.rs)): a random word forced into one of the top-level groups selected by op0 (bits 28:25) and bit 31: reserved, SME, SVE, data processing with immediates, branches/exceptions/system, loads and stores, data processing with registers, SIMD and FP, and the unallocated values. Register fields are biased to 0, 1, 16, 30 and 31, and random contiguous fields are cleared or filled.
* **A64 corpus:** compiler words (`target/fp71/corpus/*.bin`) with 0–3 edits: bit flips, a replaced register field, a spliced upper part of another word, or an inverted short field.

Stream sequences concatenate 2–9 generated instructions, each cut to Varcha's first span. Malformed input sometimes ends the sequence, followed sometimes by a 1–3 byte truncated tail.

## Checks

Every check on one input runs under `catch_unwind`. A panic anywhere is the `panic` finding.

1. **Self-consistency** ([check.rs](src/check.rs)). Every API must give the same result: `step` twice, `x86::decode_fields`, the compact view (`bytes`, `code`, `modifiers`, availability, flow, mnemonic, operands, opcode offset, `fields`, `expand`, `expand_fields` and `summary`), `decode_summary` and `CompactDecoder::summary`, the A64 compact `read` and `scan`, and `diagnose`. The span must be a nonempty prefix of at most 15 bytes on x86 and exactly four on A64. A non-final read must either equal the final read or ask for more input. A64 must keep the default state.
2. **No panic in queries.** Every syntax is formatted with `format_owned` and `render`. `render` must reproduce `format`, and its spans must be nonempty and contiguous and cover the text. Radix, case, alias and resolver options are also rendered. The checks call every public x86 effect and usage query, including `usage*`, `flags`, `analyze`, `diagnostics` at unknown CPL and CPL 0 and 3, `cpuid::requirements*`, and about 40 operation classifiers. A64 calls `scalar64`, `atomic`, `fpatomic`, `load`, `lsui`, `mops`, `mte`, `ordered`, `pauth`, `rcw`, `crypto`, `simd*`, `sve` and `sme` information, `condition`, `fp_immediate` and `check_move`.
3. **Exact replay.** `Decoder` on the span must return the same record. `Decoded::replay` must return the original bytes at the original IP and `Context` elsewhere. `Snapshot::view` must reproduce the record and `Snapshot::replay` the bytes.
4. **Canonical encoding.** Structural records (unavailable, `INVALID_LOCK`, `INVALID_ENCODING`) must be refused (CONTRACT.md). For every other record `encode` must succeed or have a classified refusal. Encoding into a slice one byte short must return exactly `Capacity(n)`, `encode_fields` must emit the same bytes, and re-decoding must give the same form, mnemonic, operands, modifiers, flow, availability and effects. PC-relative memory is compared by target, because a shorter canonical encoding changes the displacement. On x86, `from_code(profile, code, modifiers, operands)` must rebuild an instruction that encodes to the same bytes or an equivalent instruction.
5. **Decode differential.** Varcha's verdict on the first instruction (length, reject or truncated) is compared with iced (`DecoderOptions::NONE`; `NO_INVALID_CHECK` and dialect options are consulted for classification), LLVM-C, XED and yaxpeax in 64-bit mode. Triples are `x86_64-unknown-linux-gnu`, `i386-unknown-linux-gnu`, `i386-unknown-unknown-code16` and `aarch64-unknown-linux-gnu` with `+all`. yaxpeax also votes in 16- and 32-bit mode, but its own differences are only classified in 64-bit mode. Two rejections agree. Lengths must be equal. Every disagreement is classified below or is a failure. A64 words that only Varcha accepts are passed to `llvm-mc -disassemble` in batches, because LLVM-C returns zero both for an unknown word and for LLVM's SoftFail.
6. **XED instruction level** ([xedcheck.rs](src/xedcheck.rs)). XED runs in machine mode LEGACY_16, LEGACY_32 or LONG_64 with a stack address width of 16, 32 or 64 bits, as in the [XED inventory](../backends/x86/XED-INVENTORY.md). It uses the ISA features of chip ALL except MPX and PPRO_UD0_SHORT. XED derives its reading of dual encodings from that feature set. Without these two sets XED reads F2/F3 0F 1A/1B as hint NOPs and UD0 with a ModRM byte, as Varcha's presets do. XED's `BUFFER_TOO_SHORT` is a truncation verdict and every other error a rejection. When XED and Varcha accept the same length, three more levels are compared at address 0x1000, the address of the static comparison:
   * Availability. A Varcha record that is unavailable or carries `INVALID_LOCK` or `INVALID_ENCODING` must belong to a reviewed availability category (`xed.available.*`).
   * Identity. XED's ICLASS, normalized by the rules of `identity()` in [check_xed_inventory.py](../tools/check_xed_inventory.py), must name Varcha's mnemonic (`xed.identity.same`). The rules cover LOCK and REP ICLASSes, condition-code aliases, ZU forms, reserved NOPs and different spellings.
   * Operands. XED's Intel listing is parsed by the parser of the [static operand client](../benchmarks/comparison/src/bin/check_xed_operands.rs), which the fuzzer includes from the comparison workspace. Registers, memory operands (effective segment, base, index, scale, displacement modulo the address width, size and broadcast), immediates, targets, far pointers, writemask, zeroing, rounding and default flag values must equal Varcha's decoded record (`xed.operands.equal`). Otherwise the client's reviewed conventions apply. Each has a row in [DIFFERENCES.psv](../backends/x86/DIFFERENCES.psv) and is counted as `xed.operands.ID`. A remaining difference needs a fuzzer category below.

   As in the static comparison, the Varcha profile follows XED's form for reserved NOPs (`force-reserved-nop`) and VMMCALL (SEV-ES disabled). Each use is counted as `xed.profile.*`. For the majority categories of the other oracles (`*.iced-agrees`, `*-only-accepts`, `others-agree`), XED's verdict on the same input is counted as `xed-vote.ORACLE.CATEGORY.SIDE`, where SIDE is `varcha`, the dissenting oracle or `neither`.
7. **Listing round trip** ([asm.rs](src/asm.rs)). Available, valid instructions with the same length in LLVM are re-decoded at a fixed address (0x1000 on x86, 0 on A64). They are rendered in Intel and AT&T syntax for x86 and the default syntax for A64, then assembled by llvm-mc into an ELF object, one batch per process. Every line is labelled `fzK:` … `feK:`, so the harness reads each instruction's bytes from the symbol table. Relocations are detected. x86 branch targets are rendered through the resolver as `fzK±d`, so they do not depend on where llvm-mc places the line. Here d is the encoded displacement, wrapped at the relative field's target width, plus the instruction length. A64 numeric targets are already PC-relative at address 0. JMPABS keeps its absolute address. Errors are attributed to lines from llvm-mc's diagnostics. An error without a line is located by bisection inside a separate batch of branches. The round trip holds when the bytes are identical or the re-decoded instruction prints the same text. If not, the classifier checks the reviewed equivalences and LLVM limitations below. It also asks whether LLVM can round-trip its own listing of the same bytes.
8. **Streaming at every split (D2)** ([stream.rs](src/stream.rs)). The sequence is decoded once as a final buffer by `visit`. `visit_compact` with `NativeDecoder`, `visit_summaries` and the `Decoder` iterator must agree with it on records, error and fault checkpoint. Then, for every split k from 0 to n:
   * Each of the three visitors reads `buf[..k]` as non-final input. Accepted records must be a prefix of the reference and the cursor must end after the last of them. The result must be `Ok` with the cursor at k, `NeedMore(n)` with n ≥ 1, or the reference's own error at the same position. A `NeedMore` must not overshoot the instruction or the 15-byte limit, and must not occur for a complete instruction. The rest is then resumed as final input, and the combined records, result and cursor must equal the reference.
   * The prefix alone is read as final input. Instructions that fit must match. A crossing instruction must give `Truncated`, a legitimately shorter decode, which is counted, or another error, which is counted for review.
   * `checkpoint_at(k)` must return the checkpoint at a boundary, `Alignment` at the containing instruction's start for an interior position, and the reference fault past a fault.

## Classification categories

A difference counts as explained only if a predicate below matches it, and each predicate is checked automatically in [classify.rs](src/classify.rs). Counts appear in each summary as `diff.ORACLE.CATEGORY`, `encode.*`, `construct.*` and `asm.SYNTAX.*`. Categories are ordered as listed. Every rule was written after reviewing sampled instances during triage, and a new kind of difference fails until it is reviewed.

### x86 decoding

Varcha decodes some illegal forms as structural records with `available = false` (CONTRACT.md, Operands and effects).

| Category | Predicate | Justification |
|---|---|---|
| `structural.iced-nic-length` | Varcha returns a structural record and the oracle rejects. iced with `NO_INVALID_CHECK` accepts with the same length. | Same boundary as iced. iced only refuses it by default. |
| `structural.invalid-lock` | As above, with `INVALID_LOCK` set. | CONTRACT.md: an illegal LOCK permits structural inspection and replay. |
| `structural.i64-opcode` | As above, in 64-bit mode, with the opcode at Varcha's opcode offset in the i64 set: 06, 07, 0E, 16, 17, 1E, 1F, 27, 2F, 37, 3F, 60, 61, 82, 9A, CE, D4, D5, D6, EA. | SDM Vol. 2D, Table A-2 marks these opcodes invalid in 64-bit mode. |
| `structural.reserved-encoding` | As above, with `INVALID_ENCODING` set. | A recognized form with a reserved field (for example C6/C7 with ModRM.reg ≠ 0, or EVEX zeroing without a mask). |
| `structural.unavailable` | As above, otherwise unavailable on the profile. | Examples: undefined 3DNow! suffixes, register forms of memory-only far CALL/JMP, nonexistent CR/DR numbers. |
| `udb` | Varcha reads 64-bit D6 as `udb`. | A defined always-#UD byte. Varcha's diagnostics report #UD. The oracles reject it. The one-byte boundary is not in question. |
| `newer-than-oracles.avx10.3`, `.ace`, `.avx10-bmm-bfly` | `avx10_version ≥ 3`, `ace_op` set, or VBITREV, VBMACOR/VBMACXOR16X16X16 or VPMLDSABFLYDQ, and iced and LLVM both reject. | Intel AVX10.3, ACE and the AVX10 bit-matrix and ML-DSA butterfly extensions (Varcha `AVX10_BMM`, `AVX10_BFLY`) postdate iced 1.22, LLVM 21 and yaxpeax 2.2.1. EVEX lengths follow the fixed EVEX layout. |
| `oracle-lacks-apx` | iced or yaxpeax rejects an APX encoding (REX2, EVEX map 4, EVEX B4 or X4, or a form whose Varcha CPUID requirement is APX_F in every alternative). LLVM accepts the same length, or iced accepts the non-APX base form. | iced 1.22 and yaxpeax 2.2.1 have no APX support. |
| `oracle-lacks-isa` | iced or yaxpeax rejects. LLVM accepts the same length, or a one-field variant (below). The mnemonic is not among iced's `Mnemonic` values, or the form is AVX10.2, or it is EVEX with an AVX10 CPUID requirement (for example EVEX SM4), or its CPUID requirement names MSR_IMM (RDMSR and WRMSRNS with an immediate address in map 7). | The extension postdates the oracle. The check uses iced's own mnemonic list and Varcha's CPUID requirement. |
| `iced-dialect-option.NAME` | iced rejects by default, but one dialect option (Cyrix, MPX, OldFpu, MovTr, Umov, Xbts, Cmpxchg486A, Loadall286/386, Cl1invmb, Jmpe, Altinst, Udbg, Pcommit, AMD) gives the same length and mnemonic. | Varcha's presets enable these decodings and iced gates them behind options. See [OPTIONS.md](../benchmarks/comparison/OPTIONS.md). |
| `llvm-rejects.iced-dialect-option-agrees`, `yaxpeax-rejects.iced-dialect-option-agrees` | The same dialect evidence when LLVM or yaxpeax rejects. | As above. |
| `llvm-rejects.iced-agrees`, `yaxpeax-rejects.iced-agrees` | iced accepts with Varcha's length by default. | Two decoders against one. Sampled causes are LLVM dropping 3DNow! in LLVM 19, missing reserved-NOP, INT1 and FSTP1 aliases and SAL, and yaxpeax prefix strictness. |
| `iced-rejects.others-agree` | iced rejects, and LLVM and yaxpeax both accept with Varcha's length. | Two decoders against one. |
| `llvm-rejects-variant.FIELD` | LLVM rejects an instruction Varcha accepts, but accepts a variant at the corresponding length that Varcha decodes to the same operands. Variants clear EVEX/VEX.W (`w1-on-w-ignored-form`), set EVEX.U with no index (`x4-without-index`), clear map-4 NF (`nf`), remove 66 together with any REX that a later prefix cancels (`operand-size-prefix`), or replace SAL /6 with SHL /4 or TEST /1 with /0 (`sal-alias`, `test-alias`). `several` combines them. | LLVM does not decode W-ignored forms with W1, the X4 bit without an index register, NF on some APX forms, 66 on fixed-size forms such as USER_MSR, or the SAL and TEST aliases that iced and XED decode. |
| `llvm-lacks-rex2-form` | LLVM rejects a REX2 form whose REX base form iced accepts with the matching length. | REX2 is legal outside the reserved rows (APX 355828). LLVM 21 lacks REX2 for reserved NOPs, UD0, INT1, SAL, x87 and others. |
| `llvm-lacks-apx-evex-form` | LLVM rejects an EVEX form with B4 or X4. iced accepts it with B4 cleared and U set at the same length. | These bits only extend register numbers, so iced vouches for the base form. Sampled causes are missing APX forms and LLVM rejecting EVEX.W1 on WIG forms such as `62 C9 E5 0E D1 2A` (VPSRLW, `EVEX.128.66.0F.WIG D1`), which it also rejects without B4. For a register ModRM.rm, Varcha ignores B4 on vector registers by design (comment in backends/x86/src/read.rs). |
| `llvm-prefix-token` | LLVM's length covers only legacy and REX prefix bytes. | LLVM-C reports a prefix run before an undecodable or illegal instruction as its own token ("lock", "rep", "fs"). See [COMPACT.md](../benchmarks/comparison/COMPACT.md). |
| `llvm-exceeds-15-bytes` | Varcha rejects and LLVM accepts more than 15 bytes. | SDM Vol. 2A 2.3.11: the maximum instruction length is 15 bytes. |
| `prefix-before-vector-escape` | Removing 66, F2, F3, F0 and REX before a VEX, EVEX or XOP escape makes Varcha decode the oracle's length minus the removed bytes. | SDM Vol. 2A 2.3.2–2.3.4: these prefixes before VEX/EVEX raise #UD. LLVM and yaxpeax ignore them. |
| `llvm-amd-rel16-branch` | 64-bit 66 with near Jcc, JMP or CALL. LLVM is two bytes shorter (or accepts where Varcha and iced need more input), and iced or iced-NIC agrees with Varcha. | Intel ignores 66 on 64-bit near branches (SDM Jcc/JMP/CALL). LLVM decodes AMD's rel16. Varcha models AMD with `AMD_BRANCHES`. |
| `llvm-accepts-rex2-reserved-opcode` | The byte after the REX2 payload is in APX's REX2-reserved set: map 0 rows 4, 7, A, E, 0F, prefixes, 62, C4, C5 and D5; map 1 rows 3 and 8 and 0F. | APX 355828 reserves these. Varcha's list is `reserved_rex2` in backends/x86/src/apx.rs. |
| `llvm-accepts-rex2-vendor-opcode` | REX2 on PadLock 0F A6/A7 or FEMMS 0F 0E. | APX defines no REX2 form for VIA or AMD 3DNow! opcodes. Varcha rejects REX2 there. |
| `llvm-apx-sib-base101` | APX B4 set, ModRM.mod = 00 and SIB.base = 101. LLVM reads r21/r29 as a base without a displacement, four bytes shorter or with Varcha still needing bytes. | SDM Vol. 2A Table 2-3 makes base 101 with mod 00 mean disp32 without a base, using the three-bit field (r13 behaves the same). Varcha applies this to r21 and r29. |
| `llvm-ignores-field.FIELD` | After editing only the named fields, Varcha decodes the LLVM length. For non-APX encodings iced must also reject the original (or need more input) and accept the edit. Fields: mandatory 66/F2/F3, LOCK, REX before an escape, ModRM.reg of a /0 group form, REX2 R4/X4/B4, VEX vvvv/L/W/map, EVEX L'L/aaa/z/b/V'/vvvv/U/B4/W/pp/R4, `several` (2–6 combined, or the mandatory prefixes removed together with LOCK) and `prefix-and-fields`. `yaxpeax-ignores-field.*` applies the same edits to yaxpeax. | LLVM's disassembler does not check these reserved or #UD fields. The edit shows the disagreement is only that check. The mishegos campaign found `F2 F0 0F 78` truncated after the ModRM byte, which LLVM reads as `lock repne vmread` while Varcha, iced and XED need the two immediates of INSERTQ. |
| `llvm-apx-length.iced-base-form-agrees` | APX encoding. iced on the non-APX base form gives Varcha's verdict, either needing more input or giving the same length, and LLVM differs. | iced confirms the length. |
| `llvm-apx-evex-short-modrm` | APX EVEX encoding. LLVM's length is shorter than the ModRM/SIB/displacement layout requires. | LLVM 21 drops the displacement in these encodings, seen with EVEX.U = 0 or B4 set. Example: `62 79 49 72 DF AF` has mod = 10 but is decoded as six bytes. |
| `llvm-only-accepts`, `yaxpeax-only-accepts` | The oracle alone accepts. Varcha, iced (also with NIC for LLVM) and the third decoder reject, and the encoding is not APX. For LLVM, iced may also need more input. | Three decoders against one. An example is yaxpeax ignoring ModRM.reg on XABORT/XBEGIN. The mishegos campaign found `66 36 3E 4A 8F 0A 78 10 0A 44 BD`, XOP BEXTR with 66 and REX before the escape, which LLVM reads with a 16-bit immediate, while iced and XED need the imm32 and Varcha rejects the prefixes. |
| `llvm-only-accepts.xed-agrees` | LLVM alone accepts an APX encoding. XED rejects it, and so does yaxpeax in 64-bit mode. Needs the XED oracle. | iced and yaxpeax have no APX, so only XED can vote. Example: `F2 66 F3 D5 83 78 …`, where LLVM ignores the conflicting mandatory prefixes. |
| `llvm-length.iced-agrees`, `yaxpeax-length.iced-agrees` | Both accept and iced or iced-NIC agrees with Varcha's length. | Two decoders against one. |

### XED

XED's verdict uses the structural categories above with the same predicates. They are counted as `diff.xed.structural.*`. The other XED categories are listed here. XED-only categories test XED's decode of an edited input where that shows the cause.

| Category | Predicate | Justification |
|---|---|---|
| `xed-padlock-exact-selector` | Varcha decodes a VIA PadLock operation (XSTORE, XCRYPTECB/CBC/CTR/CFB/OFB, XSHA1, XSHA256, MONTMUL) that XED rejects. iced accepts it with Varcha's length. XED accepts the same length once ModRM.rm is cleared and F2 replaced by F3. | XED's VIA_PADLOCK patterns (`datafiles/via/via-padlock-isa.xed.txt` in the kit) require RM = 000 and F3 or no repeat prefix. Varcha and iced ignore the low three ModRM bits and keep F2 XSTORE, following the [KX-6580 observations](https://github.com/zyantific/zydis/issues/279) recorded in [VENDOR.md](../backends/x86/VENDOR.md#processor-evidence). |
| `xed-lacks-zhaoxin-selector` | Varcha decodes SM2, SM3, SM4, XSHA384, XSHA512, MONTMUL2, XMODEXP or XRNG2 and XED rejects. | Zhaoxin assignments from the [Zhaoxin PadLock](https://kib.kiev.ua/x86docs/Zhaoxin/padlock%20instruction%20set%20reference-4.pdf) and [GMI](https://kib.kiev.ua/x86docs/Zhaoxin/ZX_GMI_Reference-4.pdf) references ([VENDOR.md](../backends/x86/VENDOR.md#processor-evidence)). The XED kit has no pattern for them. |
| `xed-lacks-withdrawn-amx` | Varcha decodes an AMX operation that becomes unavailable without its historical AMX_TRANSPOSE and AMX_TF32 extensions, and XED rejects it. | Intel withdrew AMX-TRANSPOSE in [ISE revision 059](https://cdrdv2-public.intel.com/865891/319433-059-architecture-instruction-set-extensions-programming-reference_2025-0930.pdf#page=6) and AMX-TF32 in [revision 062](https://cdrdv2-public.intel.com/932753/319433-063-architecture-instruction-set-extensions-programming-reference.pdf#page=7). Varcha keeps them in its broad default profile ([AMX.md](../backends/x86/AMX.md#feature-selection)). The XED kit no longer defines them. |
| `xed-lacks-invlpgb-a16` | INVLPGB with 16-bit addressing that XED rejects. XED accepts it with 32-bit addressing (67 added in 16-bit code or removed in 32-bit code), and iced agrees with Varcha's length. | XED's patterns list only `eamode32` and `eamode64`, with the comment "Is this 64b mode only?" (`datafiles/amd/xed-amd-invlpgb.txt`). INVLPGB takes its address from rAX, whose width follows the address size ([FIXED01.md](../backends/x86/FIXED01.md)). iced (`Invlpgbw`), LLVM and yaxpeax decode the 16-bit form. |
| `xed-rejects.iced-dialect-option-agrees` | As `llvm-rejects.iced-dialect-option-agrees`: an iced dialect option gives Varcha's length and mnemonic and default iced rejects. | Varcha's presets enable these decodings ([OPTIONS.md](../benchmarks/comparison/OPTIONS.md)), for example the Cyrix PFRCPV and PFRSQRTV. XED has no Cyrix or historical dialect patterns. |
| `xed-accepts-rex2-vendor-opcode` | XED accepts REX2 on PadLock 0F A6/A7 or FEMMS 0F 0E, which Varcha rejects. | As `llvm-accepts-rex2-vendor-opcode`. [CPUID-LEGACY.md](../backends/x86/CPUID-LEGACY.md) records that the XED ALL chip admits these cross-vendor combinations. APX defines no REX2 form for VIA or AMD opcodes. |
| `xed-rex2-udb` | XED reads REX2 with map-0 opcode D6 as UDB, and Varcha rejects. | UDB [raises #UD](https://cdrdv2-public.intel.com/874250/253669-090-sdm-vol-3b.pdf#page=452) at its first byte in every case. XED's pattern (`0xD6 mode64`) admits any REX2 payload, and Varcha's validation refuses REX2 on D6. The span of an undefined encoding is the only difference. |
| `xed-ignores-prefix-on-rdpru` | XED reads RDPRU where F2 is the last repeat prefix before 0F 01 FD, or 66 is present without a repeat prefix. Varcha and iced reject. | AMD defines RDPRU as 0F 01 FD without a prefix and reuses F3 for [RMPQUERY](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=482). Varcha selects fixed 0F 01 operations by the last repeat prefix or else 66, as Intel's TDX forms 66 0F 01 CC–CF require ([FIXED01.md](../backends/x86/FIXED01.md), `selector` in fixed01.rs). It has no 66 or F2 assignment at FD. XED's RDPRU pattern ignores both prefixes. |

When both accept the same length, these categories explain instruction-level differences. The IDs from [DIFFERENCES.psv](../backends/x86/DIFFERENCES.psv) keep their ledger reference and are counted as `xed.available.ID` or `xed.operands.ID`. They include `montmul-16bit-address`, `rmpquery-legacy-mode` and `reserved-bf16-sae` for availability and all 21 operand conventions and operand-model differences.

| Category | Predicate | Justification |
|---|---|---|
| `xed.profile.force-reserved-nop`, `xed.profile.no-sev-es` | XED's form is a reserved NOP (`NOP_*` other than `NOP_90` and the 0F 1F forms) or VMMCALL. Varcha's record then comes from the profile with `FORCE_RESERVED_NOP` set or SEV_ES cleared. | The static comparison selects the same profiles by XED form (`profile` in check_xed_inventory.py). XED reads the register forms of 0F 0D as NOPs, while Varcha's default keeps an unavailable PREFETCH ([README](../backends/x86/README.md#nops-prefetch-and-lock-elision)). Both F2 and F3 before 0F 01 D9 select [VMGEXIT](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=533) on an SEV-ES profile ([FIXED01.md](../backends/x86/FIXED01.md)). |
| `xed.available.comx-reserved-ll` | VCOMXSS/SD/SH or VUCOMXSS/SD/SH with `INVALID_ENCODING` and EVEX.L'L ≠ 00. | The [AVX10.2 specification](https://cdrdv2-public.intel.com/855340/361050-004-intel-avx10.2-spec.pdf), chapter 8, requires L'L = 00 for COMX, also with register SAE (backends/x86/src/read.rs). Varcha keeps a structural record. XED ignores L'L when EVEX.b is set. |
| `xed.identity.rmpquery-amd-assignment` | XED's ICLASS is RDPRU and Varcha's mnemonic RMPQUERY. | AMD assigns F3 0F 01 FD to [RMPQUERY](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=482). XED ignores the prefix. The static comparison records the same four inputs ([XED-INVENTORY.md](../backends/x86/XED-INVENTORY.md#outcomes-and-differences)). |
| `xed.operands.xed-padlock-segment-operand` | XED lists one segment register as the only operand of a PadLock operation, which has no explicit operand in Varcha's record. | XED prints a segment override as a pseudo-operand, as for XLAT, INS and OUTS in the ledger. Varcha keeps the PadLock memory operands implicit (`padlock_info`, [VENDOR.md](../backends/x86/VENDOR.md#implicit-operands)). |
| `xed.operands.xed-register-outside-64-bit` | Outside 64-bit mode XED names R8–R15 (any width) where Varcha's register has the same low number and width, or names R12 as the index where Varcha's memory operand has none (SIB.index = 100). | XED applies an inverted XOP register bit outside 64-bit code, as seen in 32-bit mode. R8–R15 exist only in 64-bit mode ([SDM](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf) Vol. 1, 3.4.1.1). iced and LLVM read the same legacy register as Varcha. |

A failure has the key `diff.xed`, `xed.available`, `xed.identity`, `xed.operands`, `xed.profile` or `xed.LEVEL.unreviewed` for an ID that is neither a ledger row nor listed above.

### A64 decoding

| Category | Predicate | Justification |
|---|---|---|
| `structural.unavailable` | Varcha's record is unavailable on the all-features profile and LLVM rejects. | Constrained, reserved or unpredictable fields kept for replay. See backends/arm/A64-PROFILES.md. |
| `llvm21-lacks-newer-record` | Varcha accepts a mnemonic absent from LLVM 21 (ADDQP, ADDSUBP, SUBP, LUTI6, SETGO*, TCHANGEB/F, LDAP/LDAPP, STLP/STLPP, SCVTFLT/UCVTFLT, FCVTZSN/FCVTZUN, TENTER/TEXIT) or a reviewed new form ID of an existing mnemonic (FP16 FDOT/FMMLA and SVE SABAL, UABAL, 16-bit SDOT/UDOT, narrowing SQSHRN/SQRSHRN/SQSHRUN/SQRSHRUN/UQSHRN/UQRSHRN, unpredicated SCVTF/UCVTF and non-widening BFMMLA). | backends/arm/INVENTORY.md: LLVM 21 leaves 58 AARCHMRS records without a witness, and LLVM 23 adds SETGO, LSCP, TIndex, hints, half-precision SIMD, SME LUTI6 and more SVE records. Unlisted IDs fail. |
| `llvm-softfail-unpredictable` | `llvm-mc -disassemble -mattr=+all` reports "potentially undefined instruction encoding". | LLVM recognizes the word but flags it as UNPREDICTABLE (SoftFail). Varcha keeps it. |
| `llvm-decodes-retired-tme` | TSTART, TTEST, TCOMMIT or TCANCEL. | The pinned AARCHMRS release has no TME records, so Varcha reports Unsupported. LLVM 21 still decodes them. |
| `llvm-generic-sysreg-op0` | An MSR/MRS or MSRR/MRRS class word with bit 20 clear, which LLVM prints as a generic `S0_…` or `S1_…` register. | These moves encode op0 as `1:o0`, so op0 is 2 or 3. Arm ARM DDI 0487, MSR/MRS (register). |

### Encoding

| Category | Predicate | Justification |
|---|---|---|
| `encode.refused-structural` | Canonical encoding refuses a structural record. | Required by CONTRACT.md. Accepting one is the failure `encode.accepted-structural`. |
| `encode.refused.rel8-out-of-range-without-redundant-prefixes` | `Range` for a short branch that reaches its target from its original end but not from the end of a version without the redundant prefixes. The IP wraps at `branch_bits` (16 bits for a 66-prefixed short branch in 32-bit code). | CONTRACT.md: return `Range` for an unrepresentable displacement. The form ID fixes rel8. |

### Listings

| Category | Predicate | Justification |
|---|---|---|
| `same-bytes`, `same-text` | Identical bytes, or identical re-read text. | Round trip holds. |
| `equivalent.encoding-choice` | Same mnemonic, modifiers and segment. Immediates are equal modulo the operand width and PC-relative memory has the same target. | Example: `mov rax, 0xfffffffffffffffe` as C7 with a sign-extended imm32. |
| `equivalent.xchg-operand-order` | Only the two XCHG operands are swapped. | XCHG is symmetric. |
| `equivalent.segment-without-memory-dropped` | Only a segment prefix disappears, and neither instruction has a memory operand. | A segment override without a memory operand has no effect (SDM Vol. 2A 2.1.1). The listing does not show it. |
| `equivalent.address-size-without-memory-dropped` | Only a 67h prefix disappears, neither instruction has a memory operand, and both have the same effects. | An address-size override changes only memory addressing and implicit address registers (SDM Vol. 1 3.6, Vol. 2A 2.1.1). Equal effects exclude implicit uses such as LOOP's count register. The listing does not show the prefix. Example: `67 48 B9` with an imm64 that LLVM reassembles as C7 with a sign-extended imm32. |
| `equivalent.default-segment-dropped` | Only a DS prefix disappears, and the base is not BP or SP. | DS is the default segment. |
| `equivalent.ignored-segment-dropped` | 64-bit CS, DS, ES or SS prefix dropped, otherwise equivalent. | SDM Vol. 1 3.4.2.1: in 64-bit mode these segments have base zero, so the override has no effect. |
| `equivalent.branch-relaxation-f2-spelling` | Equal after spelling F2 as `bnd` in both texts. | LLVM relaxed a short branch to rel32 because the dropped redundant prefixes shortened it. Varcha spells F2 on a short JMP/Jcc as `repne` and on the rel32 form as `bnd`. The target is the same. |
| `equivalent.x87-st0-st0` | x87 arithmetic with ST(0) as both operands. | The D8 and DC encodings compute the same result. |
| `llvm-own-listing-also-fails` | LLVM's own disassembly of the same bytes in the same syntax does not reassemble to an instruction Varcha prints identically (x86 branches excluded). | The loss is LLVM's. Examples: `push fs` gains 66, `mov dx, es` loses 66, `bswap r16`, `movzx r16, r16` and `movsxd r32` cannot be assembled. |
| `llvm-intel-moffs64-truncated`, `llvm-absolute-address-truncated` | The listing has an absolute address that needs a 64-bit moffs or 67, and LLVM emits a shorter displacement with the truncated value. | LLVM truncates silently. FORMAT.md records the AT&T variant (`movabs`, `addr32`). |
| `llvm-drops-size-prefix-on-short-branch` | Only a `data16` or `data32` keyword disappears from a branch. | At address 0x1000 the target does not wrap, so the IP width does not matter. LLVM drops the keyword. |
| `llvm-intel-code16-call-adds-data32` | In Intel `.code16`, LLVM emits `66 E8 rel32` for `call`. | LLVM Intel-parser behaviour. AT&T keeps rel16. |
| `llvm-data16-branch-rel32` | For `data16` branches in 32/64-bit code LLVM emits 66 with a four-byte displacement. | Same isolated-66 behaviour as FORMAT.md records for PUSH. |
| `llvm-urdmsr-register-order` | Only URDMSR's two registers are swapped. | MSR.md: Intel APX 6.69–6.70 and XED place the destination in ModRM.r/m. LLVM MC 21 reverses them. |
| `rejected.bnd-prefix-keyword` | The listing contains `bnd`. | MPX BND prefix (SDM Vol. 1, MPX chapter). GNU as accepts it. LLVM 21 has no keyword. |
| `rejected.reservednop-mnemonic` | Varcha's `reservednop` name. | Hint-space NOPs outside the assigned hints. iced calls them Reservednop_*. No assembler mnemonic exists. |
| `rejected.intel-far-keyword` | The Intel listing contains `far`. | MASM-style far pointer and indirect syntax. LLVM spells these `ljmp`, `lcall` or `call fword ptr`. |
| `rejected.rel-target-unreachable-without-redundant-prefixes` | Fixup overflow for a 1- or 2-byte field. | A rel8-only branch (LOOPcc, JrCXZ), or a rel16 branch in 16-bit code, without the original redundant prefixes cannot reach the target. Same cause as the encoder category. |
| `rejected.llvm-imm32-requires-signed-spelling` | The listing has a hex imm32 of at least 0x80000000 on a 64-bit operation, and LLVM's own listing prints the same value negative. | LLVM's parser accepts only the sign-extended spelling. MSR.md records the same for immediate MSR addresses. |
| `rejected.llvm-rejects-addr32-in-code16` | `addr32` in `.code16`. | FORMAT.md: LLVM rejects `addr32` in `.code16`. |
| `rejected.llvm-size-prefix-keyword-sequence` | `data16` or `data32` next to another prefix keyword (`rep`, `lock`, `notrack`, a segment and so on). | LLVM's parser treats the size keyword as a standalone statement and fails on the sequence. Its own listing uses a mnemonic suffix (`jmpw`). |
| `rejected.sys-alias-unknown-to-llvm21` | An A64 SYS alias (for example GICv5 `gic`) that LLVM rejects. LLVM's own listing is `sys`. | The alias postdates LLVM 21. |
| `rejected.sysreg-name-unknown-to-llvm21` | An A64 system register name that LLVM rejects. LLVM's own listing uses the generic `S2_`/`S3_` form. | The register postdates LLVM 21. |

An unexplained listing difference gets the key `asm.SYNTAX.text-differs` or `asm.SYNTAX.rejected`. The decode, encode and API failures use the keys `diff.ORACLE`, `encode.*`, `construct.*`, `api.*`, `format.*`, `stream.*` and `panic`.

### mishegos workers

`varcha-fuzz mishegos` ([mishegos/README.md](mishegos/README.md)) classifies every [mishegos](https://github.com/trailofbits/mishegos) worker that disagrees with Varcha's default worker on an x86-64 input. Verdicts are compared as in check 5. A verdict is a length (`S_SUCCESS`) or a rejection (`S_FAILURE` or `S_PARTIAL`), and two rejections agree. Before classifying, the triage runs the fuzzer's single-input checks on the same input at IP 0. In the predicates, "the fuzzer's XED" (iced, LLVM) is that run's verdict, and "classified" means the fuzzer gave that oracle's difference a category from the tables above. The rules are tried in the order listed. Every rule was written after reviewing sampled instances from the [exploration runs](RESULTS.md#exploration-runs), and the samples of the recorded campaign were reviewed again. A disagreement that no rule matches is unexplained. The default worker must also give the fuzzer's own Varcha verdict.

Workers that the fuzzer also runs (mishegos's iced, LLVM, XED and yaxpeax builds):

| Category | Predicate | Justification |
|---|---|---|
| `fuzzer.CATEGORY` | The worker's verdict equals the fuzzer's verdict of the same oracle, and the fuzzer classified the difference as CATEGORY. | The worker uses the same decoder: iced 1.22.0 and yaxpeax-x86 2.2.1 with default options, the same LLVM 21.1.8 library and XED v2026.11.29. The fuzzer's review applies unchanged. |
| `xed-chip-all-mpx` | XED's verdict differs from the fuzzer's XED, and the opcode after the prefixes is 0F 1A or 0F 1B, in legacy encoding or with REX2. | The mishegos XED worker selects chip ALL, which includes MPX. The fuzzer removes MPX, and XED then reads these opcodes as hint NOPs as Varcha's presets do (check 6). With MPX, XED decodes BND instructions and rejects their invalid forms. |
| `xed-chip-all-ud0-short` | XED's verdict differs from the fuzzer's XED, and XED accepts 0F FF (or FF in REX2 map 1) without a ModRM byte. | Chip ALL includes PPRO_UD0_SHORT, which the fuzzer removes. Varcha and the fuzzer's XED read UD0 with a ModRM byte. |

`varcha-strict` (the `strict-encoding` option, opt-in):

| Category | Predicate | Justification |
|---|---|---|
| `strict.structural` | It rejects a structural record of the default worker. | STRICT_ENCODING rejects what the default decoding keeps for structural inspection (CONTRACT.md, Operands and effects). |
| `strict.reserved-hint`, `strict.invalid-hint-operand` | It rejects an available default record whose `hint_status` is `Reserved` or `InvalidOperand`. | STRICT_ENCODING rejects reserved hints and invalid register forms of the hint space ([backends/x86/README.md](../backends/x86/README.md)). |

The other workers (bfd, Capstone, DynamoRIO, fadec, Zydis, bddisasm and Ghidra):

| Category | Predicate | Justification |
|---|---|---|
| `bfd-data-directive` | bfd's text is a `.byte` directive. The verdict is read as a rejection, and the category applies if Varcha rejects. | libopcodes prints bytes it cannot decode, including a truncated instruction, as data and returns a length. mishegos records that as success. |
| `prefix-token` | The worker's length covers only legacy and REX prefixes, possibly followed by a lone D5. The verdict is read as a rejection, and the category applies if Varcha rejects. | As `llvm-prefix-token`. bfd prints a prefix (`lock`, `cs`, `rex.W`, `rex2`) as an instruction of its own before an undecodable or truncated one. |
| `mpx-space` | The opcode after the prefixes is 0F 1A or 0F 1B, in legacy encoding or with REX2, and Varcha agrees with the fuzzer's XED. | Varcha's default reads the former MPX space as reserved NOPs, as XED without MPX and iced without its MPX option do ([backends/x86/README.md](../backends/x86/README.md), [MPX.md](../backends/x86/MPX.md)). Workers that decode MPX read BND instructions or reject their invalid forms. |
| `reads-past-input` | The worker accepts with a length greater than the input. | This is not a verdict on the input. DynamoRIO's `decode` takes no length and reads the bytes left in mishegos's input slot. Ghidra's load image returns zeros after the buffer. |
| `majority.xed-iced.DIR` | Varcha's verdict equals the fuzzer's XED and iced verdicts. DIR is `worker-rejects`, `worker-accepts`, `worker-length` or `worker-crashes`. | Three decoders against one. Sampled causes are listed below the table. |
| `majority.xed-llvm.DIR` | Varcha's verdict equals the fuzzer's XED and LLVM verdicts, and the fuzzer classified iced's difference. | Three decoders against one where iced cannot vote. Samples are APX encodings and extensions newer than iced 1.22, such as MOVRS, USER_MSR and the AVX10.2 BF16 operations. |
| `majority.iced-llvm.DIR` | Varcha's verdict equals the fuzzer's iced and LLVM verdicts, and the fuzzer classified XED's difference. | Three decoders against one where XED's difference is reviewed, for example PadLock selectors (`xed-padlock-exact-selector`) and REX2 D6 (`xed-rex2-udb`). |
| `accepts-i64-opcode` | The worker accepts, the first byte after legacy prefixes and REX is one of the opcodes of `structural.i64-opcode` (D5 only when the worker's text names AAD), and neither the fuzzer's XED nor iced gives the worker's verdict. | SDM Vol. 2D, Table A-2 marks these opcodes invalid in 64-bit mode. Ghidra decodes far JMP (EA) and AAD (D5, the REX2 escape in APX) in 64-bit code. |
| `sixteen-bit-address-in-64-bit-mode` | The worker accepts, and its listing names BX, BP, SI or DI inside a memory operand. | 64-bit mode has only 64- and 32-bit addressing (SDM Vol. 1, 3.3.7). Ghidra takes a second 67 prefix as a return to 16-bit addressing. |
| `amd-rel16-branch` | Near Jcc, JMP or CALL with 66 among the prefixes. The worker's length is two bytes shorter than Varcha's, and the fuzzer's iced or iced-NIC gives Varcha's length. | As `llvm-amd-rel16-branch`. bfd reads AMD's rel16. |
| `structural.SUB` | Varcha's record is structural, varcha-strict rejects and the worker rejects. SUB is the fuzzer's structural category for iced, XED or LLVM on the same input, or else follows the record's markers (`invalid-lock`, `reserved-encoding`, `unavailable`). | As the fuzzer's structural categories (CONTRACT.md). varcha-strict gives the worker's verdict. |
| `majority-strict.xed-iced.worker-accepts` | Varcha's record is structural. varcha-strict, the fuzzer's XED and iced reject, and the worker accepts with another length. | Three decoders, among them Varcha's strict decoding, reject an encoding that the worker decodes. Samples are bfd reading LOCK Jcc with 66 as AMD rel16 and Ghidra dropping the immediate of VGETMANTSS and VRNDSCALESS with a reserved field. |
| `same-as-ORACLE.CATEGORY` | The worker's verdict equals the fuzzer's verdict of ORACLE (tried as XED, iced, LLVM, yaxpeax), and the fuzzer classified that difference as CATEGORY. | The worker reaches the same verdict as a reviewed difference, and the category's evidence concerns Varcha's record and the input, not the oracle. For example, a worker without AVX10.3 rejects as iced does (`newer-than-oracles.avx10.3`), and Zydis accepts REX2 FEMMS as XED does (`xed-accepts-rex2-vendor-opcode`). |

Sampled causes of the majority categories, from the reviewed samples:

* bfd accepts VEX, EVEX and XOP after REX or a 66, F2 or F3 prefix, EVEX with reserved fields (printed `{bad}`) and REX2 before map-0 row 4 (INC and DEC), which APX reserves. It rejects the reserved x87 aliases (FSTP1, FXCH4, FCOMP3 and FCOMP5) and prints a REX prefix that a later legacy prefix cancels as an instruction of its own. Its lengths differ where it merges FWAIT with the following x87 instruction and where it reads AMD's rel16 for 66 with a near branch.
* Capstone accepts VEX after REX, VEX and MMX operations after a conflicting 66, F2 or F3, and GETSEC with F2. It rejects the reserved x87 aliases and APX encodings, gives UD0 and UD1 without their ModRM bytes and reads AMD's rel16 for 66 with a near branch.
* DynamoRIO accepts VEX after legacy prefixes, mask operations with reserved VEX.L or W bits and MMX operations with F2 or F3. It rejects RAO-INT operations such as AADD and AOR, FNENI and FNSETPM, PREFETCHWT1 and MOV from a debug register with ModRM.mod other than 11, which the SDM reads as 11. It reads XBEGIN with 66 as rel32.
* fadec rejects the reserved x87 aliases (FSTP1, FXCH4, FFREEP, FSTPNCE), AVX512ER, SM3 and the XOP rotates and FMA4 forms that the samples show.
* Zydis rejects CMPccXADD in these samples and accepts Knights Corner operations (JKZD, KCONCATL, VPREFETCHE2) in VEX space. Varcha decodes those only with its `x86-knc` preset.
* bddisasm accepts XOP with a reserved W or L bit, FRINEAR (DF FC) and CLEVICT0 in VEX space, and rejects XSTORE with ModRM C0.
* Ghidra accepts FE /2 to /7, legacy SSE and MMX operations with conflicting mandatory prefixes and VEX after legacy prefixes. It rejects a REX prefix followed by a legacy prefix, which the SDM ignores rather than faults (Vol. 2A, 2.2.1), and some reserved NOP and prefetch forms. Its lengths differ where it reads 16-bit addressing after two 67 prefixes and AMD's rel16 for 66 with a near branch.

## Limitations

* The oracles disagree on some encodings. A majority category (`*.iced-agrees`, `*-only-accepts`, `others-agree`) records that one decoder dissents from two others, not which of them follows the processor. Category counts and reproducers are kept so they can be reviewed. With XED enabled, `xed-vote.*` counts XED's verdict on the same inputs. XED is a reference decoder too, not a processor.
* XED is one build (kit v2026.11.29) in one configuration: chip ALL without MPX and PPRO_UD0_SHORT. The inventory's other chip settings (unspecified chip, PENTIUM) and Varcha's no-pause, no-wbnoinvd, MPX and short-UD0 profiles are not fuzzed against it. The instruction-level comparison covers the first instruction of each case and compares operands as XED's Intel listing shows them. Implicit operands that XED does not list, effects and flags are outside it.
* The listing check covers instructions LLVM can disassemble, with the same length, on the all-features profile. NASM, MASM and Fast syntax are only checked for panics, render consistency and spans.
* LLVM 21 is the only assembler. GNU as and LLVM 23 are not available offline on the Windows host. On rustbox GNU as 2.46 is installed, but the harness does not use it.
* Both x86 profiles enable every default feature. Named processor presets, KNC and the early 16-bit dialect are not fuzzed.
