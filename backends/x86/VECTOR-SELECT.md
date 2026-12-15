# Selecting x86 vector instructions by mnemonic

Enable `asm` on `varcha-x86`. Supply a mnemonic, Intel-order operands and any constraints on the encoding. The selector checks the operands, CPU profile and effective address through the same recipes and encoder used by exact construction. It returns an owned instruction with its effects. PC-relative reach is checked by `encode` at the final address.

```rust
use varcha_x86::{DEFAULT, Register, VectorMnemonic, VectorOptions, encode, select_vector};

let add = VectorMnemonic::named("vaddps").unwrap();
let y = |n| Register::ymm(n).unwrap().operand();
let src = [y(2), y(3), y(4)];
let instruction = select_vector(DEFAULT, add, &src, VectorOptions::default()).unwrap();
let mut bytes = [0; 15];
let n = encode(&instruction, 0x1000, &mut bytes).unwrap();
assert_eq!(&bytes[..n], &[0xc5, 0xe4, 0x58, 0xd4]);
```

`VectorOptions::of` recovers the prefix, encoded width, EVEX controls and address modifiers for an available instruction in this catalog. Passing those constraints back to the selector can still change an operand direction bit. The [binding guide](../../bindings/README.md#x86-vector-selection) covers the C and C++17 calls and the [Python example](../../bindings/python/README.md#select-x86-vector-encodings) shows mixed scalar and vector assembly.

## Choosing a form

* `VectorMnemonic::named` matches a canonical backend spelling case-insensitively. The leading `v` matters. For example, `paddb` accepts MMX or XMM operands, while `vpaddb` takes three operands. Unknown names yield `Error::Unsupported`.
* `VectorOptions::default()` permits any applicable prefix and infers the width. Set `prefix` to `VectorPrefix::Legacy`, `Vex`, `Evex` or `Xop` to restrict the search. VEX can use two or three prefix bytes. The legacy family includes REX2 when extended GPRs require it and the form allows it.
* Set `evex` to an `EvexOptions` value for masking, zeroing, memory broadcast or embedded rounding and SAE. Any decorator requires EVEX. Explicit mask-register operands such as the result of `vcmpps` remain in the operand list. APX KMOV supports no decorators.
* `bits` is the encoded vector length, normally the wide side of a conversion. MMX uses 64, opmask instructions use their result or tested width and MXCSR transfers use 32. Zero means infer. `vzeroupper` and `vzeroall` have recipe widths 128 and 256. BSRINIT has no vector length.
* Memory widths describe the actual operand in bits, including the element size on broadcast and indexed gather/scatter operations. Base and index registers imply the address size. `address` optionally carries `ADDR_OVERRIDE` or a segment byte shifted left eight bits, e.g. `0x6400` for FS. MASKMOVQ and (V)MASKMOVDQU accept both the two printed registers and the decoded three operands, including the implied DI, EDI or RDI destination.
* The shortest checked encoding wins. A tie favors the earlier prefix family in the enum, then the lower map and opcode key, group and subopcode. For example, `vmovaps xmm0,xmm8` uses the reversed move to fit VEX2. For `vaddps ymm2,ymm3,[rax+2048]` with a 256-bit memory operand, EVEX compressed disp8 gives seven bytes and VEX gives eight. A profile supporting only AVX uses VEX.
* When multiple vector lengths remain valid, `Error::Context` requires explicit `bits`. For `vcvtpd2ps xmm2,qword ptr [rax]` with broadcast, specifying 128 selects two source lanes and specifying 256 selects four. The broadcast flag alone cannot convey the count. Invalid operand combinations or contradictory constraints fail. No requested decorator is dropped.
* The facade's `x86::Assembler::emit_vector` selects with the same arguments inside a typed block. [Knights Corner](KNC.md#typed-assembly) names use `select_knc`.
* Use `VectorMnemonic::candidates()` for the concrete alternatives by name. `VectorCandidate::all()` and `VectorCandidate::from_code` expose the implemented catalog with optional legacy REX2 normalized away. Keep the decoded ID and modifiers for `from_code` or use `exact` for one direction and opcode. Replay preserves the original bytes.

## Discovery and scope

Rust callers choose the index lifetime. A direct `VectorMnemonic::named` lookup walks the recipes. Retain the returned mnemonic for repeated emission. For many spellings, construct `VectorIndex::build(&mut storage)` once and use `index.named(text)` for binary search. The sorted index uses one caller-owned `u32` per catalog entry, currently 3,614 words or 14,456 bytes. A short buffer returns `Error::Scratch(required_words)`. The returned mnemonic is independent of the index's lifetime.

`VectorIndexStorage` owns the same fixed array and its initialized length. It works in `no_std` without heap allocation. Use `VectorIndexStorage::empty()` to reserve storage, `get_or_build()` to initialize it in place and `get()` to borrow the initialized index. Account for the 14,464-byte owner on x64 if storing it on the stack.

The C SDK initializes one shared `VectorIndexStorage` on first vector lookup or selection. C++ and Python use the same path. A read lock protects each lookup. Initialization takes a write lock, and the original search remains available if the lock is poisoned or the catalog exceeds capacity. Only profile-independent IDs are shared. Operands, decorators, profile checks and shortest-form selection still run for each request. See the [startup and repeated-call measurements](../../benchmarks/vector-index/README.md).

There are **1,344 spellings** and **3,614 form IDs**. The map keys come from the backend's [existing recipes](src/forms.rs) and [selector](src/vector_select.rs). No generator or duplicate instruction-definition table is involved.

| Prefix family | IDs | Included forms |
|---|---:|---|
| Legacy | 406 | MMX, SSE, mixed XMM and GPR, MXCSR and crypto forms |
| VEX | 877 | AVX, AVX2, mask operations, MXCSR, BSRINIT and related extensions |
| EVEX | 2,256 | AVX-512, AVX10, ACE, shared AMX-AVX512 operations and 20 APX KMOV forms |
| XOP | 75 | AMD vector operations |

These are implemented families. The count excludes scalar-only operations, x87, fences, other AMX tile controls, historical dialects and the separate [Knights Corner](KNC.md) selectors. The existing `select` entry point handles scalar names and the dedicated AMX, 3DNow!, Cyrix and Key Locker selectors. `KncForm::named` preserves its own MVEX transforms. The narrower `VectorForm` catalog continues to describe the 504 AVX10 and ACE-related IDs.

## Independent inputs and reproducibility

[The fixed tests](tests/vector_select.rs) compare 50 independently specified operand lists with literal bytes and optionally the same Intel sources assembled by LLVM MC 21.1.0. They include all 20 APX KMOV selectors. The compressed-displacement example uses an explicit LLVM EVEX request because the tools differ in automatic policy. Additional tests cover mode and profile failures, invalid operands, contradictory decorators, ambiguity, address-size changes, late PC-relative binding, index capacity and every catalog spelling.

[The offline test](tests/vector_select/reference.rs) reads the pinned iced fork at `eb021de2c929`, checks each matched positive mnemonic and uses the decoded operand and decorator values. It compares automatic selection and a forced prefix and width, encodes both, then checks the decoded identity of each selected form, operand values, explicit effects and decorators. It also checks that the automatic encoding fits within the forced length and the forced one fits within the canonical exact-form length. Selection can change directions or choose an equivalent prefix. This is a round-trip test using independent example bytes. Only the LLVM operand-list tests independently prescribe the assembler's exact byte choices.

| Input | Checked | Unavailable | Width required | Changed ID | Shorter | Unique IDs |
|---|---:|---:|---:|---:|---:|---:|
| iced 16 | 15,807 | 325 | 40 | 1,161 | 979 | 3,005 |
| iced 32 | 15,808 | 325 | 40 | 1,161 | 979 | 3,005 |
| iced 64 | 22,177 | 339 | 40 | 1,306 | 860 | 3,090 |
| LLVM MC APX KMOV | 20 | 0 | 0 | 4 | 4 | 20 |
| XED, GNU and LLVM additions | 1,113 | 2 | 26 | 26 | 22 | 504 |

The iced rows cover **3,090 distinct IDs across modes**. Unavailable structural records are counted and excluded from assembly. Each ambiguous request is repeated with its source width. The optional AVX10 check uses the first example for each of the 925 patterns in the [AVX census](AVX-CENSUS.md), 182 additional source cases and eight MOVRS literals from LLVM MC. Four separate AMX control cases are excluded. The first examples of two patterns are the reviewed [`reserved-bf16-sae`](AVX-CENSUS.md#gaps-and-source-disagreements) literals `62f57f1868d3` and `62f57f186ad3`, EVEX.b on the register form of VCVTTBF162IBS and VCVTTBF162IUBS. They decode as unavailable structural records, and the check requires exactly those two, each with an invalid-operand diagnostic. The three disjoint ID sets cover all 3,614 entries, with 54,925 checked inputs. No fixture is executed.

**Rustbox, 15 December 2026.** With the LLVM MC trees at `a8d64261` now on rustbox, the extended check ran for the first time since `7c16162` made the two EVEX.b records unavailable. It failed on a stale count: the test still expected 1,115 checked inputs and none unavailable, the figures from before that change, when the two literals were available and counted as checked (54,927 inputs in all). The decoder's behavior is the reviewed one, so the test now expects 1,113 checked and 2 unavailable and identifies the two by their bytes. The run was at `fa653b9` plus this test change, with `VARCHA_AVX_CENSUS` set to the TSV of that day's [census run](AVX-CENSUS.md#reproduce-offline), `VARCHA_LLVM_X86`, `VARCHA_BINUTILS_I386`, `VARCHA_ICED_FIXTURES` and LLVM MC 21.1.8 on PATH. Both ignored tests pass, and every other row of the table is reproduced.

Run from the workspace root with Cargo. For the extended check use the same LLVM, GNU and XED revisions and paths as the AVX census and supply the TSV written by `tools/check_avx_census.py --patterns`.

```powershell
cargo test -p varcha-x86 --features asm --test vector_select
$env:VARCHA_ICED_FIXTURES = (Resolve-Path ../iced/src/UnitTests/Intel)
cargo test -p varcha-x86 --features asm --test vector_select -- --ignored --nocapture

$env:VARCHA_AVX_CENSUS = (Resolve-Path target/avx-census.tsv)
$env:VARCHA_LLVM_X86 = (Resolve-Path "$llvm/llvm/test/MC/X86")
$env:VARCHA_BINUTILS_I386 = (Resolve-Path "$binutils/gas/testsuite/gas/i386")
cargo test -p varcha-x86 --features asm --test vector_select -- --ignored --nocapture
```

The first command requires only the workspace. Both ignored-test commands require LLVM MC on PATH. The final command expects `$llvm` and `$binutils` to point to the respective source roots.

See [typed assembly compatibility](CODE-ASM.md) for additional name aliases, explicit width choices and the independent 2,280-method comparison.

## XED witness audit

The optional [Python audit](../../tools/check_vector_witnesses.py) consumes the pinned `witnesses.tsv` from the [XED inventory](XED-INVENTORY.md). Use a release wheel installed in an isolated environment. The audit verifies the inventory's ordered observation digest. It does not need XED at runtime.

```sh
python -I -B tools/check_vector_witnesses.py target/xed-inventory/witnesses.tsv
```

All 129,862 witnesses replayed exactly. The 129,850 with a canonical encoding matched the recorded bytes. The other twelve were unavailable and rejected canonical encoding. Six are MONTMUL and RMPQUERY records outside the vector catalog. The other six are the reviewed [`reserved-bf16-sae`](AVX-CENSUS.md#gaps-and-source-disagreements) witnesses, the EVEX.b register forms of VCVTTBF162IBS and VCVTTBF162IUBS in each mode. Their catalog forms have no encoding of these bytes. For exactly those six, the audit requires an unavailable record with an invalid-operand #UD diagnostic, rejection by strict decoding and refusal by checked encoding. It fails if one is missing or if any other catalog record lacks a canonical encoding. That rule took the six out of the canonical and selected counts, which were 129,856 and 93,527 before. Of the full inventory, 93,521 inputs used the typed vector catalog and together covered all 3,614 public IDs. These counts overlap the inventories above.

For each eligible source the audit selects a form with the original prefix family and width, then asks for the shortest form with automatic prefix and inferred width. Both retain the address options and decorators. **581** automatic requests needed an explicit width after a context error. **4,609** automatic choices changed the form ID. **3,359** shortened the original canonical bytes. These counts can overlap. Neither selection exceeded the original canonical length, and the automatic result never exceeded the constrained length.

Each selected result is re-encoded and decoded at the inventory IP. The check compares the mnemonic, selected ID, logical operands, EVEX decorators, width and effects. PC-relative operands compare the absolute target while permitting the encoded displacement to change with length. XED supplies the input forms and boundaries. Reassembly and effect consistency use Varcha's own records and cannot independently establish shortest encodings or processor behavior.
