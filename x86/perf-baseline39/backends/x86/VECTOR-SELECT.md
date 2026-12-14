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
* Use `VectorMnemonic::candidates()` for the concrete alternatives by name. `VectorCandidate::all()` and `VectorCandidate::from_code` expose the implemented catalog with optional legacy REX2 normalized away. Keep the decoded ID and modifiers for `from_code` or use `exact` for one direction and opcode. Replay preserves the original bytes.

## Discovery and scope

The selector stores no global index and allocates no heap memory. Keep the returned `VectorMnemonic` for repeated emission. A direct lookup walks the recipes. For many different spellings, construct `VectorIndex::build(&mut storage)` once and use `index.named(text)` for binary search. The sorted index uses one caller-owned `u32` per catalog entry, currently 3,614 words or 14,456 bytes. A short buffer returns `Error::Scratch(required_words)`. The returned mnemonic is independent of the index's lifetime.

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
| XED, GNU and LLVM additions | 1,115 | 0 | 26 | 26 | 22 | 504 |

The iced rows cover **3,090 distinct IDs across modes**. Unavailable structural records are counted and excluded from assembly. Each ambiguous request is repeated with its source width. The optional AVX10 check uses the first example for each of the 925 patterns in the [AVX census](AVX-CENSUS.md), 182 additional source cases and eight MOVRS literals from LLVM MC. Four separate AMX control cases are excluded. The three disjoint ID sets cover all 3,614 entries, with 54,927 checked inputs. No fixture is executed.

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
