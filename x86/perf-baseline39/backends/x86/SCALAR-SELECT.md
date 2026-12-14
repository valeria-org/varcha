# Selecting x86 scalar and x87 instructions

Enable `asm` on `varcha-x86`. Supply Intel-order operands with exact register classes and memory widths in bits. `Mnemonic::named` matches names case-insensitively. `select` returns a checked instruction without backing bytes. Its final position is supplied to `encode`. Use `from_code` to retain a particular operand direction or form ID, and replay for original bytes with redundant prefixes.

```rust
use varcha_core::Operand;
use varcha_x86::{DEFAULT, Mnemonic, Modifiers, Register, encode, select};

let src = Operand::Mem(Register::RAX.memory(0, 80));
let load = select(DEFAULT, Mnemonic::named("fld").unwrap(), &[src], Modifiers::FS).unwrap();
let mut bytes = [0; 15];
let n = encode(&load, 0, &mut bytes).unwrap();
assert_eq!(&bytes[..n], &[0x64, 0xdb, 0x28]);
```

The [scalar catalog](src/select.rs) has **764** canonical names. The [vector catalog](VECTOR-SELECT.md) has **1,344**. They share 45 names and cover 2,063 distinct spellings together. For example, `movsd` in the scalar catalog copies string data, while the vector selector accepts XMM operands. Use the vector API for MMX and SIMD prefix, length and masking choices. [Knights Corner](KNC.md) has a separate catalog. A name alone cannot establish that an operation is available in a specific profile.

## x87 and WAIT

`Mnemonic::X87(operation)` and the corresponding names reuse the [typed x87 builder](src/x87.rs). `X87Op::ALL` enumerates 95 operations. `Register::st(0)` through `Register::st(7)` are logical stack positions relative to TOP. The selector checks register order, encodes the implied ST(0) when a single ST(i) is supplied to a binary stack operation and preserves the direction of subtraction and division. `x87_stack` reports TOP movement on successful completion.

* Use `fsub st(3)` for ST(0) minus ST(3), or `fsub st(3), st(0)` for the reverse destination. `fsubp st(3)` writes ST(3) and pops.
* The pop forms FADDP, FMULP, FSUBP, FSUBRP, FDIVP and FDIVRP default to ST(1), ST(0). FXCH, FCOM, FCOMP, FUCOM and FUCOMP default to ST(1). Bare non-pop arithmetic such as FADD is rejected because interpreting it as FADDP would silently change TOP.
* FNSTSW, FNSTDW and FNSTSG accept the fixed AX operand explicitly or implicitly. FNSTDW, FNSTSG and FRSTPM require the historical `OLD_FPU` dialect in a legacy mode. `NO_X87`, `NO_CMOV` and `NO_SSE3` keep their normal effects on availability.
* Memory widths distinguish real, integer and packed BCD transfers. For example, FLD takes 32, 64 or 80 bits. Use 112 or 224 bits for environment records and 752 or 864 for full x87 state. An unspecified width cannot infer one of these sizes.
* WAIT and its FWAIT alias select one byte, 9B. Waiting macros such as FINIT and FSTSW are two instructions. Emit WAIT followed by FNINIT or FNSTSW explicitly.

## Scalar operations and prefixes

The selector also supports AAD, AAM, ARPL, CLI, CPUID, HLT, HRESET, INT, INT3, LDS, LES, LFENCE, MFENCE, MOVNTI, RDTSC, SFENCE and STI.

* AAD and AAM default to decimal base 10 in 16- and 32-bit modes. Their explicit immediate, INT's vector and HRESET's immediate must be unsigned bytes. HRESET requires its feature. `int 3` retains CD 03, and `int3` selects CC.
* LDS and LES require a 16-bit register and 32-bit far pointer in memory, or a 32-bit register and 48-bit pointer. ARPL accepts a pair of word registers or the decoded dword spelling. Memory is always a word. The selector chooses the native register field without a redundant 66 prefix. All three instructions require a legacy mode.
* Fence assembly uses the standard ModRM byte. MOVNTI requires a memory destination matching the 32- or 64-bit source. CPU privilege and runtime faults are separate from successful assembly.
* The LOADALL alias selects `loadall286` or `loadall386` according to the active historical extension. An absent extension produces `Error::Profile`. Both enabled require an explicit generation and produce `Error::Context` for the alias.
* Select at most one segment override on an explicit memory operand with `Modifiers::ES`, `CS`, `SS`, `DS`, `FS` or `GS`. The selector preserves prefix bytes even when ignored in long mode. It rejects implicit strings and XLAT, LEA, direct branch hints and the DS override for indirect CALL or JMP, where 3E can mean NOTRACK. Address-register width still determines address size. The modifiers do not affect APX default flags.

C uses `va_x86_st`, `va_x86_select` and the `VA_X86_FS` family of flags. C++17 exposes `x86::st` and `x86::select`. Python exposes `x86_st`, `x86_select` and `X86Modifiers.FS`. [The Python tests](../../bindings/python/tests/test_x86_selection_extra.py) include label-aware assembly, error positions, operand edits and feature checks.

## Independent checks

The [optional census](examples/check_selection.rs) inventories all positive [iced fixtures](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder) and optionally reads the matching rows from [XED inventory](XED-INVENTORY.md). The first two numeric columns below measure the input pool. The last three cover **only** the 112 added names and the LOADALL alias. Selection uses decoded operands. Re-decoding the output must preserve operands, segment and address modifiers, flags, access masks, flow and x87 stack movement. A relative memory operand is compared by absolute target. ARPL's width normalization is counted explicitly.

| Source | Positive rows | Distinct names | Selected rows | Exact bytes | Alternative encoding |
|---|---:|---:|---:|---:|---:|
| iced decoder and miscellaneous | 76,027 | 1,875 | 1,206 | 505 | 701 |
| XED matching observations | 129,853 | 1,988 | 1,800 | 1,076 | 724 |

All 113 added or aliased names have iced witnesses. The 109 present in XED include four ES-prefixed LDS cases. Four iced and ten XED selections normalize ARPL register widths. Alternative encodings include redundant prefixes, fence variants and duplicate x87 forms.

The census counts 5,906 iced KNC rows separately. It recognizes 90 iced and 332 XED SAL aliases of SHL, plus four iced LOADALL aliases. The remaining unresolved spellings are 361 iced and 775 XED `reservednop` rows and 16 iced `undoc` rows. Each label covers multiple encodings without a unique preferred operation. Preserve the decoded identity to reconstruct these forms. For other instructions the census checks spelling only. Operand and feature coverage are scoped in their individual guides.

[Independent operand lists](tests/selection_extra.rs) cover 91 exact LLVM MC 21.1 Intel assemblies across modes. The [x87 inventory](tests/x87_inventory.rs) also checks selection from all 708 LLVM input encodings with their decoded operands, then independently reassembles Intel and AT&T listings. These checks do not execute any input instruction.

```sh
cargo test --frozen -p varcha-x86 --all-features --test selection --test selection_extra --test x87_inventory -- --include-ignored --nocapture
cargo run --frozen -p varcha-x86 --all-features --example check_selection -- ../iced/src/UnitTests/Intel/Decoder target/xed-inventory/witnesses.tsv
python -m unittest discover -s bindings/python/tests -p test_x86_selection_extra.py
```

Omit the final TSV argument for iced alone. Use a matching installed package for the Python tests.

See [typed assembly compatibility](CODE-ASM.md) for additional name aliases, explicit width choices and the independent 2,280-method comparison.
