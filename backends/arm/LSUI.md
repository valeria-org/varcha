# A64 unprivileged loads and stores

`lsui::forms()` enumerates 64 distinct FEAT_LSUI form IDs. Each ID is the fixed part of an A64 encoding. It preserves ordering, register width, addressing mode and required one bits. Use `Form::of` on a decoded instruction, `Form::from_code` on an ID, or select a form by its parameters. A [typed example](README.md#unprivileged-transfers-with-lsui) uses the ordinary checked encoder.

| Selector | Operations | Forms | Operands before memory |
| --- | --- | ---: | --- |
| `Form::atomic` with `CompareSwap` | [CAST](https://www.scs.stanford.edu/~zyedidia/arm64/cast.html), [CASPT](https://www.scs.stanford.edu/~zyedidia/arm64/caspt.html) | 8 | Two X registers, or two consecutive pairs of X registers starting at even indices |
| `Form::atomic` with `LoadExclusive` or `StoreExclusive` | [LDTXR](https://www.scs.stanford.edu/~zyedidia/arm64/ldtxr.html), [LDATXR](https://www.scs.stanford.edu/~zyedidia/arm64/ldatxr.html), [STTXR](https://www.scs.stanford.edu/~zyedidia/arm64/sttxr.html), [STLTXR](https://www.scs.stanford.edu/~zyedidia/arm64/stltxr.html) | 8 | W or X data register. Stores also take a W status register first |
| `Form::atomic` with `Add`, `Clear`, `Set` or `Swap` | [LDTADD](https://www.scs.stanford.edu/~zyedidia/arm64/ldtadd.html), LDTCLR, LDTSET, [SWPT](https://www.scs.stanford.edu/~zyedidia/arm64/swpt.html) | 32 | W or X update source, then old-value destination of the same width |
| `Form::pair(load, vector, address)` | [LDTP](https://www.scs.stanford.edu/~zyedidia/arm64/ldtp_gen.html), [STTP](https://www.scs.stanford.edu/~zyedidia/arm64/sttp_gen.html), [LDTNP](https://www.scs.stanford.edu/~zyedidia/arm64/ldtnp_gen.html), STTNP | 16 | Two X registers or two [Q registers](https://www.scs.stanford.edu/~zyedidia/arm64/ldtp_fpsimd.html) |

For other languages, see the [C and C++17 APIs](../../bindings/README.md#a64-unprivileged-transfers) and [Python examples](../../bindings/python/README.md#a64-unprivileged-transfers). All expose the same 64 form IDs.

## Profiles and addressing

Enable `A64.with_extensions(ext::LSUI)`. The facade name is `lsui` and the mask is bit 33 of `Profile::extensions`. The selectors use the existing `atomic::{Operation, Order, Size}` and `load::PairAddress` types. The eight Q forms require FP as well. `NO_FP` disables them and `NO_ASIMD` alone leaves them available. The AARCHMRS encoding guards have no extra LSE, LSE128 or LRCPC requirements. Disabling a feature keeps a structural decode with `available` clear. Explicit assembly with the feature disabled fails with `Error::Profile`.

The final operand is memory with an X register or SP as base. Width is **per element** in bits. Atomic and exclusive forms use zero displacement. Pairs accept a signed seven-bit displacement scaled by the element size. Memory exposes the actual byte offset, −512 through 504 in steps of eight for X and −1024 through 1008 in steps of 16 for Q. The four modes are non-temporal offset, post-index, signed offset and pre-index. Pre-index and post-index update the base even when the immediate is zero. None of the forms is PC-relative.

## Static effects and constraints

`lsui::info` rechecks edited operands and modifiers. It reports potential read and write byte counts, ordering, tag check requests, constraints and physical register masks. Bit 31 identifies SP in the GPR mask and Q31 in the vector mask. A discarded destination has no GPR mask bit. The ordinary operand access masks retain explicit zero-register slots and memory roles. A pair with writeback writes the base register in addition to its data effects.

* CAS compares and replaces the first register or pair, reads the second, and potentially writes memory. Failed comparisons can write back the old value. An exclusive load establishes a reservation. An exclusive store conditionally writes data and returns status. The query models no runtime reservation state.
* Discarding the old value suppresses acquire for LDT arithmetic, SWPT and CAST. For CAST the relevant register is Rs. For the arithmetic and swap instructions it is Rt. Release is unchanged. CASPT always retains its encoded order. LDATXR also retains acquire with WZR or XZR under the [Arm ARM issue D24800 correction to C6.2.194](https://documentation-service.arm.com/static/69aac74fe79f9a1d642aa91f?token=#page=119).
* STTADD, STTCLR and STTSET, including release variants, are preferred aliases only with encoded A clear and a zero destination. The source and memory tokens keep their original operand indices 0 and 2. Disable aliases to retain the explicit destination. SWPT has no store alias.
* Odd CASPT starts and invalid fixed selector bits are rejected. The X30,XZR pair is legal. Exclusive Should-Be-One violations retain their bytes, set `ATOMIC_SBO` and clear availability. Status overlap with the store data or a non-SP base also clears availability. Pair loads with equal destinations and writeback to a non-SP X transfer register are constrained. A Q register and a base register with the same index are independent. Checked encoding rejects all constrained cases.
* The `UNPRIVILEGED` modifier describes the instruction's request. Actual access permissions depend on the exception level and PSTATE.UAO. The tag check request is present for writeback or a non-SP base. Runtime permissions, alignment faults, tag results and atomicity of ordinary pair accesses are outside the static model.

## Independent checks

The [register and constraint tests](tests/lsui.rs) include all 65,536 register combinations across representative W and X exclusive stores, plus every scaled displacement in all 16 pair encodings. The [external comparisons](tests/load_inventory/lsui.rs) use LLVM MC 21.1.0 and the pinned [Armv9.6-A LSUI listing](https://github.com/llvm/llvm-project/blob/3623fe661ae35c6c80ac221f14d85be76aa870f1/llvm/test/MC/AArch64/armv9.6a-lsui.s). They assemble and disassemble only.

```sh
cargo test -p varcha-arm --all-features --test lsui
cargo test -p varcha-arm --all-features --test load_inventory -- llvm_lsui --ignored --nocapture
VARCHA_LLVM_AARCH64=/path/to/llvm/test/MC/AArch64 cargo test -p varcha-arm --all-features --test load_inventory -- llvm_arm_files_lsui --ignored --nocapture
```

* The listing covers 111 rows, 107 distinct words and 60 IDs. It omits W LDTXR and LDATXR, signed-offset X STTP and signed-offset Q LDTP. The matrix covers all four. LLVM 21 spells 36 rows with explicit zero destinations where Arm prefers a store alias.
* The separate matrix covers 123,136 inputs. LLVM rejects 6,144 odd CASPT starts. All 116,992 recognized words match LLVM's operand spelling with aliases disabled and whitespace normalized. Of these, 1,142 have constrained register overlap. LLVM warns on 762 of the overlaps. All 115,850 permitted inputs round-trip through typed construction, checked emission at another address and LLVM assembly of preferred text, including 768 store aliases.
* Fixed-field checks cover 96 reserved atomic selectors, 248 malformed CAS selectors and 4,216 malformed exclusives. LLVM warns and canonicalizes both malformed families. Arm marks bits 14–10 fixed on CAST and CASPT, and Should-Be-One on exclusives. That distinction determines rejection versus unavailable decode. Another 64 examples test feature-disabled behavior.
* The [AARCHMRS comparison](../../tools/check_aarchmrs.py) uses AARCHMRS 2026-03_rel build 751. The 64 A64 `ldst` records guarded by FEAT_LSUI each have a distinct accepted word confirmed by LLVM. This count overlaps the form inventory.
