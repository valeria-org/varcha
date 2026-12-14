# Intel Knights Corner

Select `KNIGHTS_CORNER` in Rust or the `x86-knc` preset in the facade and native bindings. The 64-bit dialect uses the `KNC` bit in `extensions_hi`. It interprets VEX and 62h using Knights Corner rules. For example, `C5 F8 90 D3` means `kmov k2, k3` here and `kmovw k2, k3` in `x86-64`. Changing dialects can change instruction identity, operand count and length. The preset does not model every CPUID feature of a particular board.

The [Intel Xeon Phi Coprocessor ISA Reference, 327364-001](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf) describes the lane transforms in section 2.2, prefix fields in chapter 3 and instruction semantics in chapter 6. This implementation keeps the instruction selectors and rules in [handwritten Rust](src/knc/ops.rs). The reference decoder and its fixture files are optional test inputs.

## Typed assembly

Use `KncForm::named` to enumerate the encodings of a mnemonic, or `knc_form` on a decoded record. Filter by map, opcode, pp, W and ModRM group when multiple forms share the same spelling. Form IDs include direction and group. Decoded records expose `mvex_options` separately from EVEX options.

```rust
use varcha_x86::{KNIGHTS_CORNER, KncForm, MvexOptions, MvexTransform, Register, Swizzle, encode};

fn example() -> varcha_core::Result<()> {
    let form = KncForm::named("vaddps").next().unwrap();
    let options = MvexOptions {
        mask: 3,
        transform: MvexTransform::Register(Swizzle::Cdab),
        eviction: false,
    };
    let args = [
        Register::zmm(2)?.operand(),
        Register::zmm(6)?.operand(),
        Register::zmm(3)?.operand(),
    ];
    let instruction = form.build(KNIGHTS_CORNER, &args, options)?;
    let mut out = [0; 15];
    let len = encode(&instruction, 0, &mut out)?;
    assert_eq!(&out[..len], &[0x62, 0xf1, 0x48, 0x1b, 0x58, 0xd3]);
    Ok(())
}
```

The `encode` feature enables `build`. `KncForm::all` and decoded metadata also work without allocation. `KncForm::from_code` accepts only an exact form ID. For an edit that must retain address or branch hint prefixes, use `exact` on the decoded template.

| Operand | E | SSS interpretation |
|---|---|---|
| Register | 0 | Within-group swizzle |
| Register | 1 | Opcode-specific control with independent rounding and exception suppression |
| Memory | 0 or 1 | Broadcast or numeric conversion. E can request eviction, select a no-read store variant or be ignored. |

Memory widths describe the encoded tuple. For example, `62 F2 79 FB 92 54 A1 01` reads signed 16-bit elements at `[rcx + zmm4*4 + 2]` with writemask k3. The disp8 scales by two. VSIB carries the high vector index bit in V′. The raw SSS and effective E fields occupy modifier bits 40–42 and 43. Mask selection uses bits 16–18. Reserved prefix fields can set bit 44. Exact replay preserves all original bytes, including ignored bits. Canonical encoding drops redundant controls. The default structural policy preserves recognized bad selector combinations as unavailable records with diagnostics. Strict decoding rejects them. Invalid shapes with no supported interpretation can still return a decode error.

`KncForm::requires_mask` and `writes_mask` describe the implicit selector. The explicit operand masks record VEX mask operands, vector destinations, carry inputs and outputs, and selected zero idioms. Unmasked VPADDSETCD, VPSUBSETBD and VPSUBRSETBD overwrite the carry or borrow mask. With a writemask they also depend on its previous bits. LZCNT, TZCNT and TZCNTI clear PF, OF, AF and SF under the Knights Corner rules. These twelve fixture differences follow the [Intel instruction descriptions](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=435), pages 435, 562, 565, 630–631, 637 and 639. Their behavior is scoped to these forms.

Use operand 1 for the JKZD or JKNZD target. Layout can widen the short branch to a near branch. The explicit indirect policy can also invert the predicate and skip a RIP-relative jump with an inline address literal. This leaves the mask and RFLAGS unchanged. See the [layout tests](../../crates/disasm/tests/extensions.rs).

## Verification and limits

* The [decoder comparison](examples/check_decoder/knc.rs) checks 231 VEX and 5,675 MVEX positive rows. The MVEX count includes 1,414 permissive interpretations paired with strict negatives. Each pair checks structural recovery, rejection and failed checked encoding. The 4,492 ordinary positives also check canonical encoding and typed reconstruction.
* The [effects comparison](examples/check_decoder/knc_info.rs) covers 691 rows across 255 IDs. There are 679 direct matches and the twelve manual-backed differences above. The 131 rows for unpublished operations record the fixture's lack of explicit access information. An empty mask here means unknown semantics. Do not infer the absence of side effects from it.
* The [field sweep](../../benchmarks/comparison/KNC.md) compares both decoders on additional inputs. It does not execute instructions or establish behavior on silicon. The [local tests](tests/knc.rs) also exercise prefixes, truncated input, edit checks, decorator formatting and high register fields.

C clients use `va_x86_knc_at`, `va_x86_knc_query` and `va_x86_knc_make`. C++17 has the matching `varcha::x86::knc_*` helpers. Python exposes `x86_knc_forms`, `x86_knc_info` and `KncForm.build`. The [Python tests](../../bindings/python/tests/test_knc.py) show checked four-operand construction, gathers and conditional jumps.
