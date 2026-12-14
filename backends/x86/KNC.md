# Intel Knights Corner

Select `KNIGHTS_CORNER` in Rust or the `x86-knc` preset in the facade and native bindings. The 64-bit dialect uses the `KNC` bit in `extensions_hi`. It interprets VEX and 62h using Knights Corner rules. For example, `C5 F8 90 D3` means `kmov k2, k3` here and `kmovw k2, k3` in `x86-64`. Changing dialects can change instruction identity, operand count and length. The preset does not model every CPUID feature of a particular board.

The [Intel Xeon Phi Coprocessor ISA Reference, 327364-001](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf) describes the lane transforms in section 2.2, prefix fields in chapter 3 and instruction semantics in chapter 6. This implementation keeps the instruction selectors and rules in [explicit Rust rules](src/knc/ops.rs). The reference decoder and its fixture files are optional test inputs.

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

`select_knc(p, name, args, options)` chooses among those encodings by published name, Intel-order operands and `MvexOptions`, as `select_vector` does for the modern catalog. Every form with the name that builds is a candidate, and the shortest encoding wins, then the lower form ID. Operands decide the direction and register class, for example the load and store VMOVAPS or the three KMOV forms. JKZD and JKNZD take the short form, which block layout widens for a distant label. The 38 unpublished `undoc` selectors return `Error::Unsupported`. The facade's `x86::Assembler::emit_knc` emits by name. The [selection tests](tests/knc_select.rs) and the [assembly ledger](CODE-ASM.md#every-form-by-name) cover every named form.

The `encode` feature enables `build`. `KncForm::all` and decoded metadata also work without allocation. `KncForm::from_code` accepts only an exact form ID. For an edit that must retain address or branch hint prefixes, use `exact` on the decoded template.

| Operand | E | SSS interpretation |
|---|---|---|
| Register | 0 | Within-group swizzle |
| Register | 1 | Opcode-specific control with independent rounding and exception suppression |
| Memory | 0 or 1 | Broadcast or numeric conversion. E can request eviction, select a no-read store variant or be ignored. |

Memory widths describe the encoded tuple. For example, `62 F2 79 FB 92 54 A1 01` reads signed 16-bit elements at `[rcx + zmm4*4 + 2]` with writemask k3. The disp8 scales by two. VSIB carries the high vector index bit in V′. The raw SSS and effective E fields occupy modifier bits 40–42 and 43. Mask selection uses bits 16–18. Reserved prefix fields can set bit 44. Exact replay preserves all original bytes, including ignored bits. Canonical encoding drops redundant controls. The default structural policy preserves recognized bad selector combinations as unavailable records with diagnostics. Strict decoding rejects them. Invalid shapes with no supported interpretation can still return a decode error.

`KncForm::requires_mask` and `writes_mask` describe the implicit selector. The explicit operand masks record VEX mask operands, vector destinations, carry inputs and outputs, and selected zero idioms. Unmasked VPADDSETCD, VPSUBSETBD and VPSUBRSETBD overwrite the carry or borrow mask. With a writemask they also depend on its previous bits. LZCNT, TZCNT and TZCNTI clear PF, OF, AF and SF under the Knights Corner rules. These twelve fixture differences follow the [Intel instruction descriptions](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=435), pages 435, 562, 565, 630–631, 637 and 639. Their behavior is scoped to these forms.

Use operand 1 for the JKZD or JKNZD target. Layout can widen the short branch to a near branch. The explicit indirect policy can also invert the predicate and skip a RIP-relative jump with an inline address literal. This leaves the mask and RFLAGS unchanged. See the [layout tests](../../crates/disasm/tests/extensions.rs).

## Masked memory data

Pass the original k-register value to [`masked_memory_use`](USAGE.md#known-vector-masks). The MVEX conversion determines `element_bits` in memory. A 16-lane dword calculation can read 16 individual bytes, 16 words, 16 dwords or a repeated input of one or four dwords. For example, with the `{uint8}` conversion, bits 0 and 15 select bytes at offsets 0 and 15. With `{4to16}` they select dwords at offsets 0 and 12. Intel 327364-001 [section 2.2](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=27) defines the transformations.

The output bitset accounts for immediate controls on [VALIGND](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=124), [VPERMF32X4](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=482) and [VPSHUFD](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=536). Each selected group of four outputs on [VFMADD233PS](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=224) and [VPMADD233D](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=493) depends on the first two source values of its group. A four-element broadcast shares one scale and bias across the entire vector.

An `Error::Context` result calls for one of three inputs to `mvex_masked_memory_use(&i, mask, &context)`. Supply exactly the kind for the operation. The result keeps the nominal `MemoryUse`, including the original conditional access. Passing an unrelated kind returns `Error::Operand`.

| `MvexMemoryContext` | Input and result |
| --- | --- |
| `StreamOrigin(address)` | For [low](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=367) and [high](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=355) unpack loads and [low](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=423) and [high](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=411) pack stores, pass the nominal linear stream origin including the segment base. Only its low six bits matter. The high form's `usage` expression already subtracts 64 from the encoded pointer. Both forms count successive selected lanes as consecutive memory elements starting at that same origin. The low form covers the elements before the next 64-byte boundary. The high form covers the rest. An address inconsistent with the converted element size returns `Error::Alignment`. |
| `PermuteIndices(indices)` | For [VPERMD](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=480), pass the original 16 index dwords, low lane first. Each selected output uses the memory element given by the index's low four bits. Repeated indices contribute just one bit. |
| `RemainingMask(k)` | For a [gather](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=297) or [scatter](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=595), pass the observed k register after **one successful invocation**. The result marks the requested lanes cleared by that invocation. The register may retain any subset of the original in-range bits except the least significant requested bit, which must clear. In [qword transfers](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=487) only eight lanes participate and the upper eight mask bits clear. Inconsistent observations return `Error::Operand`. |

The address input can come from `MemoryUse::virtual_address(0, read)` on the unrefined event. If the in-range mask is empty, the plain query already returns zero. A single requested gather or scatter lane must complete, so it also needs no extra input. For multiple requested lanes the architecture permits several choices. The query checks a supplied observation. It does not select a subset, measure hardware or predict scheduling. The output describes logical data dependencies only. An unpack operation can read a full cache line regardless of the result. Unpublished forms and cache hints remain unsupported.

```rust
use varcha_x86::{KNIGHTS_CORNER, MvexMemoryContext, decode_fields, mvex_masked_memory_use};

// A supplied observation after one VPGATHERDQ invocation.
let (g, _) = decode_fields(KNIGHTS_CORNER,
    &[0x62, 0xf2, 0xf9, 0x0b, 0x90, 0x54, 0xa1, 1], 0, true).unwrap();
let after = MvexMemoryContext::RemainingMask(0b100);
let used = mvex_masked_memory_use(&g, 0b110, &after).unwrap();
assert_eq!((used.active, used.memory.vsib_bits, used.element_bits), (0b010, 32, 64));
```

The [independent fixture check](tests/check_masked_memory.py) uses 68 masks on each of 107 MVEX instruction-info rows. Of these, 86 use the mask alone, 16 use a stream origin, four use a remaining mask and one uses a permutation vector. The optional decoder pass checks 1,510 documented memory witnesses from 157 forms, each built with k3 and then decoded again. Of these, 197 originally had a mask and 1,313 gained an explicit one for this test. The 646 other memory witnesses cover unpublished operations and cache hints. These inventories overlap. The mask and context values are test inputs, with no processor observations claimed.

```sh
cargo test --frozen -p varcha-x86 --all-features --test mvex_memory
python backends/x86/tests/check_masked_memory.py ../iced/src/UnitTests/Intel/InstructionInfo target/xed-inventory/witnesses.tsv ../iced/src/UnitTests/Intel/Decoder
```

## Verification and limits

* The [decoder comparison](examples/check_decoder/knc.rs) checks 231 VEX and 5,675 MVEX positive rows. The MVEX count includes 1,414 permissive interpretations paired with strict negatives. Each pair checks structural recovery, rejection and failed checked encoding. The 4,492 ordinary positives also check canonical encoding and typed reconstruction.
* The [effects comparison](examples/check_decoder/knc_info.rs) covers 691 rows across 255 IDs. There are 679 direct matches and the twelve manual-backed differences above. The 131 rows for unpublished operations record the fixture's lack of explicit access information. An empty mask here means unknown semantics. Do not infer the absence of side effects from it.
* The [field sweep](../../benchmarks/comparison/KNC.md) compares both decoders on additional inputs. It does not execute instructions or establish behavior on silicon. The [local tests](tests/knc.rs) also exercise prefixes, truncated input, edit checks, decorator formatting and high register fields.
* The [second inventory](FAMILIES.md) builds all 255 iced KNC codes from iced's opcode metadata and walks all 255 Varcha forms back through iced. All 407 instances and 407 representatives agree.

C clients use `va_x86_knc_at`, `va_x86_knc_query` and `va_x86_knc_make`. C++17 has the matching `varcha::x86::knc_*` helpers. Python exposes `x86_knc_forms`, `x86_knc_info` and `KncForm.build`. The [Python tests](../../bindings/python/tests/test_knc.py) show checked four-operand construction, gathers and conditional jumps.
