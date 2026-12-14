# Checking SVE MOVPRFX pairs

MOVPRFX prepares the destination of the immediately following instruction. Varcha still decodes both words independently, even if they cannot be used together. The [pair API](src/sve/movprfx.rs) adds a separate check when a client knows which instructions are adjacent. It leaves stream state, single-instruction encoding and relocation behavior unchanged.

## API

With `encode`, pass two enabled instructions at addresses `pc` and `pc.wrapping_add(4)` in the same A64 profile to `sve::movprfx::classify`. Both instructions undergo ordinary checked encoding. Profile, malformed operand and alignment failures propagate. A gap or a reversed pair returns `Error::Context`.

| Result | Meaning for the caller |
| --- | --- |
| `Verdict::Compatible` | The two instructions satisfy the checked static restrictions. |
| `Verdict::Rejected(reason)` | A constraint fails. The reason distinguishes an unsuitable follower, the wrong destination, an overlapping input, the need for an unpredicated prefix, a predicate mismatch and an element-size mismatch. |
| `Verdict::Unverified` | The pairing is outside the corroborated set or evidence conflicts. Keep the two original instructions available for inspection. |

`encode_pair` writes both words only after validating their relationship and output capacity. A rejected pair returns `Error::Context`, an unverified pair returns `Error::Unsupported` and a short output returns `Error::Capacity(8)`. None modifies the destination.

With `asm`, `Prefix::assemble` constructs any of the nine prefix shapes. `Prefix::prepend` accepts a source Z register index and a typed or decoded follower, selects its destination and places the prefix four bytes earlier.

```rust
use varcha_arm::{A64, SVE, sve::{self, Element::S, movprfx::{self, Prefix}}};

let p = A64.with_options(SVE);
let args = [sve::z(4)?, sve::p(3)?, sve::z(4)?, sve::z(8)?];
let add = sve::assemble(p, 0x1004, sve::Op::from_code(0x0480_0000), &args)?;
let pair = Prefix::Zero(S, 3).prepend(7, &add)?;
let mut bytes = [0; 8];
movprfx::encode_pair(&pair, &mut bytes)?;
assert_eq!(bytes, [0xe4, 0x2c, 0x90, 0x04, 0x04, 0x0d, 0x80, 0x04]);
# Ok::<(), varcha_core::Error>(())
```

Pairing does not establish an execution mode, privilege level, vector length, absence of incoming control flow to the second word or a CPU's behavior for a constrained instruction. This API has no implicit buffering. Keep both instructions together when laying out or moving code.

## Evidence and distinctions

* Arm's [predicated](https://www.scs.stanford.edu/~zyedidia/arm64/movprfx_z_p_z.html) and [unpredicated](https://www.scs.stanford.edu/~zyedidia/arm64/movprfx_z_z.html) descriptions constrain the consumer, destination and other inputs. A tied operand encoded by the destination field is allowed. A separate input naming that register conflicts, including an [aliased SIMD scalar](https://www.scs.stanford.edu/~zyedidia/arm64/insr_z_v.html). Another MOVPRFX cannot consume the first one.
* An [ADD with a merging predicate](https://www.scs.stanford.edu/~zyedidia/arm64/add_z_p_zz.html) can take either prefix. A predicated prefix uses the follower's governing predicate and the larger of the destination and first source widths. The second operand's fixed 64-bit counts in [wide ASR](https://www.scs.stanford.edu/~zyedidia/arm64/asr_z_p_zw.html) do not set that width. The tests cover this and a double-to-single [FCVT](https://www.scs.stanford.edu/~zyedidia/arm64/fcvt_z_p_z.html).
* A predicate can be present without permitting a predicated prefix. [Destructive SPLICE](https://www.scs.stanford.edu/~zyedidia/arm64/splice_z_p_zz.html), [CLASTA](https://www.scs.stanford.edu/~zyedidia/arm64/clasta_z_p_zz.html) and [INCP](https://www.scs.stanford.edu/~zyedidia/arm64/incp_z_p_z.html) require the plain form. Single-vector [SCLAMP](https://www.scs.stanford.edu/~zyedidia/arm64/sclamp_z_zz.html) and UCLAMP are represented by Varcha's SME backend and also require a plain prefix.
* The checker uses the decoded operand layout, the underlying form identity and register fields. It accounts for operations such as top-half insertion, table extension, crypto and fault-first loads where a destination dependency alone does not establish eligibility. Supplied display text and mutable effect masks cannot confer eligibility.

## Independent comparison

The optional [Rust test](tests/movprfx_inventory.rs) uses a [separate Python reader](tests/movprfx/oracle.py) with [AARCHMRS 2026-03_rel build 751](INVENTORY.md). The reader applies the twelve deterministic A64 register and immediate patterns from the primary inventory to each bit diagram. It accepts a follower only when LLVM names the corresponding operation or alias and reassembles the same four bytes. Twelve ORR, EOR, AND and DUPM logical-immediate samples changed on reassembly and were excluded.

By default the reference is LLVM MC 21.1.0. Set `VARCHA_LLVM23_BIN` to the directory containing LLVM 23.1.5 `llc` and `llvm-objdump` to run the larger comparison. That run assembles the words as `.inst` directives in an A64 object, disassembles each at its own boundary and reassembles the text. For each pair, the reader records the bytes accepted by LLVM or the reported constraint. A digest covers the ordered raw results before review of disagreements. The reader emits no product code or instruction tables.

```powershell
$env:VARCHA_AARCHMRS = (Resolve-Path ../fARM64/refs/Instructions.json).Path
$env:VARCHA_LLVM23_BIN = "/path/to/llvm23/bin"
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test movprfx_inventory -- --ignored --nocapture
```

Of 1,328 SVE records, two describe MOVPRFX itself. A separate local test checks a second MOVPRFX as a follower. LLVM 23 supplies 14,710 words from all 1,326 remaining records. Its results retain every LLVM 21 case and add 261 words across 25 records. For each word the reader tries plain prefixes with both matching and different destinations. With typed Z operands it also tries four element widths, merging and zeroing forms, and a different predicate. The prefix source is Z14.

| Disposition after review | LLVM 21.1.0 | LLVM 23.1.5 |
| --- | ---: | ---: |
| Accepted, identical pair bytes and checked typed construction | 6,412 | 6,498 |
| Ineligible follower | 115,764 | 117,990 |
| Destination differs | 4,552 | 4,654 |
| Independent source overlap | 15,930 | 16,346 |
| Unpredicated prefix required | 21,228 | 21,972 |
| Governing predicate differs | 6,312 | 6,344 |
| Element size differs | 9,288 | 9,336 |
| Unverified | 0 | 0 |
| Total | 179,486 | 183,140 |

Positive cases cover 420 records with LLVM 23 and 411 with LLVM 21. The nine additions have a destructive destination in Arm's bit diagrams. SUBP has a tied `Zdn` with merging predication. SABAL, UABAL, half-precision FMMLA and BFMMLA, and both vector and indexed forms of SDOT and UDOT accumulating into halfwords have `Zda`. These eight require a plain prefix. The remaining 16 new records gave only ineligible followers. The checks cover backward-compatible recognition, exact pair encoding, typed assembly and unchanged output on failure. Counts describe sampled relationships and do not increase the opcode inventory.

### Review of disagreements

The independent reader preserves LLVM's raw diagnosis separately from the expectation based on Arm's [predicated](https://documentation-service.arm.com/static/67e40f3398aa3c3b6eea6a85#page=3174) and [unpredicated](https://documentation-service.arm.com/static/67e40f3398aa3c3b6eea6a85#page=3176) MOVPRFX rules. The 2026-03 instruction descriptions below correspond to the revision of the bit diagrams. We compared the 490 cases for these three disputed records with GNU as, which emitted identical bytes for both words in all cases. GNU warnings and LLVM errors differ in severity.

| Consumer | Cases | LLVM accepts | GNU as emits without warning | Varcha rejects | Unverified |
| --- | ---: | ---: | ---: | ---: | ---: |
| Zeroing CPY immediate | 168 | 26 | 12 | 168 | 0 |
| Paired-source FP8 FCVTNT | 154 | 11 | 0 | 154 | 0 |
| Merging REVD | 168 | 0 | 8 | 168 | 0 |

* [Zeroing CPY](https://www.scs.stanford.edu/~zyedidia/arm64/cpy_z_o_i.html) initializes the inactive lanes with zero and has no destructive destination input. A unary consumer requires merging predication. LLVM accepts 12 plain and 14 predicated cases, while GNU as warns on those 14 predicated cases. The pinned [VIXL eligibility check](https://github.com/Linaro/vixl/blob/59921852720418d0c27d443167af0df387f78f4e/src/aarch64/instructions-aarch64.cc#L262-L269) rejects all 168. Switching only bit 14 selects [merging CPY](https://www.scs.stanford.edu/~zyedidia/arm64/cpy_z_p_i.html) and yields 26 accepted controls. The MOV alias preserves the underlying CPY constraint.
* [Paired-source FCVTNT](https://www.scs.stanford.edu/~zyedidia/arm64/fcvtnt_z8_mz2.html) has 11 destination mismatches. Its lack of a governing predicate excludes another 132 cases. The operation reads both `Z[n]` and `Z[n+1]`, so five of the 11 plain pairs accepted by LLVM violate the independent input rule. Both source registers belong to operand slot 1. GNU as warns on all 154 cases. The six disjoint plain pairs fail the follower rule below.
* The [2021-06 merging REVD description](https://support.arm.com/documentation/ddi0602/2021-06/SVE-Instructions/REVD--Reverse-64-bit-doublewords-in-elements--predicated--?lang=en) allowed a plain prefix under conditions. Arm [removed this provision in December 2024](https://documentation-service.arm.com/static/6762bc183f2a9a07789db081#page=7). The [2026-03 REVD description](https://www.scs.stanford.edu/~zyedidia/arm64/revd_z_p_z.html) reflects the removal, and the [GCC correction](https://github.com/gcc-mirror/gcc/commit/b5ac584928800328e8f4948a9e0342a02bc879dd) documents the consequence for code generation. Both LLVM versions reject all 168. The sampled GNU assembler still accepts eight plain pairs without warning.

Of the 176,642 rejected cases with LLVM 23, 176,463 match LLVM's diagnostic category. Another 142 have specific LLVM destination, predicate or size diagnostics for zeroing CPY, which Varcha rejects at the follower level. LLVM accepts the remaining 37 cases, comprising 26 zeroing CPY and 11 paired-source FCVTNT examples. No sampled pair remains unverified. Other consumers and future assignments can still return `Unverified`.

### Why paired-source FCVTNT is ineligible

Arm [DDI 0487M.d section C3.9.10, page 506](https://kib.kiev.ua/x86docs/ARM/ARMARMv8/DDI0487M_d_a-profile_architecture_reference_manual.pdf#page=506) requires explicit MOVPRFX permission in the SVE consumer's Operational information. An absent section also precludes predictable prefixing. The [SVE supplement, section 5.2.7.5](https://kib.kiev.ua/x86docs/ARM/SVE/DDI0584B_a_SVE_supp_armv9A.pdf#page=69) gives the same rule. [DDI 0487M.d section C8.2.176, pages 4494–4495](https://kib.kiev.ua/x86docs/ARM/ARMARMv8/DDI0487M_d_a-profile_architecture_reference_manual.pdf#page=4494) ends after the operation of unpredicated FCVTNT. It grants no prefix permission. The [2026.09 description](https://arm.jonpalmisc.com/latest_aarch64/fcvtnt_z8_mz2) agrees. Preserving even destination lanes creates a data dependency but confers no permission.

The reviewed DDI 0487M.d PDF has SHA-256 `80d589a4645feba6bdb9d77edfaf04d4394d5d5444a4c41f97cf4fdd20eee3d5`. The checker preserves specific destination, predicate and overlap diagnoses and returns `Rejected(Follower)` for disjoint plain cases. Checked prepending and pair encoding now return `Error::Context` for those cases. Decoding and encoding either word independently remain available. No hardware outcome is inferred.

The [extra comparison](tests/movprfx/oracle.py) covers every even source pair and every destination with `movprfx zD, z7`. Both LLVM versions accept all 512 and emit the same bytes. GNU as emits those bytes with a warning for each pair. The [fixed checks](tests/movprfx.rs) require 480 follower diagnoses and 32 overlaps, unchanged pair output on failure and successful encoding of each consumer alone. These supplemental cases are separate from the sampled totals above.

### Reproducing the disagreement checks

The optional [comparison](tests/movprfx/disputed.py) takes LLVM MC 21.1.0 and one or both external references. The GNU test uses `aarch64-none-elf-as` 2.45.1.20251203 from [Arm GNU Toolchain 15.2.Rel1](https://developer.arm.com/downloads/-/arm-gnu-toolchain-downloads). Its digest pins the warnings and emitted instructions. Build the [external client](tests/movprfx/vixl.cpp) with VIXL at `59921852720418d0c27d443167af0df387f78f4e`. The client exercises only immediate CPY forms and does not participate in the product build.

```powershell
$vixl = "/path/to/vixl/src"
clang++ -std=c++17 -O2 -DVIXL_INCLUDE_TARGET_AARCH64 "-I$vixl" backends/arm/tests/movprfx/vixl.cpp "$vixl/aarch64/instructions-aarch64.cc" "$vixl/utils-vixl.cc" -o target/vixl-cpy.exe
python -B backends/arm/tests/movprfx/disputed.py $env:VARCHA_AARCHMRS --gas /path/to/aarch64-none-elf-as.exe --vixl target/vixl-cpy.exe
```

### Checking the installed bindings

The [optional wheel comparison](../../tools/check_movprfx.py) runs the same reader and checks each verdict and emission outcome through Python and the C ABI. For every compatible case it also reconstructs the pair from the typed prefix and requires the same eight bytes. With a wheel installed in the active Python environment, run from the source root. Omit `--llvm23-bin` for LLVM MC 21.1.0.

```powershell
python -I -B tools/check_movprfx.py $env:VARCHA_AARCHMRS --llvm23-bin $env:VARCHA_LLVM23_BIN
```

The [C](../../consumers/examples/client.c), [C++17](../../consumers/examples/client.cpp) and [Python](../../bindings/python/tests/test_arm_movprfx.py) clients add fixed checks for ownership, edits and failure handling. See the [native](../../bindings/README.md#sve-movprfx-pairs) and [Python](../../bindings/python/README.md#sve-movprfx-pairs) guides for examples.

## Independent effect correction

[EORBT](https://www.scs.stanford.edu/~zyedidia/arm64/eorbt_z_zz.html) and [EORTB](https://www.scs.stanford.edu/~zyedidia/arm64/eortb_z_zz.html) preserve the destination lanes they do not replace. The previous effect masks omitted that input. The [integer forms](src/sve/integer.rs) now report reads of Zd, Zn and Zm and a write to Zd. This changes `sve::info` and, with `info`, the instruction read mask. No encoding changes. [Fixed checks](tests/movprfx.rs) cover both operations at four element widths. The independent pairing sweep also exercises 168 combinations for each of the two records.
