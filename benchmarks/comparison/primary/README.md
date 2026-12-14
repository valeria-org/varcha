# AMD64 primary dispatch and fallback study

**Compact SSE reads dropped from 26.36 to 16.89 ns per instruction.** AVX reads fell 8.1% and Rust backend reads fell 2.0%. The C++ and held-out Rust inputs changed by at most 0.1%. Iced and yaxpeax remained faster on vector-heavy inputs.

## Replay census

A miss in the primary, prefix and packed readers calls the general parser and constructs an expanded instruction. Asking a replay record for its mnemonic, operands or fields runs the general parser again. A [diagnostic](replay.rs) compared the private expansion plans at every original LLVM instruction boundary. It checked the original bytes, codes, availability and mnemonics on both revisions. Only transitions from replay to packed were observed. The plan names in derived Rust debug output are revision-specific and form no public contract.

| Stream | Instructions | Replay before | Replay after | Moved to packed |
| --- | ---: | ---: | ---: | ---: |
| SSE | 357 | 19 | 0 | 19 |
| AVX | 448 | 11 | 4 | 7 |
| AVX-512 | 465 | 11 | 11 | 0 |
| Rust backend | 103,117 | 339 | 189 | 150 |
| C++ | 79,790 | 31 | 1 | 30 |
| Held-out Rust | 120,891 | 70 | 63 | 7 |
| Mixed | 282 | 0 | 0 | 0 |
| Total | 305,350 | 481 | 268 | 213 |

The [census](census.csv) shows why compiler-wide gains are bounded. The three large compiler workloads move 187 of 303,798 instructions, about 0.062%. The SSE workload moves 5.3% of all instructions, including twelve SHUFPS and seven MOVD or MOVQ records.

The [packed prototype](../../../backends/x86/src/read/compact/packed.rs) shares the supplemental [map 0F rules](../../../backends/x86/src/simd0f.rs) for group selection, operand width, form, availability and register or memory restrictions. It admits legacy and VEX forms whose operands fit the ordinary three slots. System cases, implicit string addressing, extra literals outside those slots and supplemental EVEX forms retain full validation in the general reader. Ordinary compact reads keep the same record size. Direct decoding can use the selected form when entering through a mandatory selector or VEX. Bare 0F and REX plus 0F retain their prior direct dispatch.

A private test compares 68,160 compact matches with the independent expanded reader. It covers every ModRM byte across legacy, VEX2 and VEX3 selectors, register extensions, source field choices and varying profiles. The [frozen revision comparison](../compare_revision.rs) matched 27,525,080 outcomes across the legacy suite, wide and vector matrices, AVX10 availability controls and seven streams with eleven profiles. [Iced and yaxpeax](../check_streams.rs) agreed on all 305,350 boundaries. The same check passed on both extracted controls before timing.

## Measurements

Times below are median nanoseconds per instruction. Percentage changes use unrounded samples, with negative values indicating less time. Sixteen rounds of [paired decoding](../packed_pair.rs) rotate the stream, stage and revision order. Each sample covers at least 65,536 instructions and consumes the complete requested output through a compiler barrier. A mnemonic, operand or expansion time includes compact decoding. Direct includes editable decoding without requesting a compact view. [1,792 samples](packed.csv) · [All stages](packed-medians.csv)

| Stream | Compact before | Compact after | Change | Summary before | Summary after | Change | Direct change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SSE | 26.36 | 16.89 | -35.9% | 26.42 | 16.65 | -37.0% | -2.0% |
| AVX | 26.05 | 23.95 | -8.1% | 25.52 | 24.81 | -2.8% | -1.8% |
| AVX-512 | 30.92 | 31.01 | +0.3% | 30.11 | 30.17 | +0.2% | -1.5% |
| Rust backend | 14.42 | 14.14 | -2.0% | 13.76 | 13.32 | -3.2% | -1.6% |
| C++ | 11.86 | 11.85 | -0.1% | 11.76 | 11.55 | -1.8% | -1.3% |
| Held-out Rust | 13.16 | 13.18 | +0.1% | 12.60 | 12.51 | -0.7% | -2.3% |
| Mixed | 9.88 | 9.83 | -0.4% | 10.29 | 10.38 | +0.9% | -4.5% |

The SSE improvement reaches the other projections, including a 45.9% reduction for mnemonic lookup and 21.3% for expansion. Direct editable times fell by 1.3–4.5% across the seven inputs. The largest slowdowns in the paired run were mixed operands and fields at 4.6% and 4.8%, AVX-512 fields at 4.4% and AVX-512 expansion with fields at 3.9%. No record in either input changed expansion plan.

### Isolated controls

Two [small controls](inputs.csv) retain all previous replay records and just the records newly handled by the packed reader. The [capture helper](replay.rs) gathers complete instructions in original stream order, preserving duplicates and their LLVM widths. Moving them together changes the instruction pointers and removes their neighbors. The results describe these repeatedly visited slices. They cannot establish the speed of larger programs. The [previous LOCK and alignment controls](../dispatch/README.md) check unrelated prefix paths. [1,024 samples](controls-paired.csv) · [Control medians](controls-paired-medians.csv)

| Stream | Compact before | Compact after | Change | Summary before | Summary after | Change | Direct change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| LOCK | 21.00 | 21.14 | +0.7% | 21.92 | 21.92 | -0.0% | +2.2% |
| Alignment | 20.07 | 20.46 | +1.9% | 19.99 | 20.21 | +1.1% | +0.9% |
| All prior replay | 222.27 | 139.50 | -37.2% | 224.34 | 139.96 | -37.6% | -16.4% |
| Supplemental | 237.55 | 54.62 | -77.0% | 242.05 | 51.32 | -78.8% | -34.7% |

### CPU profiles and external references

The [profile loop](../vector_pair.rs) runs on the same host with three instruction sets. The Intel i9-13900 P-core and AMD Ryzen 9 3900X settings simulate decoding policy. They do not measure those processors. The loop retains unavailable instructions and checks counts and checksums. Its summary loop consumes selected fields. [1,344 samples](profiles.csv) · [Profile medians](profiles-medians.csv)

The separate [reference loop](../check_streams.rs) checks streams, then rotates all engines through two balanced cycles. The native record mode exposes the entire result. Varcha compact borrows the input and defers operand extraction. Iced 1.21.0 and yaxpeax-x86 2.2.1 expose their own instruction representations. The [ID and record medians](references-medians.csv) and [1,372 samples](references.csv) include these differences in work.

Compact times fell across all three profiles for SSE (35.4–36.5%), AVX (10.0–11.5%) and Rust backend (2.2–3.7%). AVX-512 took 0.5–3.3% longer. The short mixed summary results varied widely. The default profile took 5.9% less time. The Intel and AMD profiles took 10.5% and 11.1% more. C++ and held-out Rust summaries changed by at most 1.6%. These are single-host medians. Small changes and unrelated controls can reflect code placement and timing variation.

| Stream | Varcha compact | iced | yaxpeax | Varcha full |
| --- | ---: | ---: | ---: | ---: |
| SSE | 18.00 | 13.86 | 14.77 | 118.07 |
| AVX | 25.31 | 17.60 | 18.49 | 139.60 |
| AVX-512 | 31.68 | 15.44 | 23.56 | 141.74 |
| Rust backend | 15.58 | 16.46 | 19.75 | 91.55 |
| C++ | 12.96 | 12.73 | 15.24 | 87.15 |
| Held-out Rust | 14.69 | 17.07 | 20.23 | 89.54 |
| Mixed | 10.84 | 10.50 | 12.09 | 83.25 |

## Executable size and stack

[Optimized COFF sections and unwind directives](../../stages/prepare.py) show 508,771 to 510,725 executable bytes in the x86 backend object, an increase of 1,954 bytes or 0.38%. Read-only data went from 161,967 to 162,183 bytes. Embedded source paths can affect the latter. The five [consumer probes](../../stages/probe.rs) occupy 4,915 executable bytes combined on both revisions.

Including saved registers, the packed recognizer's local frame decreased from 264 to 248 bytes. The new supplemental helper uses 280 bytes. It runs only for candidate forms outside the normal packed table. The packed expansion frame increased from 552 to 568 bytes. The compact and summary probes use 120 bytes each, the shared replay wrapper 424 bytes and the general parser 712 bytes on both revisions. [Per-function measurements](resources.csv) exclude nested functions and return addresses. They do not measure peak stack depth.

## Choosing a candidate

A census of the three large compiler streams found 303,798 instruction starts. After skipping a single 66 and optional REX, the long-mode primary reader encountered 56,451 group opcode candidates, 43,428 map escapes usable by that reader and 23,972 LEA candidates. I tested several ways to shorten this common path before changing the fallback.

[Exploratory medians](pilots.csv) are nanoseconds per instruction and percentage changes relative to the simultaneously linked baseline. Negative changes mean less time. Each pilot used one complete eight-round rotation of [the paired loop](../packed_pair.rs), at least 65,536 instructions per sample. The first six candidates passed the full revision comparison. The others passed focused prefix checks and stream preflight. I discarded all twelve prototypes, so the pilot data are exploratory observations only.

| Pilot | Change to the primary reader |
| --- | --- |
| A | Advance by the 0F predicate and OR the map bit into the next byte |
| B | Index a 1 KiB table of base positions and ModRM.reg masks |
| C | A and B together |
| D | C with one comparison for LEA and ModRM.mod |
| E | Combine LEA with ModRM.mod using the opcode as the high byte |
| F | E with the possible escaped opcode read ahead |
| G | Reuse the REX predicate for the opcode offset |
| H | G with the following opcode read ahead |
| I | Split the 66 case and read the potential opcode early |
| J | Resolve groups with a uniform layout through a separate 4 KiB table |
| K | I and J together |
| L | Read the possible REX and opcode as a little-endian pair with a single-byte tail |

C shortened compact reads by 4.6% on the Rust backend and 2.8% on held-out Rust, but lengthened C++ reads by 10.6% and mixed reads by 28.1%. G shortened summaries by 1.2–3.4% on the three large inputs while compact reads took 1.3–2.7% longer. The primary cache, REX path and group lookup remain unchanged.

## Reproduction

The runs used Windows x64 on one Intel Core i5-9600KF host, rustc 1.100.1, optimization level 3 and one codegen unit. The core library enabled format. The x86 backend enabled format, info, encode, asm and relocate. No CPU affinity was set. Each sample decodes ordinary instruction bytes from the remaining suffix. LLVM widths are used only for preflight checks and extracting frozen controls.

Follow the [compiler comparison](../compiler/README.md#reproduction) to obtain the seven streams. Use a matched baseline that predates the supplemental reader. Run the [dispatch split](../dispatch/split.py) in a separate fresh directory to preserve its control files.

```powershell
$replay = "target/primary-controls"
$dispatch = "target/dispatch-controls"
python -I -B benchmarks/comparison/dispatch/split.py $corpus $dispatch
$common = @($previous, "../iced/src/UnitTests/Intel", "--all-features", "--wide", "--vector-matrix",
            "--compare-avx10", "--references", "--packed-rounds", "16", "--operand-rounds", "0")
$main = $common + @("--capture-replays", $corpus, $replay, "--cycles", "2",
                    "--vector-profiles", "--vector-rounds", "16")
foreach ($name in "sse","avx","evex","backend","cpp","holdout","mixed") {
    $main += @("--stream", "$corpus/$name.bin", "$corpus/$name.widths")
}
python -I -B benchmarks/comparison/compare_revision.py @main
$extra = $common + @("--cycles", "0")
foreach ($name in "lock","alignment") {
    $extra += @("--stream", "$dispatch/$name.bin", "$dispatch/$name.widths")
}
foreach ($name in "replay","supplemental") {
    $extra += @("--stream", "$replay/$name.bin", "$replay/$name.widths")
}
python -I -B benchmarks/comparison/compare_revision.py @extra
python -I -B benchmarks/comparison/dispatch/verify.py --primary
```

Set all timing counts to zero for verification only. The original measurements ran the paired, profile, control and reference executables separately after preflight. The [offline checker](../dispatch/verify.py) needs only Python and the checked-in sample files.

| Input | SHA-256 |
| --- | --- |
| Before, [source convention](../../zydis/README.md#reproduction) | `94b5ec829b6e99fa17ab05ac9a44e57ff0ed285d9ccc95da6909786b717ba95a` |
| After | `2e512f33cc053ad2bafdd1b3da54845eeb389ddf7117045637fad616e8915670` |
| Paired executable | `c7d3647d32d065c9f2189cf759720594fbc68734474a9b0b798303c4fdbd2101` |
| Profile executable | `b58afc907c285aa025a539fcb5cda13219ecd2b140c496dc21029a7d7f65baa7` |
| Reference executable | `ec44e5bffa223ffd866f22cec71a0c5bc103b27034a88210e52590af09595c07` |
