# A64 typed assembly on an AMD64 host

For six register operations, the typed builder took 116.54 ns per instruction on this host. Adding the corresponding immediate and label operations gave 121.54 ns per instruction. With block layout and encoding included, the median paired improvement fell to 7.04%. All output is inspected as data. The harness never executes assembled A64 code.

## Results

[Raw totals and checksums](windows.csv) cover 224 samples. Each row below summarizes 16 pairs. The first two columns are separate medians in ns per logical instruction. The delta columns are medians of the within-pair differences and percentage changes. A negative delta means the current revision took less time.

| Task | Before | After | Paired ns | Paired change | Faster pairs |
|---|---:|---:|---:|---:|---:|
| Typed registers | 162.72 | 116.54 | −46.44 | −28.51% | 16 |
| Typed immediates | 156.87 | 109.26 | −45.79 | −29.56% | 16 |
| TBZ and TBNZ with labels | 188.86 | 131.86 | −56.96 | −30.19% | 16 |
| Mixed typed construction | 169.04 | 121.54 | −46.77 | −27.74% | 16 |
| Generic register selection | 156.29 | 150.66 | −5.39 | −3.45% | 12 |
| Mixed construction and layout | 679.32 | 630.32 | −47.38 | −7.04% | 16 |
| Layout of prebuilt statements | 505.34 | 500.54 | −0.85 | −0.17% | 8 |

The old [assembler](../../../crates/disasm/src/arm_asm.rs) used general mnemonic selection for these typed arithmetic and test-bit methods. The new path uses the narrow `AddSub` and `TestBit` selectors. The generic control uses `Assembler::emit` on the same six register operations, with CMP expressed as SUBS to the zero register. Its smaller change can include differences in code placement. Prebuilt layout split the pairs evenly. Neither control establishes a general speedup.

## Work and checks

Each sample repeats four [fixed inputs](fixtures.psv) 1,024 times. The [builder calls](forms.rs) use the base A64 profile. Register cases use W and X operands for ADD, ADDS, SUB, SUBS and two CMPs. The immediate cases include SP and WSP, zero, 4,095 and shifts by twelve. The branch block binds two labels around four forward and backward references. Mixing all three groups produces 16 instructions and 18 statements. Each sample has 4,096 blocks and the mixed layout emits 262,144 bytes.

The [driver](paired.rs) compares both revisions in one process. It checks every statement including operands and effects, reference slots and label IDs, mapping addresses, lengths and emitted bytes. The general register control must produce the same statements as typed selection. An undersized destination must remain unchanged on a capacity failure. [Negative cases](kernel.rs) cover bad register classes, indices, immediates, bit indices, unbound labels and exhausted storage. Eleven errors and their statement positions must match across revisions.

LLVM MC 21.1.0 assembled all 64 instructions as one AArch64 object with local labels. `llvm-objcopy` extracted the resolved text. The 256-byte SHA-256 is `1d2b76ff7d82a53f9e75f4544ab8c1ef9d84cb598491053807e59615bb122425`. The pinned bytes allow offline checks. The independent evidence covers these four inputs. Larger constructor tests live in [arm_asm.rs](../../../crates/disasm/tests/arm_asm.rs).

Each task warms up for 32 cycles per revision. The driver rotates the task order each round and alternates which revision runs first for each task. It prepares four fixed buffers before starting the timer. Construction includes builder creation and profile validation. Layout alone starts with prebuilt statements. The timer includes the indirect call, input and buffer optimization barriers and a checksum of the form IDs and bindings or every emitted byte. Label binds count as statements and consume time. Only actual instructions count in the denominator. The driver saves raw nanoseconds and computes no statistics inside the timed interval.

The machine was a Core i5-9600KF running Windows 11 Pro build 26300. The process used the default priority and affinity. Other benchmark and build work was paused, without a guarantee of an idle host. This is a repeated small-block experiment on an x86-64 CPU. It leaves large programs, cold starts, allocator-backed storage, arbitrary branch distances, other profiles, processor counters and execution on native Arm hardware unmeasured.

## Space

Both revisions used a 72-byte builder, 304-byte expanded instructions, 320-byte statements and 80-byte mappings. One reusable work area holds 18 statement slots, 18 mappings and 64 output bytes, or 7,264 bytes. The four input variants use 29,056 bytes total. Allocation for reporting and fixture parsing occurs outside measurement.

The [separate consumers](probe.rs) retain only one construction task each. The [Windows resource rows](windows-resources.csv) record PE virtual section sizes, executable file bytes, wrapper code bytes and the wrapper's local frame. [COFF and unwind inspection](../../stages/prepare.py) adds the compiler's local stack allocation and saved-register pushes. The frame excludes the caller's buffers and callees. It is not a peak stack measurement.

| Probe | .text before → after | .rdata before → after | File before → after | Local frame on both |
|---|---:|---:|---:|---:|
| Typed registers | 393,144 → 144,216 | 77,530 → 43,578 | 481,280 → 196,096 | 296 |
| Mixed typed | 395,208 → 300,216 | 77,562 → 70,818 | 483,328 → 380,928 | 312 |
| Generic registers | 393,112 → 394,088 | 77,538 → 77,250 | 481,280 → 481,792 | 408 |

The generic consumer grew by 512 file bytes. A program that also uses generic selection can retain those catalogs, so the typed-only savings depend on the linked API surface.

The separate [freestanding client](../../../consumers/freestanding/src/main.rs) instantiates `arm::Assembler::add`. Rebuilding at the same path with its release settings reduced the x86-64 ELF file from 1,447,704 to 1,313,552 bytes and the AArch64 ELF from 1,548,144 to 1,376,384 bytes. LLVM 21.1.0 `llvm-nm --demangle --size-sort --print-size --radix=d` found 43 → 1 and 42 → 1 symbols containing `varcha_arm::select::` respectively. Only `arithmetic` remained. These file sizes include ELF metadata. Reproduce in each revision with the matching bare-metal targets and sysroots installed.

```sh
cargo build --frozen --offline --release --target x86_64-unknown-none --manifest-path consumers/freestanding/Cargo.toml
cargo build --frozen --offline --release --target aarch64-unknown-none --manifest-path consumers/freestanding/Cargo.toml
```

## Reproduction

Run from the Varcha root. [run.py](run.py) uses Python's standard library. The verifier checks the published files without Rust, LLVM or either source tree. It checks row order, pair completeness, work counts, durations, checksums and the digests of the published CSVs and fixture. Line endings are normalized to LF.

```sh
python -I -B benchmarks/arm/typed/run.py verify benchmarks/arm/typed/windows.csv
```

For new measurements supply the prior checkout and a fresh output directory. `--current PATH` defaults to this checkout. Supply `--llvm-bin /path/to/llvm/bin` on the build command to reassemble the fixture. The build always checks the pinned bytes and completes before any timing. Only the time command requests a measurement. The last command also checks the saved build and run manifests.

```sh
python -I -B benchmarks/arm/typed/run.py build /path/to/before target/typed-run --llvm-bin /path/to/llvm/bin
python -I -B benchmarks/arm/typed/run.py time target/typed-run --rounds 16 --cycles 1024
python -I -B benchmarks/arm/typed/run.py verify target/typed-run
```

Both revisions used rustc 1.100.1 (20ddd0171), LLVM 23.1.5, `x86_64-pc-windows-msvc`, edition 2024, `-O -Ccodegen-units=1 -Cstrip=symbols`. The standalone build shares identical core and layout crates. It links two Arm backends with `asm,encode` and two facades with `arm,asm,layout,encode`. The changed sources were `backends/arm/src/{integer,branch64,select}.rs` and `crates/disasm/src/arm_asm.rs`. The measured executable had SHA-256 `50adb53f69485b31e4f249f4860b0e6c05ce5498a8bd887d99b204ae9586215e`. The check and timing entry points were invoked directly as `paired.exe check` and `paired.exe time 16 1024`. Source formatting was then normalized. The rebuilt driver passed the same checks and reproduced all six static probe rows.

The following fingerprints use sorted relative Rust file names and LF-normalized source bytes under each crate's `src` directory. The script records these hashes for new builds. Compare snapshots of equivalent scope because the fingerprints also include files excluded by conditional compilation.

| Crate | Before | After |
|---|---|---|
| core | `18d6ea74125ca229675ca3983b6e7c1311cce76a123979fb2b7691a25f6ff053` | same |
| layout | `11a96f875d8f99c1f3592be56e52cfb62050e3852cdceea708647b1c0ecf0e53` | same |
| arm | `e9c6be92545763ac333ef6107432c597caaaf7c8c51d332dfa7cff5e974cb5f9` | `e3fe79ab89ae7c1cff2ec6c1848c8e8f401602d0532cf7be83d2921f09d0ba37` |
| disasm | `0fdf6ede24403f1b684f97fb1e710fa050c1bf2c4c4b14f066b96b1bb961737b` | `e06fd7b814a5cde69138eb2aa736d4bdf8aaaec129f721773dc25c4e2d21661d` |
