# Named x86 processor baselines

A [processor record](src/processors.rs) combines a decode profile with a separate [flag selector](FLAGS.md). The profile has four independent words. The existing [options](../../coverage/x86-profiles.md) cover the main ISA and decoder choices. This page documents the first two extension words and the evidence for each model. All named baselines leave `extensions_2` clear.

The masks represent a starting point for decoding code aimed at that CPU family. They do not inspect the host or model BIOS choices, guest filtering, operating system state, privilege or whether a particular instruction would retire. Changing a feature bit never selects a different source of flag evidence.

The [mode-by-mode regression ledger](../../coverage/PRESETS.md#named-processor-profiles) checks how each baseline decodes the XED inventory. It records both feature masks and the separate source of flag evidence.

## Select the mode before applying overrides

| API | Mode-aware lookup | 64-bit shorthand |
|---|---|---|
| Rust | `processor(name)?.profile(mode)?` | `processor(name)?.profile(64)?` |
| C | `va_x86_processor_at_mode(index, mode, &out)` | `va_x86_processor_at(index, &out)` |
| C++ | `varcha::x86_processor(name, out, mode)` | `varcha::x86_processor(name, out)` |
| Python | `x86_processors(mode)[name].profile` | `x86_processors()[name].profile` |

The valid widths are 16, 32 and 64. Use the lookup again when changing mode. Replacing the mode field alone preserves the existing extension bits. The Rust record's two extension fields hold its 64-bit baseline.

* [Intel SYSCALL and SYSRET](https://cdrdv2-public.intel.com/865891/319433-059-architecture-instruction-set-extensions-programming-reference_2025-0930.pdf#page=49) use `SYSCALL` in 64-bit mode only. Intel records include `SEP` for SYSENTER and SYSEXIT at every width. Some Intel dumps below have CPUID.80000001H.EDX[11] clear. The bit depends on execution mode.
* [AMD system calls](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24593.pdf#page=95) use `SYSCALL` at all three widths and `SEP` only in legacy mode. For these gates a width of 16 or 32 assumes legacy protected mode. Clearing `SEP` can reflect the absence of SYSENTER and SYSEXIT in compatibility mode. It leaves [SYSCALL and SYSRET flag and register summaries](INSTRUCTION-INFO.md#system-call-flags) in legacy protected mode for both widths. The profiles do not distinguish real mode.

Both Ryzen profiles apply `AMD_SEGMENT_LOAD` to LSS, LFS and LGS. The [AMD instruction reference, volume 3](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=252) describes 16- and 32-bit offsets. Under this rule a REX.W form keeps a 32-bit offset and a 16-bit selector. A 66h override alone can still select a 16-bit offset. This profile choice follows the documented map and the [pinned fork's AMD decoding](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/decoder/handlers/legacy.rs#L2148-L2157). It is independent of observed flag behavior. See [byte-level tests](tests/structural.rs).

## Processors before CPUID

These records describe processors that report their features through CPUID. `GENERATION_MODELS` in the same module selects the 8086, 8088, 80186, 80188, 80286, 80386 and 80486, without and with CPUID, by [processor generation](GENERATIONS.md). `generation_model(name)?.profile(mode)?` returns the profile. Forms introduced by a later generation decode as unavailable. These models carry no flag evidence and are not part of `PROCESSORS`.

## Evidence by model

All rows include `FXSR`, `XSAVE`, `XSAVEOPT`, `CLFSH`, `FSGSBASE`, `RDRAND`, `RDSEED`, `MSR` and `RDPMC` in the low word. The high word includes `MONITOR`, `SMAP` and `RDTSCP`. The table lists additions to these common masks and the mode-specific choices above.

The compiler column gives the [LLVM 21.1 family](https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/llvm/lib/TargetParser/X86TargetParser.cpp#L73-L251). The CPUID links point to pinned libcpuid test records. A sibling sample provides evidence about the family only.

| Model | Clang target and independent sample | Low additions | High additions |
|---|---|---|---|
| `intel-i7-6850k` | `broadwell`, [6850K](https://github.com/anrieff/libcpuid/blob/7ac123e3c13013ff6cd2d8c4ec1881177d71357f/tests/intel/x86-64/haswell/intel-core-i7-6850k-cpu.test) | None | None |
| `intel-i7-9750h` | `skylake`, [9750H](https://github.com/anrieff/libcpuid/blob/7ac123e3c13013ff6cd2d8c4ec1881177d71357f/tests/intel/x86-64/skylake/intel-core-i7-9750h-cpu.test) | XSAVEC, XSAVES, CLFLUSHOPT | None |
| `intel-i5-9600kf-hypervisor` | `skylake`, [9600K sibling](https://github.com/anrieff/libcpuid/blob/7ac123e3c13013ff6cd2d8c4ec1881177d71357f/tests/intel/x86-64/skylake/intel-core-i5-9600k-cpu.test) | XSAVEC, XSAVES, CLFLUSHOPT | None |
| `intel-i9-9980xe` | `skylake-avx512`, [9820X sibling](https://github.com/anrieff/libcpuid/blob/7ac123e3c13013ff6cd2d8c4ec1881177d71357f/tests/intel/x86-64/skylake/intel-core-i9-9820x-cpu.test) | XSAVEC, XSAVES, CLFLUSHOPT, CLWB | None |
| `intel-xeon-silver-4110` | `skylake-avx512`, [4110 system report](https://www.spec.org/cpu2017/results/res2018q3/cpu2017-20180820-08467.pdf#page=4) | XSAVEC, XSAVES, CLFLUSHOPT, CLWB | PKU |
| `intel-i9-13900-p`, `intel-i9-13900-e` | `raptorlake`, 13900KF sibling [P core](https://github.com/anrieff/libcpuid/blob/7ac123e3c13013ff6cd2d8c4ec1881177d71357f/tests/intel/x86-64/raptor-cove/13th-gen-intel-core-i9-13900kf.test#L1) and [E core](https://github.com/anrieff/libcpuid/blob/7ac123e3c13013ff6cd2d8c4ec1881177d71357f/tests/intel/x86-64/raptor-cove/13th-gen-intel-core-i9-13900kf.test#L1121) | XSAVEC, XSAVES, CLFLUSHOPT, CLWB, RDPID, WAITPKG, PTWRITE, AVX_VNNI, KL, WIDE_KL | PKU, SERIALIZE |
| `amd-ryzen-9-3900x` | `znver2`, [3900X](https://github.com/anrieff/libcpuid/blob/7ac123e3c13013ff6cd2d8c4ec1881177d71357f/tests/amd/zen2/amd-ryzen-9-3900x-12-core-processor.test) | XSAVEC, XSAVES, CLFLUSHOPT, CLWB, RDPID, SSE4A, ALT_MOV_CR8, WBNOINVD | SVM, SKINIT, MONITORX, CLZERO, RDPRU |
| `amd-ryzen-7-7700x` | `znver4`, [7700X](https://github.com/anrieff/libcpuid/blob/7ac123e3c13013ff6cd2d8c4ec1881177d71357f/tests/amd/zen4/amd-ryzen-7-7700x-8-core-processor.test) | XSAVEC, XSAVES, CLFLUSHOPT, CLWB, RDPID, SSE4A, ALT_MOV_CR8, WBNOINVD | SVM, SKINIT, MONITORX, CLZERO, RDPRU, PKU |

The shared system features use [Intel XED's processor definitions](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/xed-chips.txt), [AMD's system programming manual](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24593.pdf#page=125) and the samples above. CPUID.1.EDX bits 5, 11, 19 and 24 identify MSR, SEP, CLFSH and FXSR. Intel's performance-monitoring leaf 0AH has a nonzero version in the Intel samples. AMD identifies core performance counters through extended leaf 80000001H. The [Linux feature definitions](https://github.com/torvalds/linux/blob/v6.17/arch/x86/include/asm/cpufeatures.h) and [AMD instruction feature table](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24594.pdf#page=115) give register and bit positions for the other checks.

## Deliberate limits

* The server report lists PKU. The 9820X sample clears CPUID.7.0.ECX[3] despite the compiler's shared Skylake AVX-512 baseline. The 9980XE profile conservatively omits PKU pending direct evidence.
* Both Raptor Lake samples advertise Key Locker. [CPUID.19H.EBX](https://cdrdv2-public.intel.com/932753/319433-063-architecture-instruction-set-extensions-programming-reference.pdf#page=39) reads `14h`. The wide capability is present and AESKLE is clear. Instructions requiring AESKLE remain unavailable. The sampled CPUID.7.0.EDX[18] is also clear, so PCONFIG stays off despite the compiler macro. The two core types share these feature masks and retain different flag selectors.
* On both AMD samples CPUID.80000001H.ECX[4] selects the alternate CR8 encoding. This changes how the decoder interprets an F0 prefix on the corresponding control-register moves. The 3900X sample exposes MCOMMIT and SEV-ES bits. Neither is assumed across client configurations. The Zen 4 sample clears both.
* No row assumes RTM, HLE, SMX, SMM, SGX, AMX or historical vendor dialects by default. Some depend on configuration or microcode, others lack evidence on these models. The 9600KF guest record uses the Coffee Lake baseline. The [observed flag cases](../../coverage/x86-9600kf.md) do not establish the guest's complete CPUID view.

## Reproduce the checks

Run these commands from the workspace root. Only the second command requires Clang 21.1 on PATH.

```text
cargo test -p varcha-x86 --all-features --test processors --test processor_extensions
cargo test -p varcha-x86 --all-features --test processor_extensions clang_target_macros -- --ignored
```

The [tests](tests/processor_extensions.rs) check decoded instructions for all nine profiles and mode selection at each width. A separate test checks 20 feature fields for each of eight model projections using transcribed CPUID register values. The Xeon has a system report in place of a raw dump. The optional test preprocesses empty input with `clang -target x86_64-pc-linux-gnu -march=<family> -dM -E -x c -` and compares 23 macros across nine profiles. Of these 207 comparisons, 206 match directly and one uses the documented Skylake-X PKU override. None of the sample instructions execute.
