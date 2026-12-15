# Processor profiles and evidence

A decoded instruction answers a structural question first. The operation, byte range and operand fields survive a recognized encoding violation. `available` records profile and covered encoding constraints. It does not evaluate privilege or prove that instructions can retire. The nominal flag masks, memory operands and control flow still describe the operation. Consumers modeling execution should check diagnostics before applying those effects.

## Choosing a processor

Use [`x86::PROCESSORS`](../backends/x86/src/processors.rs), `va_x86_processor_at`, `varcha::x86_processor` or `x86_processors()`. Select a model by name. Rust's `processor(name)?.profile(mode)?` accepts 16, 32 or 64. The bindings default to 64 bits. Use `va_x86_processor_at_mode(index, mode, &cpu)`, `varcha::x86_processor(name, cpu, mode)` or `x86_processors(mode)` when selecting another width. Repeat the lookup when changing modes so the extension words reflect the [system-call rules](../backends/x86/PROCESSORS.md). Start with the profile options when applying overrides. Keep the CPU record alongside the profile if later queries need flag evidence. Several records intentionally share feature masks. Processor names and per-target ISA presets have separate lookup tables.

| Name | Decode baseline in this preview | Evidence beyond the ISA |
|---|---|---|
| `intel-i7-6850k` | Broadwell-E | Haruspex archive |
| `intel-i7-9750h` | Coffee Lake | Haruspex archive |
| `intel-i9-9980xe` | Skylake-X | Haruspex archive |
| `intel-xeon-silver-4110` | Skylake server | Selected flag rules |
| `intel-i5-9600kf-hypervisor` | Coffee Lake baseline | [Eight local cases](x86-9600kf.md) with hypervisor bit set |
| `intel-i9-13900-p`, `intel-i9-13900-e` | Raptor Lake | Distinct flag selectors |
| `amd-ryzen-9-3900x` | Zen 2 | AMD prefetch aliases, AMD branch widths and selected flag rules |
| `amd-ryzen-7-7700x` | Zen 4 | AMD prefetch aliases, AMD branch widths and selected flag rules |

The masks project [LLVM 21.1 target families](https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/llvm/lib/TargetParser/X86TargetParser.cpp#L73-L251) onto Varcha's implemented options. Intel's [6850K](https://www.intel.com/content/www/us/en/products/sku/94188/intel-core-i76850k-processor-15m-cache-up-to-3-80-ghz/specifications.html), [9750H](https://www.intel.com/content/www/us/en/products/sku/191045/intel-core-i79750h-processor-12m-cache-up-to-4-50-ghz/specifications.html) and [9980XE](https://www.intel.com/content/www/us/en/products/sku/189126/intel-core-i99980xe-extreme-edition-processor-24-75m-cache-up-to-4-50-ghz/specifications.html) listings distinguish the generations. The Intel rows also include VMX and the 6850K SKU adds AES to the LLVM Broadwell baseline. The [mode-aware extension masks](../backends/x86/PROCESSORS.md) combine published CPUID snapshots and compiler target features. This is a conservative starting point for analysis. Host CPUID, OS control registers, disabled extensions, microcode and guest exposure are outside the profile. A hypervisor can mask hardware capabilities. A selected feature never by itself establishes an observation. See the [flag evidence](../backends/x86/FLAGS.md) for model, operand and input restrictions. An unavailable instruction yields no refinement.

The [SHRD by CL comparison](../backends/x86/FLAGS.md#double-shifts-by-cl) distinguishes explicit ECX and RCX operands from a memory base. For example, with count two, both i9 core profiles clear AF on `48 0F AD C9`. The Xeon profile leaves AF unresolved because one of the two matching synthesis rows lacks a computation.

## Structural decoding and diagnostics

| Example | Default result | Additional rule |
|---|---|---|
| `F0 0F 0D 08` | Four bytes, LOCK PREFETCHW with memory | Forbidden LOCK, unavailable, modern #UD |
| `F0 01 08` | Three bytes, LOCK ADD with memory | Allowed explicit LOCK |
| `F2 F0 01 08` | XACQUIRE LOCK ADD | HLE hint, no claim of transactional execution |
| `F0 F2 0F C7 08` | XACQUIRE LOCK CMPXCHG8B | Requires CX8, distinct from CX16 |
| `0F C7 C8` | CMPXCHG8B register shape | `invalid_operand`, #UD |
| `82 C0 01` | ADD AL, 1 | In 64-bit mode, `invalid_mode` and #UD |
| `D6` | SALC in 16- and 32-bit modes, UDB in 64-bit mode | UDB is an explicit trap |
| `0F 0D 10` | PREFETCHWT1 or AMD PREFETCH | Profile-dependent memory alias |
| `0F 0D C8` | Register operand retained | Invalid memory-only operand, AMD #UD |
| `0F 1D 40 10` | Four bytes, reserved NOP with fields | Reserved hint slot |
| `0F 0B` | UD2 | #UD |
| `F4` | HLT | #GP(0) if a protected-mode CPL above zero is supplied |

[HRESET](https://www.felixcloutier.com/x86/hreset), [INVPCID](https://www.felixcloutier.com/x86/invpcid) and [ENQCMDS](https://www.felixcloutier.com/x86/enqcmds) also report the CPL rule on available forms. [INVEPT](https://www.felixcloutier.com/x86/invept), [INVVPID](https://www.felixcloutier.com/x86/invvpid) and [WRUSS](https://www.felixcloutier.com/x86/wrussd%3Awrussq) identify a ring-zero requirement while leaving the fault unresolved without VMX or CET execution state. An unset requirement leaves other privilege checks open.

The diagnostic rules follow [LOCK](https://www.felixcloutier.com/x86/lock), [PREFETCHW](https://www.felixcloutier.com/x86/prefetchw), [XACQUIRE and XRELEASE](https://www.felixcloutier.com/x86/xacquire%3Axrelease), [HLT](https://www.felixcloutier.com/x86/hlt) and [AMD APM volume 3, PREFETCH](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=325). AMD memory encodings `0F 0D /2` through `/7` alias PREFETCH. A missing feature, inactive hint or reserved encoding alone gives no general fault prediction. The result does not model exception priority, translation or virtualization.

Historical LOCK behavior varies across the 8086, 80286 and 80386. The [80386 programmer's manual](https://css.csail.mit.edu/6.566/2015/readings/i386/s15_07.htm) documents the transition. A 16-bit decoder can read modern real-mode code. It does not select 8086 rules. The [early dialect](../backends/x86/EARLY.md#lock-and-reserved-groups) recognizes F1 as LOCK and relaxes LOCK on original primary operations. The [generation models](../backends/x86/GENERATIONS.md) mark later additions unavailable on the 8086 through the 80486. See Intel's [reserved opcode descriptions](https://cdrdv2-public.intel.com/868136/252046-081-sdm-change-document.pdf#page=662) for the legacy 82h alias and [opcode map](https://cdrdv2-public.intel.com/929356/334569-093-sdm-vol-2d.pdf#page=164) for the 64-bit UDB name.

`STRICT_ENCODING` or the `strict-encoding` profile option requests stricter checks. Byte replay retains original prefixes and ignored fields. Canonical encoding may shorten a NOP or reorder legal prefixes. The checked encoder refuses unavailable forms. Truncation, unsupported shapes and instructions beyond the 15-byte limit retain normal errors. See the [diagnostic cases](../backends/x86/tests/diagnostics.rs) and [hint tests](../backends/x86/tests/hints.rs).

Both Ryzen records select `amd-branches` independently of prefetch behavior. For example, `66 E9 FE FF FF FF` at `0x1fffe` consumes four bytes with a target of zero on these profiles. The default 64-bit profile consumes six bytes and targets `0x20002`. See the [transfer tests](../backends/x86/tests/branch_prefixes.rs) and [AMD instruction reference](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24594.pdf#page=50). The structural default also preserves invalid segment MOV operands. A reserved selector field or MOV to CS carries a #UD diagnostic. Descriptor contents and execution-time segment checks remain external. Both also select `amd-segment-load`. For `48 0F B4 18` the generic long-mode profile yields a 64-bit LFS destination and an 80-bit far pointer. The AMD rule selects a 32-bit destination and a 48-bit pointer. This models the documented operand widths. No fresh hardware observation was used.

## Reproducing the external comparison

The [Haruspex project](https://github.com/can1357/haruspex) describes a [speculative counter experiment](https://blog.can.ac/2021/03/22/speculating-x86-64-isa-with-one-weird-trick/). Its repository lists GPL-3.0. No project code or data is shipped in Varcha. Place the three unchanged ZIP files from [the pinned data directory](https://github.com/can1357/haruspex/tree/16e9c917bac9a8ab62e2b6d5716a762903f07bf2/data) together. With the Varcha Python package installed, run the following command.

```sh
python -I tools/check_haruspex.py path/to/data
```

The [reader](../tools/check_haruspex.py) verifies SHA-256, model, mode, duplicate keys and complete ModRM coverage before comparing lengths and byte replay. Each archive supplies one opcode-only key and 256 keys with ModRM for each of four prefix cases (none, `66`, `F2`, `F3`) covering `0F 0D` and `0F 18` through `0F 1F`. The additional 21 `F0` keys all represent valid memory operations. They provide no evidence for illegal LOCK. Unspecified suffix bytes are reconstructed with `90`. The shorter keys can therefore repeat an effective ModRM value. These are counts of archive records.

| Per archive | Count |
|---|---:|
| Recorded decoder lengths matched | 9,273 |
| Archive `valid` field false, retained in comparison | 100 |
| Archive NOP label and Varcha reserved hint | 7,482 |
| Archive NOP label and Varcha inactive hint | 224 |
| Archive NOP label and Varcha invalid register operand | 256 |
| Archive PREFETCHW label and Varcha reserved hint | 96 |
| Archive NOP label and Varcha ENDBR | 2 |
| Allowed LOCK forms | 21 |

All three files produced the same counts. There are 27,819 length comparisons, 27,711 distinct processor and byte pairs and 9,237 distinct byte sequences. The reader checks class labels, availability and each expected difference. The 256 register cases per file illustrate why the tool reports different interpretations. The archive's `decLength`, `valid`, `cpl` and `iclass` fields describe the recorded analysis. Speculative counter measurements do not establish retirement, register effects, flags or exception behavior. No rule in the library was derived solely from these counters.

## All archived boundaries

Use `python -I tools/check_haruspex.py path/to/data --all-records` to include every stored record. The [Windows SDK checks](../tools/package_windows.py) include this pass with `--haruspex`. The ZIP digests and complete row counts are pinned. The checker uses each recorded opcode key followed by 90h filler up to 15 bytes. These inputs are reconstructions. The test compares the native full record against the compact scan for error, length, cursor, form ID, flow and availability. It checks every nonzero recorded length and its class label. It does not interpret counter values or run any of the archived bytes.

| Intel profile | Rows | Unique padded requests | Nonzero lengths | Unique nonzero spans | Zero lengths | Rejected by Varcha | Recognized but unavailable at zero length |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 6850K | 487,351 | 275,213 | 485,658 | 273,527 | 1,693 | 1,691 | 2 |
| 9750H | 473,737 | 265,055 | 471,924 | 263,250 | 1,813 | 1,810 | 3 |
| 9980XE | 487,542 | 275,403 | 485,721 | 273,590 | 1,821 | 1,818 | 3 |
| Total | 1,448,630 | 815,671 | 1,443,303 | 810,367 | 5,327 | 5,319 | 8 |

Counts include repeated keys, especially WAIT. Unique counts distinguish execution mode within each processor. Nine rows on the 9980XE use compatibility mode and the 32-bit profile. The others use long mode. The preceding hint and LOCK subset overlaps this table.

On 14 December 2026 both passes ran on rustbox (Linux 7.0.0 x86-64, Python 3.14.4, `python -I`), using a wheel built from this tree and installed in a virtual environment. The three archives matched the pinned SHA-256 digests. Every count in both tables was reproduced, as were the 6,490 invalid-labelled and 5,503 unavailable entries below.

On 15 December 2026 both passes ran again on the frozen 0.1 tree, at `5c57eff` (`cb78719` plus a link fix in a shipped evidence page), with that tree's x86-64 wheel from the [Linux package run](EVIDENCE.md#gnulinux-packages-on-rustbox) installed in a new virtual environment. The archives matched their digests, and every count in both tables and below was reproduced. No figure moved with the rounds merged since the first run.

* All 1,443,303 positive lengths matched. This includes 6,490 entries marked invalid in the archive. An additional 5,503 entries with a valid label were unavailable on the selected profile. Neither side's static classification establishes instruction retirement.
* The class comparison normalizes spelling and aliases such as WAIT, condition suffixes, segment and branch names, LOCK and repeat prefixes, and historical x87 names. The dedicated hint comparison above checks the detailed 0F 0D and 0F 18–1F distinctions. F3 0F 09 uses the newer WBNOINVD name where the archive has WBINVD. An archive label of REP on a non-comparison F2 string does not establish a counter effect.
* For zero-length entries the archive provides no decoded instruction. Varcha recognizes 0F 01 C6 as WRMSRNS and 0F 01 C7 as PBNDKB on all three profiles, plus 66 0F AE F8 as PCOMMIT on the 9750H and 9980XE records. All eight results have `available = false`. See the [fixed selectors](../backends/x86/FIXED01.md) and [state operations](../backends/x86/STATE.md).

## Adding evidence

Record a source revision, CPU model and core type, family/model/stepping, microcode when known, virtualization, mode, feature exposure, exact bytes and operand constraints. Separate normal completion from faults. Record affected flags at architectural positions and retain any dependency on input values or prior flags. Keep the architectural undefined mask even if every observation in one sample agrees. Limit refinements to tested forms and provide negative cases on nearby forms and unrelated profiles. Preserve disagreements with provenance. The two-machine comparison and broader generation coverage remain open.
