# Performance requirements for the first public release

Performance, correctness, coverage and maintainability are release requirements. The [backend contract](CONTRACT.md) and [conformance work](STATUS.md) continue in full. An interface cannot stabilize until measurements support the cost of its representation and its ordinary operations.

## Current priorities

Gates **C1–C7** formally govern x86 (AMD64, 32-bit and 16-bit modes) and Arm A64 release performance, and all seven pass on `rustbox`. All 10 targets (`1..=10`) are now active and benchmarked against external disassemblers on `rustbox` — see [benchmarks/README.md](benchmarks/README.md), [benchmarks/isa/README.md](benchmarks/isa/README.md) (Arm A32/T32, MIPS, Power, RISC-V), and [benchmarks/vm/README.md](benchmarks/vm/README.md) (EVM, WebAssembly, CIL, Lua/LuaJIT, CPython).

## Representation and pipeline

Provide architecture-specific compact records behind a unified stream and access API. Aim for 32–48 bytes per x86 record on 64-bit hosts. Keep decoder configuration outside the record. Use packed fields or shared operand storage where measurements justify them. Keep source identity, exact replay, stable form identity, field offsets, diagnostics and PC-relative semantics available. Expose mutable, fully expanded instructions for editing and layout.

Ordinary decoding should establish instruction identity, structural validity, length, availability and the operands needed to interpret it. Defer expanded addresses, effects, implicit register and memory usage, processor observations and printing until requested. A scanner should avoid constructing the expanded instruction. All projections must share the same parsing and validation rules. Preserve recognition of unusual and historical encodings, unsupported processor features, invalid LOCK uses, wide NOPs and all truncation, error and finality policies.

Investigate direct opcode dispatch, explicit tables in source, common operand layouts, compile-time specialization, prefix handling, ModRM/SIB costs, profile validation outside loops, repeated family classification, intermediate copies, branch prediction and code locality. Verify a proposed shortcut against the reference and the current decoder before using it. Keep the non-generated, dependency-free, allocator-free core. Do not generate instruction implementations.

## Measurement and review

Maintain separate implementation, profiling and independent verification work. Compare the same host, build settings and task. Record raw samples and include input, configuration, workload and output checksums, rejection and structural counts, and paired per-workload deltas. Account for work done by each API, including optional metadata and unavoidable formatting. Keep every significant optimization accompanied by before and after results, differential testing, independent reference checks, record, stack and code size, and a short explanation of costs and benefits. Use profiles, compiler output and hardware counters when available. Name missing evidence explicitly.

**Hosts, decided 15 December 2026.** One host decides the release gates' speed figures: rustbox, Linux 7.0 on a performance core of an Intel Core Ultra 7 265, with non-incremental builds. The user decided this on 15 December 2026: benchmarking on the server is enough, and no Windows benchmarks are needed. One host gives each gate one reading, measured on the tree being changed. Until then a gate also had to pass on Windows x64 on an Intel Core i5-9600KF; those Windows figures come from earlier trees and stay in [STATUS.md](STATUS.md) and the benchmark records as history, without deciding a gate. Windows remains a supported platform: the crates and bindings stay portable and are cross-checked for Windows from rustbox.

Measure raw decoding, full records, reuse of output storage, length and opcode scanning, operand access, semantic analysis, formatting, encoding, typed assembly, block layout and relocation, language boundary costs, live memory and stack use separately. Use large compiler-produced code, real mixed workloads, uncommon extensions, multiple processor profiles, malformed and partial inputs. Include workloads outside the optimization and tuning corpus. Measure startup separately from repeated throughput. Reference engines and data stay external to the product.

## Milestones

1. Preserve a hashed pre-redesign regression oracle, pin representative workloads and report stage costs. The historical [release comparison](benchmarks/X86.md) measured 221.65 ns per compiled Rust instruction for full Varcha records and 155.72 ns for scans. Iced recorded 10.87 ns and yaxpeax 13.27 ns. Rerun a matched baseline whenever the compiler, host or workload changes.
2. Fit x86 records in the size budget and deliver a shared specialized scanner. Demonstrate a twofold throughput improvement for ordinary decoding and scans on mixed compiler workloads while reporting all changes for full expansion, rare forms and negative cases.
3. Bring comparable raw x86 decoding within 2× of the faster reference across representative workloads. Measure total work for common consumer patterns, including operand access and analysis. Improve the full API as well as scanning.
4. Pursue sustained throughput at or above both iced and yaxpeax across representative code, approaching or beating the historical 11 ns on the same host and benchmark. Show the distributions and individual exceptions. A win on a single fixture cannot establish general performance.
5. For ARM64, establish equivalent reference workloads and a baseline, halve excess stage costs and aim to meet or exceed the fastest comparable implementation. Evaluate each backend separately before selecting a public representation.

## Per-target design questions

| Backend | Representation to evaluate | Independent comparisons |
| --- | --- | --- |
| x86 | Compact form, register fields, displacement and immediates with lazy metadata | iced, yaxpeax, Zydis, Capstone, XED, LLVM |
| Arm | A64 word with compact form information and lazy operand expansion | LLVM, Capstone, fARM64 |

Each comparison has to state which operations it can measure fairly. Use the existing implementation for behavioral regression and the independent specifications and engines to adjudicate disagreements. No speed result can waive an outstanding correctness or release requirement.
