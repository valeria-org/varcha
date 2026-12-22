# Varcha

A multi-architecture Rust instruction toolkit.

> **Incomplete, work in progress.** Varcha has not been released. Every release gate passes on the development host except packaging (E3), which is deferred by the user's decision of 15 December 2026, because the project is a work in progress and nothing is being released. Since that date one Linux host decides the speed gates, also by the user's decision; Windows remains a supported platform, cross-checked from Linux, and its earlier timings are kept as history. The 0.1 Rust API froze on 15 December 2026, ahead of the release. [STATUS.md](STATUS.md) lists every gate with its status and evidence.

Varcha is available under the [MIT license](LICENSE). Copyright (c) 2026 Valeria Research Institute.

Read [coverage and limitations](STATUS.md) before selecting a backend.

Decode, examine, print, assemble and move instructions with one library. Choose from 10 active backends across 14 workspace crates: [x86](backends/x86/README.md) (AMD64, 32-bit and 16-bit), [Arm](backends/arm/README.md) (A64, A32 and T32), [MIPS](backends/mips/README.md), [Power](backends/power/README.md), [EVM](backends/evm/README.md), [Lua](backends/lua/README.md), [CPython](backends/cpython/README.md), [WebAssembly](backends/wasm/README.md), [CIL](backends/cil/README.md) and [RISC-V](backends/riscv/README.md). The engine has no third-party dependencies, build scripts, instruction generators or required allocator. The Rust [facade](crates/disasm/) uses `#![no_std]`. It defaults to no enabled targets. Each backend is an independent first-party path crate. See the [backend contract](CONTRACT.md) for implementation rules.

## Start with Rust

From a sibling application, use the facade as the single dependency.

```toml
[dependencies]
varcha = { path = "../varcha/crates/disasm", features = ["x86", "format", "info", "asm", "relocate"] }
```

```rust
use varcha::{Decoder, InstructionText, Syntax, x86};

fn main() -> varcha::Result<()> {
    let code = [0x62, 0xf4, 0xec, 0x14, 1, 0xd8, 0xc3];
    let mut decoder = Decoder::with_ip(x86::DEFAULT, &code, 0x1000)?;
    while let Some(i) = decoder.try_decode()? {
        println!("{:x}  {}", i.ip, InstructionText(&i, Syntax::Intel));
    }
    Ok(())
}
```

This prints an APX three-register ADD with suppressed flag writes and a RET. Run `cargo run --frozen -p varcha --features all --example tour` to exercise assembly, cross-block movement, formatting and streaming. Run `cargo doc --frozen --workspace --all-features --no-deps` for the Rust API and all backend guides.

| Features | What they select |
|---|---|
| `x86`, `arm`, `mips`, `power`, `evm`, `lua`, `cpython`, `wasm`, `cil`, `riscv` | Add individual target families. `targets` enables all 10 active target families. Profiles select modes, revisions and byte order. |
| `format` | Backend formatters, UTF-8 sinks, operand-aware tokens and inline address resolution. |
| `info` | Request effect information. Some backends also populate selected effects in minimal builds. |
| `encode` | Encode one edited or constructed form. |
| `asm`, `relocate` | Enable encoding and layout. The first includes assembly helpers. The second includes block relocation helpers. |
| `all` | All 10 active target families and all operations, still without `alloc` or `std`. |
| `alloc`, `std` | Owned strings and layout results. `std` also enables stream listing to an I/O writer. |

All 10 target IDs (`1..=10`) are active across the 14 workspace crates under `--workspace --all-features`; zero dormant backends remain. See [WIP.md](WIP.md) for historical notes.

### Compact Rust streams

Use `CompactStream` with a target's compact decoder to keep the smaller
architecture-specific record and expand selected instructions on demand.
The stream can alternate views, summaries and detached snapshots. Hold the decoder and input
while using the views. On 64-bit hosts the [x86](backends/x86/README.md#compact-decoding)
view occupies 48 bytes, the [Arm](backends/arm/README.md#compact-decoding)
view occupies 40 bytes (`arm::Inst` is 32 bytes), and the other 8 targets use
32-byte `CompactInstruction` and `Inst` records (`NativeView` <= 48 bytes,
`NativeRecord` <= 56 bytes).
See [benchmarks/README.md](benchmarks/README.md) for current `rustbox` measurements across
all 10 targets (including [x86](benchmarks/inst/README.md#current-standing-on-rustbox),
[Arm A64](benchmarks/arm/c5/README.md#current-standing-on-rustbox),
[A32/T32, MIPS, Power and RISC-V](benchmarks/isa/README.md), and
[EVM, WebAssembly, CIL, Lua and CPython](benchmarks/vm/README.md)).

```rust
use varcha::{CompactStream, x86};

fn main() -> varcha::Result<()> {
    let decoder = x86::CompactDecoder::new(x86::DEFAULT)?;
    let bytes = [0x48, 0x89, 0xd8, 0xc3];
    let mut stream = CompactStream::with_ip(&decoder, &bytes, 0x1000);
    let first = stream.try_decode()?.unwrap();
    let ret = stream.try_summary()?.unwrap();
    assert_eq!(ret.ip, 0x1003);
    assert_eq!(first.mnemonic(), "mov");
    assert_eq!(first.expand().bytes, &bytes[..3]);
    Ok(())
}
```

### Packed x86 records

`x86::CompactDecoder::decode_inst` returns an owned 48-byte `x86::Inst` with every explicit operand. It borrows neither the input nor the decoder, so you can store, copy and edit it. `set_operand` replaces one operand. `to_instruction` produces the general record for encoding and formatting, and `varcha::x86_effects` computes effects on request. `visit_records` streams records with the same cursor and retry rules as `visit_compact`.

```rust
use varcha::{Checkpoint, Operand, visit_records, x86};

fn main() -> varcha::Result<()> {
    let decoder = x86::CompactDecoder::new(x86::DEFAULT)?;
    let code = [0x48, 0x8b, 0x05, 0x10, 0, 0, 0, 0xc3];
    let mut at = Checkpoint { ip: 0x1000, ..Default::default() };
    let mut records = Vec::new();
    visit_records(&decoder, &code, &mut at, true, usize::MAX, |_, r| {
        records.push(r);
        Ok(())
    })?;
    let Operand::Mem(m) = records[0].operand(1) else { unreachable!() };
    assert_eq!(m.target, Some(0x1017));
    assert_eq!(records[1].mnemonic(), "ret");
    Ok(())
}
```

### Selecting the compact decoder at runtime

Use `NativeDecoder::new(profile)` when the target is supplied by the caller.
It checks the selected mode and feature words once. `visit` dispatches on the
target once per input chunk. The callback receives the incoming checkpoint
and a borrowed `NativeView`. Match `NativeView::X86`, `Arm`, `Mips`, `Power`,
`Cil`, `Evm`, `Lua`, `CPython`, `Wasm` or `Riscv` for target-specific fields.
All 10 expose the original bytes, IP, form,
modifiers, availability, flow, mnemonic and operands. `view.snapshot(at)`
detaches the exact bytes with the supplied checkpoint.

```rust
use varcha::{CompactStream, NativeDecoder, Profile, Target, named_profile};

fn first_two(profile: Profile, bytes: &[u8]) -> varcha::Result<usize> {
    let decoder = NativeDecoder::new(profile)?;
    let mut stream = CompactStream::new(&decoder, bytes);
    let mut slots = [None; 2];
    let count = stream.batch(&mut slots).map_err(|(_, f)| f.error)?;
    for item in slots[..count].iter().flatten() {
        println!("{:#x}  {}", item.ip(), item.mnemonic());
    }
    Ok(count)
}

fn main() -> varcha::Result<()> {
    let p = named_profile(Target::X86, "x86-64")?;
    assert_eq!(first_two(p, &[0x90, 0xc3])?, 2);
    Ok(())
}
```

`CompactStream::batch` also accepts a target-specific reader. On success
read only the returned prefix of the buffer. On failure `(count, fault)`
identifies the completed prefix and first unaccepted checkpoint. All
remaining slots retain their previous contents. See the [runtime and typed
measurements](benchmarks/native/README.md) for sizing and timing.

### Contracts

Use `presets(target)` to enumerate built-in configurations and `named_profile(target, name)` to select one. `profile_options(target)` returns target-local names and bit values. For example, `named_profile(Target::Arm, "a64-fp16")` selects A64 with half-precision arithmetic. Selecting a mode restricts valid combinations of options. Use `check_profile(profile)` to validate the mode and all feature words before reading input. The [binding guide](bindings/README.md) shows how to discover the same settings in other languages. There are 100 presets, including [`x86-16-early`](backends/x86/EARLY.md), `x86-knc`, `a64-atomics`, `a64-sve2`, `a64-sme2`, [`apple-m1-llvm`](backends/arm/A64-PROFILES.md#apple-m1-compiler-profile) and `apple-m1-max`.

`profile_extensions(target)`, `profile_extensions_1(target)` and `profile_extensions_2(target)` enumerate three independent 64-bit masks alongside `options`. For x86, use `DEFAULT.with_extensions(DEFAULT.extensions & !x86::HLE)` to clear only the HLE capability. `Profile::new` starts with all four words clear. The built-in architecture presets select their own defaults. [ABI 10](bindings/README.md) keeps the 40-byte profile and exposes all 10 active targets (634 functions, 244 records, 1,799 fields). Rebuild native clients and install a matching wheel when upgrading.

- `Decoder` selects a backend once. `try_decode` retains its position on failure. Strict iteration reports a single `Fault` with offset and address. `seek` checks boundaries by scanning from the beginning. Use `checkpoint_at` for a standalone check and a diagnostic on failure. See the [seek measurements](benchmarks/seek/README.md). Use `step` and pass the previous `State` for partial input. Resupply the unconsumed suffix on `NeedMore`.
- `Decoded` retains the encoded span, location and pre-instruction state. `replay` copies the untouched span at the original IP. `edit` produces a separate instruction for encoding. Re-decode after editing to refresh flow, effects, names and encoded field offsets. `snapshot` detaches the bytes, profile and checkpoint without allocating. Use `try_snapshot` on a `Decoder` or `CompactStream` to retain the next span directly. A `Snapshot` can replay bytes immediately. Its `view` method decodes them again. See the [retention measurements](benchmarks/snapshots/README.md).
- `Instruction::operands` borrows variable payloads. Register IDs and effect masks are target-specific. IPs count bytes. A recognized form can be unavailable on the chosen profile. Never infer execution support from successful structural decoding.
- `Assembler` accepts typed instructions, references, labels, bytes and alignment in caller-owned slots. `assemble` emits all blocks into one output slice and one `Mapping` per statement. Map entries include label locations, source ranges, byte offsets and widening decisions. Use `CodeBlock::decode_in` to move several existing blocks or `relocate_owned` for the allocating convenience function. Branches into the middle of moved instructions fail. Ordinary addresses and PC-relative data keep their absolute values unless explicitly labeled.
- Output buffers report `Capacity` and temporary storage reports `Scratch`. Inspect the returned count before using outputs. A failed layout may use the map as scratch. Each map entry also holds its statement's `Scratch` storage, in which layout keeps the encoding it found while sizing: the output copies it, so a decoded x86 instruction is encoded once unless a later pass changes the distance to its target. Layout validates ranges and capacity before emitting bytes. There is no implicit fallback to a heap or to another disassembler.

### Rendering a symbolic address

Use `render` to stream text and semantic spans to caller storage. Each span uses UTF-8 byte offsets and retains the original operand index even in a dialect with reversed operand order. This example resolves the target of an x86 jump and leaves any integer with the same value alone.

```rust
use varcha::{Buffer, Decoder, render, x86};
use varcha::printing::{Options, Printer, Reference, Role, Symbol};

let mut decoder = Decoder::with_ip(x86::DEFAULT, &[0xeb, 0], 0x1000).unwrap();
let branch = decoder.try_decode().unwrap().unwrap();
let mut storage = [0; 32];
let mut text = Buffer::new(&mut storage);
let mut resolve = |r: Reference| (r.address == 0x1002).then(|| Symbol::new("entry"));
let mut slot = None;
render(&branch, &mut Printer::new(
    &mut text, Options::default(), Some(&mut resolve),
    Some(&mut |part| {
        if part.role == Role::Symbol { slot = part.operand; }
    }),
)).unwrap();
assert_eq!(text.finish().unwrap(), "jmp entry");
assert_eq!(slot, Some(0));
```

Use `render_owned` with `alloc` for an owned string and spans. Set `printing::Options` to choose syntax, integer radix, capitalization or supported alias controls. The original `tokens` helper splits plain text lexically. See the [rendering contract](CONTRACT.md#rendering) for address and alias limits.

### Reading batches

Use `Decoder::batch` for complete instructions or `Decoder::summaries` for a smaller index of offsets, lengths, form IDs, flow, availability and IP changes. Both fill caller-owned slices. On failure the returned count identifies the successful prefix and the decoder stays at the first unread instruction. The allocation-free functions `visit` and `visit_summaries` accept input chunks, a mutable `Checkpoint` and a callback. The compact reader uses specialized paths for common instructions and the general reader for remaining cases. Both paths preserve availability and error checks. This also applies to `va_scan` and the C++ and Python scan wrappers. Supply a slice beginning at the checkpoint and keep the unread suffix on `NeedMore`. If the callback returns an error, the current instruction remains unread.

### Inspecting a failed read

Call `decoder.diagnose()` to inspect the next unread instruction without advancing. A `Diagnostic` includes the failure checkpoint, reason and a borrowed prefix of the unread bytes. For a chunk or compact stream pass its current suffix, checkpoint and finality to `varcha::diagnose`. A valid next read and final EOF return `None`. Evidence is bounded to 15 bytes for x86, 4 for A64/MIPS/RISC-V, 8 for Power/Lua, 28 for CPython, 32 for CIL/Wasm and 33 for EVM. Its length is never a suggested skip. See the [stream contract](CONTRACT.md#stream-and-identity) and [binding examples](bindings/README.md#stream-diagnostics).

### Selecting x86 instructions

Enable `x86` and `asm`. This example uses the additional `alloc` feature. See the [tour](crates/disasm/examples/tour.rs) for equivalent caller-owned storage and a label in another block.

```rust
use varcha::x86::{self, Assembler, Mnemonic, Modifiers, Register as R};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut a = Assembler::new(x86::DEFAULT)?;
    let done = a.label()?;
    let r18 = R::gpr(18, 64)?;
    a.emit(Mnemonic::Add, (r18, R::RAX, R::RBX), Modifiers::NF)?;
    a.jz(done)?;
    a.mov(R::RCX, r18)?;
    a.bind(done)?;
    a.ret()?;
    let result = a.assemble(0x1000)?;
    assert_eq!(&result.bytes[6..8], &[0x74, 4]);
    Ok(())
}
```

`x86::select` builds one instruction from a mnemonic and operand slice. `x86::mnemonics()` enumerates [791 scalar names](backends/x86/SCALAR-SELECT.md). [`x86::select_vector`](backends/x86/VECTOR-SELECT.md) selects among 3,614 vector forms by mnemonic, operand shape, width and encoding controls. The [x86 guide](backends/x86/README.md) describes the available vector builders and flags. Use `x86::from_code` to request a particular form ID. An instruction created without source bytes has no original encoding to replay.

### Building typed blocks

`arm::Assembler`, `x86::Assembler`, `MipsAssembler`, `PowerAssembler` and `BlockAssembler` share label allocation, data, alignment and placement. The typed assemblers accept caller-owned arrays with `with_storage`. With `alloc`, use `new` or `new_with_label_base` for a growing block. A failed operation reports the zero-based statement and leaves it free for a retry.

```rust
use varcha::{Mapping, Options, Statement};
use varcha::arm::{A64, Assembler, Condition, Gpr::X};

let mut statements = [Statement::Data(&[]); 4];
let mut a = Assembler::with_storage(A64, &mut statements).unwrap();
let again = a.label().unwrap();
a.bind(again).unwrap();
a.subs(X(0), X(0), 1).unwrap();
a.b_cond(Condition::Ne, again).unwrap();
a.ret().unwrap();

let mut layout = [Mapping::default(); 4];
let mut bytes = [0; 12];
a.assemble_into(0x1000, &mut layout, &mut bytes, Options::default()).unwrap();
assert_eq!(bytes[4..8], 0x54ff_ffe1u32.to_le_bytes());
```

Use `exact` on either typed builder to detach and validate the current form, or `reference` to associate a destination with a label. Use `push(Statement::Instruction(i))` to borrow the original bytes and preserve source mapping for relocation. `push(Statement::Reference(i, slot, label))` also gives the explicit label precedence over automatic retargeting. The input must remain live through assembly. See [A64 block construction](backends/arm/TYPED.md#building-a-block) and [moving code](#moving-code).

## Processor profiles and diagnostics

Use `profile_options(target)` and `profile_extensions(target)` for named feature masks. Each list applies to its own profile field. For example, `arm::A64.with_extensions(arm::ext::SYSREG128)` enables the [A64 register-pair system transfers](backends/arm/README.md#system-operations).

The default x86 decoder preserves recognized instructions with a forbidden LOCK, reserved system and segment register fields, forbidden legacy MOVBE combinations or known mode restrictions. Use `x86::diagnostics(&instruction, cpl)` to inspect prefix legality, hint status and covered faults. Replay preserves original bytes. The checked encoder refuses unavailable forms. Add `x86::STRICT_ENCODING` to the profile options for rejection during decoding.

The AMD Zen profiles select 16-bit branch operands where the long-mode 66h override applies. [String instructions](backends/x86/README.md#string-instructions) expose the index and count registers, direction, repetition and iteration bounds. For Arm exclusives and ordered transfers, `arm::atomic::info` reports operation, access width, element count, ordering and constraints.

The [vendor guide](backends/x86/VENDOR.md) covers trailing 3DNow! selectors, PadLock and GMI capabilities, and differences between VIA and Zhaoxin implicit operands. The [XOP guide](backends/x86/XOP.md) describes the AMD maps and separate TBM and LWP features. See the [x86 system guide](backends/x86/SYSTEM.md) for descriptor, cache, historical test-register and privilege rules, and the [tile guide](backends/x86/AMX.md) for Intel AMX.

Use `x86::processor("intel-i9-13900-p")?` to select a [named processor](coverage/x86-profiles.md). Its `profile(64)?` selects a decode baseline and its `flags` field selects separate evidence for `x86::flags_for`. Use a [fresh profile](backends/x86/PROCESSORS.md) when changing modes. Matching feature masks can have different observations. For AArch64, `named_profile(Target::Arm, "apple-m1-max")` selects Apple system register names and AMX. The two options can also be enabled independently.

### Moving code

Use `assemble_with` or `relocate_with` for caller-owned output and `assemble_owned_with` or `relocate_owned_with` with the `alloc` feature. `Options::symbols` accepts absolute addresses for external labels. Allocate unique label numbers across builders with `Assembler::with_label_base`. A label must have exactly one definition. The source instruction's IP determines which internal addresses move. Constructed instructions keep numeric addresses unless a reference binds them to a label.

For an existing nonempty stream, `code.map_offset(&map, block, offset)` translates an instruction boundary or the exclusive end into a byte offset in that output block. Pass the initialized map prefix. The source addresses follow the profile even across 16-bit and 32-bit x86 IP wrap. The free `map_offset` function takes linear addresses.

| Branch policy | Transformations permitted |
|---|---|
| `Exact` | Keep the selected branch form. An out-of-range fixed displacement fails. |
| `Widen` (default) | Also widen supported x86 branches. |
| `Direct` | Also expand 16-, 32- and 64-bit x86 count and loop branches and selected A64 conditions into direct branch sequences. |
| `Indirect` | Also permit x86-64 JMP, CALL, Jcc, JKcc and counted transfers through an inline 64-bit pointer. |
| `Relax`, `RelaxDirect`, `RelaxIndirect` | First try the short x86 form and shorter PC-relative addressing on [scalar](backends/x86/BLOCKS.md#scalar-memory), [vector](backends/x86/BLOCKS.md#vector-memory) and [APX](backends/x86/BLOCKS.md#apx-and-rex2) instructions. Then apply the rules of `Widen`, `Direct` or `Indirect` respectively. |
| `A64VeneerIp0`, `A64VeneerIp1` | Permit [A64 veneers](backends/arm/VENEERS.md) using X16 or X17 respectively when direct transfer cannot reach. The caller guarantees a legal indirect destination. |
| `A64BtiIp0`, `A64BtiIp1` | Permit the same A64 veneers only when a compatible BTI instruction is present at the destination in the supplied layout. |

[The x86 layout comparison](backends/x86/BLOCKS.md) shows how the optional shortening pass handles label placement, 16-bit IP wrap and data references. If the selected IP width cannot represent a relocated target, layout reports `Range`.

For [A64](backends/arm/README.md#operand-and-movement-rules), `ConditionalDirect` inverts the condition to skip an unconditional branch. Only the final transfer carries the destination label. This leaves general registers and condition flags intact. If the final branch cannot reach, layout reports `Range` unless an A64 veneer policy permits a longer transfer. A veneer overwrites the authorized scratch register on the taken path. Use `a64_veneer_info` to inspect its fields and return address.

Layout checks source and output spans separately. For a 16-bit block, an instruction starting at `0xffff` and spanning three bytes also covers addresses 0 and 1. An implicit jump into either byte fails with `Context`. A second block occupying either byte fails with `Overlap`. The output check uses final instruction sizes after widening and expansion. Mappings retain linear addresses for explicitly lifted blocks. See the [source](crates/disasm/tests/source_wrap.rs) and [output](crates/disasm/tests/output_wrap.rs) tests.

The x86 indirect expansions read memory. Use this policy only with readable code and a destination valid for indirect control flow. A far call returns to a short jump over the pointer, changing the observable return address. No scratch register is needed. An unreachable data operand still fails. Other targets can reject transfers with `Range` or `Context`.

Use [`PagePair`](backends/arm/PAGE_PAIRS.md) with `assemble_with_pairs` or `relocate_with_pairs` for an adjacent A64 ADRP and ADD or supported scaled transfer. One label and a signed addend select the destination for both fields. The pair must stay together, and direct control cannot enter its second member.

A64 [memory-copy and set sequences](backends/arm/README.md#a64-memory-copy-and-set) move as complete three-instruction groups within one block. Layout rejects direct transfers to the main stage or epilogue, including targets resolved through symbols or changed by branch growth. Reference the prologue to enter the group.

Each map entry includes `group_len`, `group_index` and `expansion`. `layout_record_count` counts records after sizing. After a successful write, call `visit_layout` with the original blocks and used prefixes of the map and packed bytes. `Part` records distinguish emitted instructions, raw data, padding and address literals. `Fixup` records identify the actual encoded fields and any explicit label. Add a signed relative field to `base` modulo `2^address_bits`. Use the backend encoder for `FieldKind::Instruction`, which denotes a scaled or split field. See [the layout tests](crates/disasm/tests/extensions.rs) for complete examples.

## Other languages

The [bindings guide](bindings/README.md) describes the versioned C interface, C++17 ownership rules and the installed CMake package. [Python](bindings/python/README.md) uses ctypes over the same library. The hosted wrapper uses platform runtimes and allocates for aggregate results. No Rust toolchain is needed to consume prebuilt packages.

```python
from varcha import Target, decode

item = decode(Target.ARM, bytes.fromhex("1f 20 03 d5"))
assert item.mnemonic == "nop"
assert item.replay().hex() == "1f2003d5"
assert item.encode() == item.replay()
```

## Reproduce the checks

```sh
cargo test --frozen --features varcha/all,varcha/std
python tools/verify.py
python tools/package_windows.py
```

The first command requires only the Rust toolchain. The second requires Python 3.11+, rustfmt, Clippy and the preinstalled `aarch64-unknown-none` target. It builds offline with an empty Cargo home, checks the package graph, tests both feature configurations, checks each selected backend and links a [freestanding consumer](consumers/freestanding/) without an allocator. It does not execute the bare-metal binary. To check both host architectures with both Rust targets installed, run `python tools/verify.py --target aarch64-unknown-none --target x86_64-unknown-none`. Each freestanding build includes all 10 active instruction families. The check rejects `std`, `alloc` and additional dependencies in the linked consumer's Cargo graph.

For GNU/Linux x86-64 and AArch64, see the [Linux SDK and wheel guide](cmake/LINUX.md) for native builds, cross builds and clean-consumer checks.

The last command targets x64 Windows with MSVC, CMake, Ninja and Python 3.11+. It builds and tests the native SDK and Python wheel from an installed package in a temporary directory. Local outputs go under `dist/`. Comparisons requiring other checkouts have their own [benchmark workspace](benchmarks/comparison/) and optional tests. They are outside the product's lockfile and ordinary build. [benchmarks/README.md](benchmarks/README.md) summarizes current `rustbox` timings for all 10 active targets: [x86](benchmarks/inst/README.md#current-standing-on-rustbox) ([C4](benchmarks/c4/README.md#current-standing-on-rustbox), [Zydis/C6](benchmarks/zydis/README.md#current-standing-on-rustbox-gates-c4-and-c6)), [Arm A64](benchmarks/arm/c5/README.md#current-standing-on-rustbox), [A32/T32, MIPS, Power and RISC-V](benchmarks/isa/README.md), and [EVM, WebAssembly, CIL, Lua and CPython](benchmarks/vm/README.md). Earlier Windows snapshots remain under [x86](benchmarks/X86.md), [x86-native](benchmarks/x86-native/RESULTS.md) and [arm/native](benchmarks/arm/native/README.md).

The [profile ledgers](coverage/README.md) identify test scopes, source versions, independently verified dimensions and missing evidence. `python tools/coverage.py --json` prints these as data. The following commands take local reference paths and do not download data.

```sh
python tools/references.py --llvm --liblisa path/to/semantics.7z
python tools/package_windows.py --aarchmrs path/to/Instructions.json --haruspex path/to/data
python tools/package_source.py
```

The optional [libLISA comparison](backends/x86/FLAGS.md) reads a pinned archive with 7-Zip. The [Haruspex checker](coverage/x86-profiles.md) reads three ZIPs using the Python standard library. Both checks run offline.

The source packager selects active files from Git’s non-ignored workspace file list. It extracts the ZIP into a temporary directory and uses an empty Cargo home. It checks every workspace target with all features, validates the coverage evidence paths, runs the scope tests, tour, Rust parity checks and examples above, and builds the release C library. No checkout of an external reference is required for the source archive check.

AI Disclosure

The project was made using Astra 6.3 and Claude Opus 5.5, however; it is being extensively fuzzed against other decoders to catch any mistakes.
