# Varcha

A multi-architecture Rust instruction toolkit.

> **Incomplete, work in progress.** Varcha has not been released. Every release gate passes on the development host except packaging (E3), which is deferred by the user's decision of 15 December 2026, because the project is a work in progress and nothing is being released. Since that date one Linux host decides the speed gates, also by the user's decision; Windows remains a supported platform, cross-checked from Linux, and its earlier timings are kept as history. The 0.1 Rust API froze on 15 December 2026, ahead of the release. [STATUS.md](STATUS.md) lists every gate with its status and evidence.

Varcha is available under the [MIT license](LICENSE). Copyright (c) 2026 Valeria Research Institute.

Read [coverage and limitations](STATUS.md) before selecting a backend.

Decode, inspect, format, assemble, and relocate instructions with one library across **10 active backends (`1..=10`)** and **14 workspace crates** (zero dormant backends; see [WIP.md](WIP.md)): [x86](backends/x86/README.md) (AMD64, 32-bit, 16-bit), [Arm](backends/arm/README.md) (A64, A32, T32/Thumb-16/MVE), [MIPS](backends/mips/README.md), [Power](backends/power/README.md), [EVM](backends/evm/README.md), [Lua](backends/lua/README.md) (5.1–5.4, LuaJIT), [CPython](backends/cpython/README.md) (3.11/3.12), [WebAssembly](backends/wasm/README.md), [CIL](backends/cil/README.md), and [RISC-V](backends/riscv/README.md). The engine has no third-party dependencies, build scripts, instruction generators, or required allocator; the Rust [facade](crates/disasm/) is `#![no_std]` with no default targets enabled. See the [backend contract](CONTRACT.md) for implementation rules.

## Performance at a glance

Measured on `rustbox` (Intel Core Ultra 7 265, Linux 7.0, `rustc 1.100.1`, `CARGO_INCREMENTAL=0`, P-core 3 at `nice -20`, `varcha / reference`, lower is faster). All gates **C1–C7 Pass**; see [benchmarks/README.md](benchmarks/README.md) and [PERFORMANCE.md](PERFORMANCE.md) for full tables and trade-offs.

| Backend | Next fastest reference(s) | Decode ratio | Format / extra ratio |
| --- | --- | --- | --- |
| **x86** (16/32/64) | `iced`, `yaxpeax-x86`, Zydis 5.0.0 | `0.725–0.897×` `iced` (`scan_lengths` `0.30–0.716×`) | `format-fast-bytes` `0.403–0.542×`; `encode-inst` `0.827–0.841×` (`0.17–0.29×` Zydis); `relocate-bytes` `0.648–0.772×` |
| **Arm A64** | `fARM64`, LLVM 21, Capstone 6 | `0.48–0.88×` `fARM64` (`r32` max `0.872×`) | `record+print` `0.47–0.86×` `farm+print` (`r32` max `0.822×`, `0.12–0.28×` LLVM, `0.06–0.20×` Capstone 6) |
| **Arm A32 / T32** | `yaxpeax-arm 0.5.0` | `0.345–0.788×` | `compact+print` `0.538–0.885×` / `record+print` `0.420–0.685×` (`0.15–0.53×` LLVM 21, `0.10–0.41×` Capstone 6) |
| **MIPS** | `yaxpeax-mips 0.1.0` | `0.669×` (delay-slot `State` threaded) | `compact+print` `0.540×` / `record+print` `0.512×` (`0.09–0.24×` LLVM 21, `0.07–0.35×` Capstone 6) |
| **Power** | `yaxpeax-power 0.1.0` | `0.619–0.621×` | `compact+print` `0.669–0.670×` / `record+print` `0.683–0.684×` (`0.15–0.17×` LLVM 21, `0.09–0.11×` Capstone 6) |
| **RISC-V** | `riscv-decode 0.2.3`, `raki 1.3.2` | `0.382×` `riscv-decode`, `0.168–0.214×` `raki` | `compact+print` `0.453–0.481×` / `record+print` `0.434–0.464×` `raki` (`0.11–0.12×` LLVM 21, `0.09–0.10×` Capstone 6) |
| **EVM** | `evm-disassembler 0.6.0` | `0.17–0.22×` (`1,529.6–1,664.3` MB/s) | `inst+print` `0.49–0.50×` (`0.72–0.74×` Capstone 6) |
| **WebAssembly** | `wasmparser 0.261.0`, `fWASM 0.1.1`, LLVM 21 | `0.39–0.66×` `wasmparser-read`, `0.26–0.38×` `fWASM` | `compact+print` `0.50–0.65×` `fWASM` (`0.37–0.42×` LLVM 21); `validate` `0.95×` `wasmparser` |
| **CIL** | `cildec 0.1.0`, `fNET 0.1.0` | `0.35–0.43×` `fNET` (incl. `cil-mono`), `0.42–0.49×` `cildec` | `compact+print` `0.72–0.89×` `fNET`; `cil-mono` `inst` `0.84×` / `inst+print` `0.93×`; PE walk `0.67×` `cildec` |
| **Lua / LuaJIT** | `fLUA 0.1.0` | `0.15–0.17×` (`1,589.7–1,871.1` MB/s) | `compact+print` `0.34–0.68×` / `inst+print` `0.33–0.60×`; verified `lua54-chunk` `0.75×` `fLUA-chunk` |
| **CPython** (3.11/3.12) | Live CPython `dis` | Rust `15.51–16.79` ns/insn quiet (`ctypes` `43.97–46.37` ns) | `24.9–26.6×` faster than `dis.get_instructions` via `ctypes` |

Speed comes from two-tier `32–48` B compact views and packed `Inst` records (deferring mnemonics and effects), pre-validated `<= 40` B compact decoders across all 10 targets (`1` B `cil`, `2` B `wasm`, `4` B `evm`, `8` B `lua`, `32` B `power`, `40` B others), `const`-derived dispatch/head tables, register-pair returns with cold outlining and fixed-width short-window copies, direct `64–128` B stack-buffered formatters, and parallel x86 length-scan chains built with `CARGO_INCREMENTAL=0` — see [Why Varcha runs faster](benchmarks/README.md#why-varcha-runs-faster).

## Start with Rust

Add the facade as your single dependency:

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

This prints an APX three-register `add` with suppressed flag writes and a `ret`. Run `cargo run --frozen -p varcha --features all --example tour` for assembly, cross-block movement, formatting, and streaming. Run `cargo doc --frozen --workspace --all-features --no-deps` for API docs and backend guides.

| Features | What they select |
|---|---|
| `x86`, `arm`, `mips`, `power`, `evm`, `lua`, `cpython`, `wasm`, `cil`, `riscv` | Individual target families. `targets` enables all 10 active target families. Profiles select modes, revisions, and byte order. |
| `format` | Backend formatters, UTF-8 sinks, operand-aware tokens, and inline address resolution. |
| `info` | Effect queries (selected effects are also populated in minimal builds). |
| `encode` | Encode one edited or constructed form. |
| `asm`, `relocate` | Encoding and layout (`asm` includes assembly helpers; `relocate` includes block relocation). |
| `all` | All 10 active targets and all operations, still `#![no_std]` with no allocator. |
| `alloc`, `std` | Owned strings and layout results (`std` adds stream listing to an I/O writer). |

### Compact Rust streams

Use `CompactStream` with a target's compact decoder to keep smaller architecture-specific records and expand selected instructions on demand. On 64-bit hosts, [x86](backends/x86/README.md#compact-decoding) views occupy `48` B, [Arm](backends/arm/README.md#compact-decoding) views `40` B (`arm::Inst` `32` B), and the other 8 targets `32` B each (`NativeView` `48` B, `NativeRecord` `56` B). Hold the decoder and input while using borrowed views.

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

`x86::CompactDecoder::decode_inst` returns an owned `48` B `x86::Inst` with every explicit operand, borrowing neither input nor decoder. Edit operands with `set_operand`, expand via `to_instruction`, compute effects on demand via `varcha::x86_effects`, or stream with `visit_records`.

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

Use `NativeDecoder::new(profile)` when the target is chosen at runtime. `visit` dispatches once per chunk and yields a borrowed `NativeView` (`X86`, `Arm`, `Mips`, `Power`, `Cil`, `Evm`, `Lua`, `CPython`, `Wasm`, or `Riscv`). All 10 expose bytes, IP, form ID, modifiers, availability, flow, mnemonic, operands, `snapshot(at)`, and zero-alloc formatting via `CompactRecordView::format_view` / `ViewText` / `NativeView::{format_into, format}` / `NativeViewText`.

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

On failure, `CompactStream::batch` returns `(count, fault)` with only the completed prefix overwritten. See [benchmarks/native/README.md](benchmarks/native/README.md) for sizing and timing.

### Contracts

Use `presets(target)` / `named_profile(target, name)` to select any of the **100 built-in presets** (including [`x86-16-early`](backends/x86/EARLY.md), `x86-knc`, `a64-atomics`, `a64-sve2`, `a64-sme2`, [`apple-m1-llvm`](backends/arm/A64-PROFILES.md#apple-m1-compiler-profile), and `apple-m1-max`), and `profile_options` / `profile_extensions` / `profile_extensions_1` / `profile_extensions_2` to inspect the four independent 64-bit `Profile` words. Validate custom profiles with `check_profile(profile)`. [ABI 10](bindings/README.md) keeps the `40` B profile and exposes **634 functions, 244 records, and 1,799 fields** across all 10 targets.

- `Decoder` validates once; `try_decode` retains its position on failure; `seek` scans from the start ([seek measurements](benchmarks/seek/README.md)); `step` supports partial input with `State` and `NeedMore`.
- `Decoded` supports `replay` (exact original span at original IP), `edit`, and allocator-free `snapshot` ([retention measurements](benchmarks/snapshots/README.md)). Re-decode after editing to refresh flow, effects, names, and field offsets.
- `Instruction::operands` borrows variable payloads. A recognized form can still be unavailable on the selected profile—never infer execution support from structural decoding alone.
- `Assembler` emits blocks, labels, references, raw bytes, and alignment into caller-owned slices with one `Mapping` per statement (including per-statement `Scratch` storage so decoded x86 instructions encode once unless targets shift). Output errors report `Capacity` or `Scratch`; there is no hidden heap fallback.

### Rendering a symbolic address

Use `render` to stream UTF-8 text and semantic spans (with UTF-8 byte offsets and original operand slots even under reversed operand order) into caller storage:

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

Use `render_owned` with `alloc` for owned strings and spans; see [CONTRACT.md#rendering](CONTRACT.md#rendering) for address and alias limits.

### Reading batches

`Decoder::batch` fills instruction slices and `Decoder::summaries` fills compact index slices; `visit` and `visit_summaries` operate allocation-free over input chunks and a mutable `Checkpoint`. Errors leave the cursor at the first unread instruction and report the completed prefix (same rules as `va_scan` and Python `scan`).

### Inspecting a failed read

Call `decoder.diagnose()` (or `varcha::diagnose` on a detached suffix) to inspect the next unread instruction without advancing. Valid reads and final EOF return `None`; evidence is bounded to `15` B (x86), `4` B (A64/MIPS/RISC-V), `8` B (Power/Lua), `28` B (CPython), `32` B (CIL/Wasm), or `33` B (EVM). Never use evidence length as a skip distance; see [CONTRACT.md#stream-and-identity](CONTRACT.md#stream-and-identity) and [bindings/README.md#stream-diagnostics](bindings/README.md#stream-diagnostics).

### Selecting x86 instructions

Enable `x86`, `asm`, and `alloc` (see [tour.rs](crates/disasm/examples/tour.rs) for caller-owned storage and cross-block labels):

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

`x86::select` covers [791 scalar names](backends/x86/SCALAR-SELECT.md), [`x86::select_vector`](backends/x86/VECTOR-SELECT.md) covers 3,614 vector forms, and `x86::from_code` selects by form ID.

### Building typed blocks

`arm::Assembler`, `x86::Assembler`, `MipsAssembler`, `PowerAssembler`, and `BlockAssembler` share label allocation, data, alignment, and placement. Use `with_storage` with caller-owned arrays or `new` / `new_with_label_base` with `alloc`.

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

Use `exact` / `reference` to detach and validate, or `push(Statement::Instruction(i))` / `push(Statement::Reference(i, slot, label))` to keep source provenance for relocation. See [A64 block construction](backends/arm/TYPED.md#building-a-block) and [moving code](#moving-code).

## Processor profiles and diagnostics

- `x86::DEFAULT` preserves recognized illegal `LOCK`, reserved system/segment fields, forbidden legacy `MOVBE`, and mode restrictions for structural inspection and replay; query `x86::diagnostics(&instruction, cpl)` or enable `x86::STRICT_ENCODING` to reject during decoding.
- `x86::processor("intel-i9-13900-p")?` separates decode baseline (`profile(mode)`) from measured flag evidence (`flags_for`); see [PROCESSORS.md](backends/x86/PROCESSORS.md), [VENDOR.md](backends/x86/VENDOR.md), [XOP.md](backends/x86/XOP.md), [SYSTEM.md](backends/x86/SYSTEM.md), [AMX.md](backends/x86/AMX.md), and [x86-profiles.md](coverage/x86-profiles.md).
- On Arm, `named_profile(Target::Arm, "apple-m1-max")` enables Apple system register names and AMX; `arm::atomic::info` reports ordering and constraints.

### Moving code

Use `assemble_with` / `relocate_with` (caller-owned) or `assemble_owned_with` / `relocate_owned_with` (`alloc`). `Options::symbols` binds external labels to absolute addresses; `code.map_offset(&map, block, offset)` translates source boundaries (including 16/32-bit x86 IP wrap) to output offsets.

| Branch policy | Transformations permitted |
|---|---|
| `Exact` | Keep the selected branch form; out-of-range displacements fail. |
| `Widen` (default) | Also widen supported x86 branches. |
| `Direct` | Also expand 16/32/64-bit x86 count/loop branches and selected A64 conditions into direct sequences. |
| `Indirect` | Also permit x86-64 `JMP`, `CALL`, `Jcc`, `JKcc`, and counted transfers via an inline 64-bit pointer (requires readable code and valid indirect targets). |
| `Relax`, `RelaxDirect`, `RelaxIndirect` | Shorten x86 [scalar](backends/x86/BLOCKS.md#scalar-memory), [vector](backends/x86/BLOCKS.md#vector-memory), and [APX](backends/x86/BLOCKS.md#apx-and-rex2) forms first, then apply `Widen`, `Direct`, or `Indirect`. |
| `A64VeneerIp0`, `A64VeneerIp1` | Allow [A64 veneers](backends/arm/VENEERS.md) clobbering `X16` or `X17` on taken paths. |
| `A64BtiIp0`, `A64BtiIp1` | Same A64 veneers, only when a compatible `BTI` lands at the destination in the layout. |

Layout checks source and output spans separately (including 16-bit IP wrap; see [source_wrap.rs](crates/disasm/tests/source_wrap.rs) and [output_wrap.rs](crates/disasm/tests/output_wrap.rs)). On A64, use [`PagePair`](backends/arm/PAGE_PAIRS.md) for adjacent `ADRP` + `ADD`/scaled transfer pairs and keep [memory-copy/set triplets](backends/arm/README.md#a64-memory-copy-and-set) contiguous. Call `visit_layout` after emission to inspect `Part` and `Fixup` records; see [extensions.rs](crates/disasm/tests/extensions.rs).

## Other languages

The [bindings guide](bindings/README.md) documents **C ABI `10`**, C++17 ownership rules, and the CMake package. [Python](bindings/python/README.md) uses `ctypes` over the same native library with no Rust toolchain needed for prebuilt packages.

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

`tools/verify.py` builds offline with an empty Cargo home, checks formatting/rustdoc/clippy, runs all/no-default/isolated-backend tests, verifies feature isolation, and links the freestanding consumer without `std` or `alloc`. Pass `--target aarch64-unknown-none --target x86_64-unknown-none` to link both bare-metal targets (all 10 active instruction families). See [tools/VERIFY.md](tools/VERIFY.md) for `fullcheck.sh`, [cmake/LINUX.md](cmake/LINUX.md) for GNU/Linux SDKs/wheels, [coverage/README.md](coverage/README.md) for ledgers (`python tools/coverage.py --json`), and [benchmarks/README.md](benchmarks/README.md) for current `rustbox` timings.

Optional offline reference checks:

```sh
python tools/references.py --llvm --liblisa path/to/semantics.7z
python tools/package_windows.py --aarchmrs path/to/Instructions.json --haruspex path/to/data
python tools/package_source.py
```

See [backends/x86/FLAGS.md](backends/x86/FLAGS.md) for libLISA, [coverage/x86-profiles.md](coverage/x86-profiles.md) for Haruspex, and `tools/package_source.py` for clean source-archive validation.

AI Disclosure

The project was made using Astra 6.3 and Claude Opus 5.5, however; it is being extensively fuzzed against other decoders to catch any mistakes.
