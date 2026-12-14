# Varcha

A handwritten, multi-architecture Rust instruction toolkit. **Development preview.** API and form IDs are provisional. Read [coverage and limitations](STATUS.md) before selecting a backend.

Decode, examine, print, assemble and move instructions with one library. Choose any subset of the nine [backends](backends/). The engine has no third-party dependencies, build scripts, instruction generators or required allocator. The Rust [facade](crates/disasm/) uses `#![no_std]`. It defaults to no enabled targets. Each backend is an independent first-party path crate. See the [backend contract](CONTRACT.md) for implementation rules.

## Start with Rust

From a sibling application, use the facade as the single dependency.

```toml
[dependencies]
varcha = { path = "../varcha/crates/disasm", features = ["x86", "format", "info", "asm", "relocate"] }
```

```rust
use varcha::{Decoder, Display, Syntax, x86};

fn main() -> varcha::Result<()> {
    let code = [0x62, 0xf4, 0xec, 0x14, 1, 0xd8, 0xc3];
    let mut decoder = Decoder::with_ip(x86::DEFAULT, &code, 0x1000)?;
    while let Some(i) = decoder.try_decode()? {
        println!("{:x}  {}", i.ip, Display(&i, Syntax::Intel));
    }
    Ok(())
}
```

This prints an APX three-register ADD with suppressed flag writes and a RET. Run `cargo run --frozen -p varcha --features all --example tour` to exercise assembly, cross-block movement, formatting and streaming. Run `cargo doc --frozen -p varcha --all-features --open` for the Rust API.

| Features | What they select |
|---|---|
| `x86`, `arm`, `mips`, `power`, `evm`, `lua`, `cpython`, `wasm`, `cil` | Add individual target families. `targets` enables all nine. Profiles select modes, revisions and byte order. |
| `format` | Backend formatters, UTF-8 sinks, operand-aware tokens and inline address resolution. |
| `info` | Request effect information. Some backends also populate selected effects in minimal builds. |
| `encode` | Encode one edited or constructed form. |
| `asm`, `relocate` | Enable encoding and layout. The first includes assembly helpers. The second includes block relocation helpers. |
| `all` | All targets and operations, still without `alloc` or `std`. |
| `alloc`, `std` | Optional snapshots, owned strings and layout results. `std` also enables stream listing to an I/O writer. Cargo's `--all-features` includes both. |

### Contracts

Use `presets(target)` to enumerate built-in configurations and `named_profile(target, name)` to select one. `profile_options(target)` returns target-local names and bit values. For example, `named_profile(Target::Arm, "a64-fp16")` selects A64 with half-precision arithmetic. Selecting a mode restricts valid combinations of options. The [binding guide](bindings/README.md) shows how to discover the same settings in other languages. The 95 presets include [`x86-16-early`](backends/x86/EARLY.md), `x86-knc`, `a64-atomics`, `a64-sve2`, `a64-sme`, `a64-sme2`, [`a32-r` and `t32-r`](backends/arm/R_PROFILE.md), `t32-m`, `t32-dsp`, `t32-m-fp`, `t32-m-fp64`, `mips16e2`, `mips16e2-mt`, `cpython311-adaptive`, `cpython312-adaptive`, `cpython312-monitored`, `wasm-threads`, `wasm-exceptions`, `wasm-tail-call`, `wasm-function-references`, `wasm-extended-const`, `wasm-gc` and [eight Mono dialects](backends/cil/README.md).

`profile_extensions(target)`, `profile_extensions_hi(target)` and `profile_extensions_2(target)` enumerate three independent 64-bit masks alongside `options`. For x86, use `DEFAULT.with_extensions(DEFAULT.extensions & !x86::HLE)` to clear only the HLE capability. `Profile::new` starts with all four words clear. The built-in architecture presets select their own defaults. The profile layout changed in [ABI 4](bindings/README.md). Rebuild native clients and reinstall the matching Python wheel when upgrading from ABI 1–3.

- `Decoder` selects a backend once. `try_decode` retains its position on failure. Strict iteration reports a single `Fault` with offset and address. `seek` validates boundaries by decoding from the beginning. Use `step` and pass the previous `State` for partial input. Resupply the unconsumed suffix on `NeedMore`. Targets with terminal conditions such as Wasm expressions have separate framing APIs.
- `Decoded` retains the encoded span, location and pre-instruction state. `replay` copies the untouched span at the original IP. `edit` produces a separate instruction for encoding. Re-decode after editing to refresh flow, effects, names and encoded field offsets. `snapshot` retains a detached copy under `alloc`.
- `Instruction::operands` borrows variable payloads. Register IDs and effect masks are target-specific. IPs count bytes. The EVM program counter may advance farther than the final physical payload. A recognized form can be unavailable on the chosen profile. Never infer execution support from successful structural decoding.
- `Assembler` accepts typed instructions, references, labels, bytes and alignment in caller-owned slots. `assemble` emits all blocks into one output slice and one `Mapping` per statement. Map entries include label locations, source ranges, byte offsets and widening decisions. Use `CodeBlock::decode_in` to move several existing blocks or `relocate_owned` for the allocating convenience function. Branches into the middle of moved instructions fail. Ordinary addresses and PC-relative data keep their absolute values unless explicitly labeled.
- Output buffers report `Capacity` and temporary storage reports `Scratch`. Inspect the returned count before using outputs. A failed layout may use the map as scratch. It validates ranges and capacity before emitting bytes. There is no implicit fallback to a heap or to another disassembler.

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

Use `Decoder::batch` for complete instructions or `Decoder::summaries` for a smaller index of offsets, lengths, form IDs, flow, availability and IP changes. Both fill caller-owned slices. On failure the returned count identifies the successful prefix and the decoder stays at the first unread instruction. The allocation-free functions `visit` and `visit_summaries` accept input chunks, a mutable `Checkpoint` and a callback. On x86 the summary path uses the full parser and availability checks, then skips the register and flag analysis. This also applies to `va_scan` and the C++ and Python scan wrappers. Supply a slice beginning at the checkpoint and keep the unread suffix on `NeedMore`. If the callback returns an error, the current instruction remains unread.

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

`x86::select` builds one instruction from a mnemonic and operand slice. `x86::mnemonics()` enumerates [764 scalar names](backends/x86/SCALAR-SELECT.md). [`x86::select_vector`](backends/x86/VECTOR-SELECT.md) selects among 3,614 vector forms by mnemonic, operand shape, width and encoding controls. The [x86 guide](backends/x86/README.md) describes the available vector builders and flags. Use `x86::from_code` to request a particular form ID. An instruction created without source bytes has no original encoding to replay.

## Processor profiles and diagnostics

Use `profile_options(target)` and `profile_extensions(target)` for named feature masks. Each list applies to its own profile field. For example, `arm::A64.with_extensions(arm::ext::SYSREG128)` enables the [A64 register-pair system transfers](backends/arm/README.md#system-operations).

The default x86 decoder preserves recognized instructions with a forbidden LOCK, reserved system and segment register fields, forbidden legacy MOVBE combinations or known mode restrictions. Use `x86::diagnostics(&instruction, cpl)` to inspect prefix legality, hint status and covered faults. Replay preserves original bytes. The checked encoder refuses unavailable forms. Add `x86::STRICT_ENCODING` to the profile options for rejection during decoding.

The AMD Zen profiles select 16-bit branch operands where the long-mode 66h override applies. [String instructions](backends/x86/README.md#string-instructions) expose the index and count registers, direction, repetition and iteration bounds. For Arm exclusives and ordered transfers, `arm::atomic::info` reports operation, access width, element count, ordering and constraints.

The [vendor guide](backends/x86/VENDOR.md) covers trailing 3DNow! selectors, PadLock and GMI capabilities, and differences between VIA and Zhaoxin implicit operands. The [XOP guide](backends/x86/XOP.md) describes the AMD maps and separate TBM and LWP features. See the [x86 system guide](backends/x86/SYSTEM.md) for descriptor, cache, historical test-register and privilege rules, and the [tile guide](backends/x86/AMX.md) for Intel AMX.

Use `x86::processor("intel-i9-13900-p")?` to select a [named processor](coverage/x86-profiles.md). Its `profile(64)?` selects a decode baseline and its `flags` field selects separate evidence for `x86::flags_for`. Use a [fresh profile](backends/x86/PROCESSORS.md) when changing modes. Matching feature masks can have different observations. For AArch64, `named_profile(Target::Arm, "apple-m1-max")` selects Apple system register names and AMX. The two options can also be enabled independently.

### Moving code

Use `assemble_with` or `relocate_with` for caller-owned output and `assemble_owned_with` or `relocate_owned_with` with the `alloc` feature. `Options::symbols` accepts absolute addresses for external labels. Allocate unique label numbers across builders with `Assembler::with_label_base`. A label must have exactly one definition. The source instruction's IP determines which internal addresses move. Constructed instructions keep numeric addresses unless a reference binds them to a label.

| Branch policy | Transformations permitted |
|---|---|
| `Exact` | Keep the selected branch form. An out-of-range fixed displacement fails. Variable-width operands such as LEBs still use their target encoding rules. |
| `Widen` (default) | Also widen supported x86 and CIL branches, Thumb B and Bcc outside groups and Power VLE short branches. |
| `Direct` | Also expand 16-, 32- and 64-bit x86 count and loop branches, selected A64 and Thumb conditions and non-linking Power conditions into direct branch sequences. |
| `Indirect` | Also permit x86-64 JMP, CALL, Jcc, JKcc and counted transfers through an inline 64-bit pointer. |
| `Relax`, `RelaxDirect`, `RelaxIndirect` | First try the short x86 form and shorter PC-relative MOV and LEA addressing. Then apply the rules of `Widen`, `Direct` or `Indirect` respectively. |
| `A64VeneerIp0`, `A64VeneerIp1` | Permit [A64 veneers](backends/arm/VENEERS.md) using X16 or X17 respectively when direct transfer cannot reach. The caller guarantees a legal indirect destination. |
| `A64BtiIp0`, `A64BtiIp1` | Permit the same A64 veneers only when a compatible BTI instruction is present at the destination in the supplied layout. |

[The x86 layout comparison](backends/x86/BLOCKS.md) shows how the optional shortening pass handles label placement, 16-bit IP wrap and data references. If the selected IP width cannot represent a relocated target, layout reports `Range`.

For [Arm](backends/arm/README.md#operand-and-movement-rules), `ConditionalDirect` inverts the condition to skip an unconditional branch. For [Power](backends/power/README.md), `CountedDirect` preserves the original condition and inserts a skip on fallthrough. Only the final transfer carries the destination label. Both strategies leave general registers and condition flags intact. If the final branch cannot reach, layout reports `Range` unless an A64 veneer policy permits a longer transfer. A veneer overwrites the authorized scratch register on the taken path. Use `a64_veneer_info` to inspect its fields and return address.

Layout checks source and output spans separately. For a 16-bit block, an instruction starting at `0xffff` and spanning three bytes also covers addresses 0 and 1. An implicit jump into either byte fails with `Context`. A second block occupying either byte fails with `Overlap`. The output check uses final instruction sizes after widening and expansion. Mappings retain linear addresses for explicitly lifted blocks. See the [source](crates/disasm/tests/source_wrap.rs) and [output](crates/disasm/tests/output_wrap.rs) tests.

The x86 indirect expansions read memory. Use this policy only with readable code and a destination valid for indirect control flow. A far call returns to a short jump over the pointer, changing the observable return address. No scratch register is needed. An unreachable data operand still fails. Other targets can reject transfers with `Range` or `Context`.

Keep complete Thumb IT, VPT and VPST groups and MIPS branch and delay-slot pairs together inside one block. The encoder checks the original ordering, predicate state and annulment. A label or alignment directive between members fails. Varcha never selects a delay slot automatically. Decoding a new block assumes an independent entry point with no outstanding group state.

Use [`PagePair`](backends/arm/PAGE_PAIRS.md) with `assemble_with_pairs` or `relocate_with_pairs` for an adjacent A64 ADRP and ADD or supported scaled transfer. One label and a signed addend select the destination for both fields. The pair must stay together, and direct control cannot enter its second member.

For [EVM](backends/evm/README.md#declared-jump-addresses), use `evm::declare_jump` only when a PUSH directly supplies the target of an adjacent JUMP or JUMPI. Layout verifies the resolved JUMPDEST, including boundaries across contiguous blocks. Computed jumps need caller analysis. CPython, CIL and Lua layout checks branch destinations against final instruction groups. The check includes every CIL switch target.

Each map entry includes `group_len`, `group_index` and `expansion`. `layout_record_count` counts records after sizing. After a successful write, call `visit_layout` with the original blocks and used prefixes of the map and packed bytes. `Part` records distinguish emitted instructions, raw data, padding and address literals. `Fixup` records identify the actual encoded fields, including switch entries, and any explicit label. Add a signed relative field to `base` modulo `2^address_bits`. Use the backend encoder for `FieldKind::Instruction`, which denotes a scaled or split field. See [the layout tests](crates/disasm/tests/extensions.rs) for complete examples.

## Other languages

The [bindings guide](bindings/README.md) describes the versioned C interface, C++17 ownership rules and the installed CMake package. [Python](bindings/python/README.md) uses ctypes over the same library. The hosted wrapper uses platform runtimes and allocates for aggregate results. No Rust toolchain is needed to consume prebuilt packages.

```python
from varcha import Target, decode

item = decode(Target.EVM, bytes.fromhex("61 ab"))
assert (item.len, item.advance) == (2, 3)
assert item.replay().hex() == "61ab"
assert item.encode().hex() == "61ab00"
```

## Editing VM containers

Use the framing APIs when instructions belong to a larger object. Each API accepts the original bytes and uses target-specific rules for the associated metadata.

| Input | Rust entry point | Python entry point | Edit contract |
|---|---|---|---|
| [CIL or Mono method](backends/cil/README.md) | `cil::method::MethodBody` | `CilMethod.parse` | Inspect tokens, resolve signature-dependent stack heights, check grouped boundaries and remap exception clauses, branches and switches |
| [WebAssembly module](backends/wasm/README.md) | `wasm::module::Module` | `WasmModule.parse` | Replace a body expression and repair lengths with Core 1.0, Core 2.0 and selected extension checks including threads, tail calls and exceptions |
| [Lua 5.1–5.4 chunk](backends/lua/README.md) | `lua::chunk::Chunk` | `LuaChunk.parse` | Splice code in one prototype, preserving closure groups and retargeting surviving branches |
| [LuaJIT v2 dump](backends/lua/README.md#luajit-reference-checks) | `lua::jit::Chunk` | `JitChunk.parse` | Inspect postorder prototypes, constants, captures, loop edges, lines and local scopes. Splice whole words and update debug ranges |
| [CPython code and tables](backends/cpython/README.md) | `cpython` | `PythonCode` | Inspect adaptive caches, deoptimize to baseline and splice complete instruction groups while relocating jumps, handlers and position ranges |

See the [C and C++ API guide](bindings/README.md) and [Python examples](bindings/python/README.md). The installed [container checks](tools/check_containers.py) use the local fNET and fLUA fixtures and optionally the WABT outputs described in the Wasm guide.

## Reproduce the checks

```sh
cargo test --frozen --workspace --all-features
python tools/verify.py
python tools/package_windows.py
```

The first command requires only the Rust toolchain. The second requires Python 3.11+, rustfmt, Clippy and the preinstalled `aarch64-unknown-none` target. It builds offline with an empty Cargo home, checks the package graph, tests both feature configurations, checks each selected backend and links a [freestanding consumer](consumers/freestanding/) without an allocator. It does not execute the bare-metal binary.

The last command targets x64 Windows with MSVC, CMake, Ninja and Python 3.11+. It builds and tests the native SDK and Python wheel from an installed package in a temporary directory. Local outputs go under `dist/`. Comparisons requiring other checkouts have their own [benchmark workspace](benchmarks/comparison/) and optional tests. They are outside the product's lockfile and ordinary build. The [x86 comparison](benchmarks/X86.md) measures Varcha, iced and yaxpeax on shared inputs. The [native API comparison](benchmarks/x86-native/RESULTS.md) measures shared-library calls with Zydis, Capstone and LLVM.

The [profile ledgers](coverage/README.md) identify test scopes, source versions, independently verified dimensions and missing evidence. `python tools/coverage.py --json` prints these as data. For external checks follow the source links in the [Wasm](backends/wasm/README.md), [EVM](backends/evm/README.md) and [CIL](backends/cil/README.md) guides. The following commands take local reference paths and do not download data.

```sh
python tools/references.py --llvm --luac-dir path/to/lua-compilers --luajit-dir path/to/luajit-builds --python312 path/to/python3.12 --simd path/to/decode.ml path/to/opcode.def --liblisa path/to/semantics.7z
python tools/package_windows.py --python-stdlib --containers .. --mvp path/to/core1-check --wasm-extensions path/to/suites --evm-spec path/to/execution-specs --cil-spec path/to/mono612/opcode.def path/to/dotnet9/opcode.def --haruspex path/to/data
python tools/package_source.py
```

The optional [libLISA comparison](backends/x86/FLAGS.md) reads a pinned archive with 7-Zip. The [Haruspex checker](coverage/x86-profiles.md) reads three ZIPs using the Python standard library. Both checks run offline. The optional [CIL signature and stack comparison](tools/cil_reference/README.md) uses the .NET SDK.

The source packager uses Git's non-ignored workspace file list and verifies the archive from a temporary directory with an empty Cargo home. It runs the tour, the Rust parity checks and the Rust examples above, then checks the release C library build. No checkout of an external reference is required for the source archive check.
