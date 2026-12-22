# Varcha legacy EVM

The eleven modes 0–10 select Frontier, Homestead, Byzantium, Constantinople, Istanbul, London, Paris, Shanghai, Cancun, Prague and Osaka. Osaka is the default. Options are zero. Each code ID is the original byte. Unknown or fork-disabled opcodes preserve the byte with unavailable status and trap flow. The dedicated INVALID opcode (FE) is an encodable trap. EF 00 is ordinary legacy bytecode.

```rust
use varcha_evm::{Fork, decode, push_value};
let (i, _) = decode(Fork::Osaka.profile(), &[0x62, 0xab], 0, Default::default(), true).unwrap();
assert_eq!((i.bytes.len(), i.advance), (2, 4));
assert_eq!(&push_value(&i).unwrap()[29..], &[0xab, 0, 0]);
```

A non-final short PUSH returns NeedMore. At a known end of code it borrows the available bytes and reports the full logical advance. Encoding reconstructs the complete immediate with right padding. Replay through the facade preserves physical length. The explicit operand may be bytes, an integer or an address. The `asm` feature adds `simple`, `dup`, `swap`, `push`, `push_minimal`, `push_u64`, `push_address` and `push_target`.

Use `push_target` for a fixed width of 1–32 bytes. Use `push_address` with `Statement::Reference` to let layout choose the shortest legal width for the resolved 64-bit address. At address zero this selects PUSH1 00 before Shanghai and PUSH0 from Shanghai onward. A PUSH0 fixup has length zero and its offset is just past the opcode. Layout starts with the smallest width, then resolves labels again after every size change. For example, a forward label following PUSH1 at base 253 has address 255. At base 254 the extra byte of PUSH2 moves the label to 257. [Boundary tests](../../crates/disasm/tests/evm.rs) check both outcomes. `Mapping.len` records the concrete length. `widened` describes branch promotion.

Ordinary constants retain their value and byte width unless the caller selects `push_minimal`. Only a typed address participates in symbol lookup. A decoded payload starts as data. Use the [Python example](../../bindings/python/README.md#assemble-evm-labels-and-values) for a checked control target.

## Compact decoding

Validate the profile once with `CompactDecoder::new`. For indexing, `summary_at` returns an input position, address, physical length, logical PC increment, code, flow and availability. For operand access, `decode` keeps the physical instruction bytes borrowed. `payload` returns the unpadded slice for PUSH1 through PUSH32. PUSH0 has no explicit payload. Call `expand` only when a full editable instruction is needed.

```rust
use varcha_evm::{CompactDecoder, DEFAULT};
let decoder = CompactDecoder::new(DEFAULT).unwrap();
let short = decoder.decode(&[0x62, 0xab], 9, true).unwrap();
assert_eq!(short.payload(), Some(&[0xab][..]));
assert_eq!((short.len(), short.advance()), (2, 4));
assert_eq!(short.summary(7), decoder.summary_at(short.bytes(), 9, 7, true).unwrap());
```

A known but unavailable opcode retains its descriptor. Use `is_available` and `effects` to query behavior on the active fork. See the [differential checks and measurements](../../benchmarks/evm/README.md).

## Declared jump addresses

| Purpose | Rust | C | C++17 | Python |
|---|---|---|---|---|
| Get the direct position dependency | `dependency` | `va_evm_dependency` | `evm::dependency` | `evm_dependency` |
| Mark a complete decoded PUSH | `declare_jump` | `va_evm_declare_jump` | `evm::declare_jump` | `evm_declare_jump` |
| Build a checked target PUSH | `jump_address` | `va_evm_make` with `VA_EVM_JUMP_ADDRESS` | `evm::make` with that kind | `evm_jump_address` |

Use the declaration when the PUSH supplies a JUMP or JUMPI directly. It keeps the original address and physical source span. The target must fit the shared 64-bit address space, including when encoded in a wider PUSH. The default retains the source width, including PUSH0. Set the automatic flag to resize during layout. New instructions select automatic width with zero and a fixed payload with 1–32. Layout emits a big-endian fixup for the declared address even without a label. A label bound to operand zero overrides the old address.

```rust
use varcha::{Block, Mapping, State, Statement, assemble, evm, step};
let p = evm::Fork::Osaka.profile();
let push = step(p, &[0x61, 0, 4], 0, State::default(), true).unwrap().0;
let jump = step(p, &[0x56], 3, State::default(), true).unwrap().0;
let dest = step(p, &[0x5b], 4, State::default(), true).unwrap().0;
let source = [Statement::Instruction(evm::declare_jump(&push, true).unwrap()),
              Statement::Instruction(jump)];
let target = [Statement::Instruction(dest)];
let blocks = [Block { base: 10, statements: &source },
              Block { base: 255, statements: &target }];
let mut map = [Mapping::default(); 3];
let mut bytes = [0; 4];
assemble(&blocks, &mut map, &mut bytes).unwrap();
assert_eq!(bytes, [0x60, 255, 0x56, 0x5b]);
assert_eq!(map[0].source, Some((0, 3)));
```

The PUSH and its jump must be adjacent in one output block. Labels may intervene. If both were decoded their source spans must also be adjacent. Without a label an existing declaration follows an original JUMPDEST in the source map. A newly constructed declaration instead names its final address. The result must name a **typed JUMPDEST** in the layout. An external symbol alone provides no proof. A normal address PUSH is still unrestricted data, even when a caller separately builds a dynamic jump.

Validation follows the [execution-specs boundary rule](https://github.com/ethereum/execution-specs/blob/c6b189512483884d9cf10faef40bd186703a0803/src/ethereum/forks/osaka/vm/runtime.py#L22-L65). With declared jumps present, the caller identifies the lowest address of each disjoint output region as an instruction boundary. Pending PUSH data in raw bytes and alignment fills continues across adjacent blocks in address order, independent of packed output order. A typed instruction hidden in that payload fails before emission, including during a capacity probe. A shortened final PUSH cannot be declared or overlap another source in its implicit zero suffix. Moving it as data materializes the complete immediate.

`dependency` identifies JUMP, JUMPI, PC, CODESIZE, CODECOPY, declared jump addresses and short final pushes. Implicit movement refuses unresolved decoded jumps and the three code-observation operations with `Context`. A freshly assembled dynamic jump is an explicit caller choice. This check covers the immediate producer only. It cannot infer computed targets, prove reachability, detect arbitrary self-inspection or establish runtime equivalence.

Stack counts describe ordinary completion. DUP and SWAP minimum depth comes from the opcode descriptor. The backend provides instruction structure and jump-destination boundary checks. It excludes EOF containers, gas computation, dynamic target analysis, transaction execution and fork validation beyond the named opcode profiles.

Run `cargo test -p varcha --no-default-features --features asm,evm --test evm_control` for the [multi-block checks](../../crates/disasm/tests/evm_control.rs). The installed-package comparison below uses the independent Ops byte assignments and closed-form target addresses. For each fork it checks both JUMP and JUMPI across seven width transitions on both sides, using both new and moved pairs (56 cases), plus all 32 fixed widths and a zero target per jump (66 cases). It also splits a raw prefix from a typed candidate JUMPDEST across blocks at all 528 interior PUSH positions and 32 legitimate boundaries.

Run `cargo test -p varcha-evm --all-features` for the classification grid, 528 short pushes, boundary tests, editing and formatting. Set VARCHA_EVM_FIXTURES to the [Architectura EVM fixtures](https://github.com/valeria-org/architectura/tree/a89a10c2ad9cbc7877f8fcbb0df2f8b7b671590b/architectura/tests/evm/fixtures) and add `-- --include-ignored` for five complete contract sweeps.

With the Python package installed, run `python tools/check_evm.py PATH_TO_EXECUTION_SPECS` from the workspace root. The [profile inventory](../../coverage/evm.csv) pins the eleven Ops listings from [execution-specs at c6b1895](https://github.com/ethereum/execution-specs/tree/c6b189512483884d9cf10faef40bd186703a0803/src/ethereum/forks). The checker verifies each file's Git blob identity before parsing it as text. It compares all 256 opcode values per profile, the name and bytes of each assigned instruction, construction, printing, replay and all 528 shortened PUSH cases per profile through the Python and C interfaces. The source name KECCAK maps to KECCAK256. FE is modeled separately as an explicit trap. A separate [testing descriptor file](https://github.com/ethereum/execution-specs/blob/c6b189512483884d9cf10faef40bd186703a0803/packages/testing/src/execution_testing/vm/opcodes.py) supplies pop, push and minimum stack height. All 1,556 active profile and byte combinations agree, covering 150 distinct bytes including FE. Activation uses the first named profile with that byte. Gas and runtime behavior are outside the comparison.

## Benchmarks

On `rustbox` (22 December 2026, P-core 3 `nice -20`), across `evm-contract` and `evm-osaka-grid`: `varcha-compact` runs in `3.15–3.16` ns/insn (`0.16–0.22×` `evm-disassembler`, `1,390–1,548` MB/s) and `varcha-inst+print` runs in `83.41–96.64` ns/insn (`0.48–0.49×` `evm-disassembler+fmt`, `0.70–0.73×` Capstone 6 `iter`). See [benchmarks/vm/README.md](../../benchmarks/vm/README.md#evm-median-nsinsn). Earlier internal Windows snapshots remain in [benchmarks/evm/README.md](../../benchmarks/evm/README.md).
