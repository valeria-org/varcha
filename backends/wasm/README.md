# WebAssembly

Varcha reads individual binary operators and framed expressions, type-checks [Core 1.0](https://www.w3.org/TR/2019/REC-wasm-core-1-20191205/) and [Core 2.0](https://github.com/WebAssembly/spec/tree/fffc6e12fa454e475455a7b58d3b5dc343980c10) instructions in modules and rewrites function bodies. The SIMD assignments are pinned to [WebAssembly Core wg-3.0, commit 9d360199](https://github.com/WebAssembly/spec/tree/9d36019973201a19f9c9ebb0f10828b2fe2374aa). They cover **236 fixed SIMD operators and 20 relaxed SIMD operators**. The Rust backend uses no generated code, is allocation-free and usable without the standard library.

## Profiles

| Profile | Available operations |
| --- | --- |
| `MVP` (mode 1) | 172 [WebAssembly 1.0](https://www.w3.org/TR/2019/REC-wasm-core-1-20191205/) core opcodes |
| `DEFAULT` (mode 2) | 437 operators in total, adding sign extension, typed select, multi-value block types, reference operations, saturating conversions, bulk memory and table operations, and all 236 fixed SIMD operators |
| `DEFAULT.with_options(RELAXED_SIMD)` | 457 operators including all 20 standardized relaxed SIMD operators |
| `DEFAULT.with_options(THREADS)` (preset `wasm-threads`) | 504 operators including 67 atomic instructions, with shared memory declarations |
| `DEFAULT.with_options(TAIL_CALL)` (preset `wasm-tail-call`) | 439 operators including direct and indirect tail calls |
| `DEFAULT.with_options(EXCEPTIONS)` (preset `wasm-exceptions`) | 440 operators including `throw`, `throw_ref` and `try_table`, with tag declarations and exception references |
| `DEFAULT.with_options(FUNCTION_REFERENCES)` (preset `wasm-function-references`) | 441 operators including `call_ref`, `ref.as_non_null`, `br_on_null` and `br_on_non_null` |
| Mode 2 with `FUNCTION_REFERENCES` and `TAIL_CALL` | 444 operators including `return_call_ref` and all direct and indirect tail calls |
| `DEFAULT.with_options(EXTENDED_CONST)` (preset `wasm-extended-const`) | 437 operators, with integer arithmetic and earlier immutable globals permitted in constant expressions |
| `DEFAULT.with_options(FUNCTION_REFERENCES \| GC)` (preset `wasm-gc`) | 473 operators including `ref.eq` and 31 FB-prefixed instructions, with recursive groups and declared subtypes |

Combine mode 2 option bits with `|`. `MEMORY64` (1) permits 64-bit memory and table addresses, `MULTI_MEMORY` (2) permits multiple memories and explicit memory indices, and `RELAXED_SIMD` (4) enables relaxed operators. In mode 2 the binary offset uses unsigned 64-bit LEB encoding even for a 32-bit memory. Padding up to ten bytes is accepted as long as the value fits the selected address width. MVP uses a 32-bit LEB. Raw operators have no declarations. During module validation Varcha resolves each memory and table index against imported and defined objects, checks the address type and rejects an offset over `u32::MAX` for a 32-bit memory even with `MEMORY64` enabled.

`THREADS` (8), `TAIL_CALL` (16), `EXCEPTIONS` (32) and `FUNCTION_REFERENCES` (64) are independent. The last option also enables typed heap references in existing instructions. `EXTENDED_CONST` (128) expands validation of existing instructions. `GC` (256) requires `FUNCTION_REFERENCES` and adds 32 operators. Enabling all nine bits gives 566 operators. Mode 1 accepts no options. Low-level decoding can inspect recognized operators outside the selected feature set. In that case `available` is false. Typed assembly, encoding and checked module expressions reject unavailable operations with `Error::Profile`. For SIMD the 20 reserved slots below subopcode 0x100 and all subopcodes above 0x113 return `Error::Unsupported`. Malformed unsigned LEBs, lanes, shuffles and vector or atomic alignments return `Error::Invalid` during decoding. An incomplete operator returns `NeedMore` on a partial stream and `Truncated` at final input.

## Operator discovery and selection

`operators(profile)` lists all 566 assigned identities in ascending instruction ID order. `operator(profile, code)` looks up one full ID. Filter on `available` to get 172 MVP, 437 default, or **499 Core 3.0** identities with mode 2 mask 503. Mask 511 adds the 67 threads operators. Availability concerns the opcode. A particular memory index, offset or heap type may need more options.

With `asm`, `select(profile, mnemonic, operands, code)` constructs a fresh checked instruction. Use the exact mnemonic. Specify `Some(code)` to pin an identity. The two `select` forms differ in arity. The identical operand shapes of `ref.test` and `ref.cast` require a full ID for nullability, FB14 and FB16 for non-null or FB15 and FB17 for nullable. Missing disambiguation returns `Error::Context`. This API takes structured operands. It does not parse WAT.

```rust
use varcha_core::Operand::{Imm, Index, Signed};
use varcha_wasm::{DEFAULT, operator, select};

let op = operator(DEFAULT, 0x28).unwrap();
assert_eq!(op.max_align, Some(2));
let load = select(DEFAULT, "i32.load", &[Imm(2), Index(0), Imm(12)], None).unwrap();
assert_eq!(load.advance, 3);
let _value = select(DEFAULT, "i32.const", &[Signed(-129)], None).unwrap();
```

Each descriptor gives `arguments` in binary field order. These are explicit operands, separate from the values on the Wasm stack.

| Roles | Rust operands |
|---|---|
| Type, function, global, local, table, memory, element, data, tag, field | `Index`. Field ordinals stay local to their declaring type during remapping. |
| Block | `Signed` for a type index, -64 for empty, or a negative one-byte type. Use `Bytes` for an explicit reference type. |
| Depth, depths, catches | `Depth` for one label or the table default. `Bytes` for encoded non-default depths or catch clauses, omitting the count. |
| Value type, vector, shuffle | `Bytes` for one encoded value type or the 16 vector bytes or shuffle selectors. |
| Integer, float bits | `Signed` integer or `Imm` with exact IEEE bits. |
| Heap, cast flags | `Imm` for an abstract heap byte, `Index` for a concrete heap, and `Imm` for the source and destination nullable bits. |
| Alignment, offset, count, lane | `Imm`. Alignment is a base-two exponent, exactly `max_align` for atomics. `lanes` is the exclusive index limit. |

The selector checks operand shape, immediate ranges, feature gates, alignment and the single result type of typed `select`. Low-level decoding retains structural visibility into oversized scalar alignments and invalid typed-select arities. Use `Module::validate` or `Module::replace_checked` for declaration bounds, stack signatures and enclosing label types.

With `info`, each explicit operand has a read bit. Stack counts describe the immediate value transfer. `unreachable` consumes and produces zero values before trapping. Inline `block` and `loop` types consume no parameters and `if` consumes its condition. Signature-dependent and edge-dependent counts can be unknown. See the [operator comparison](#operator-assembly-comparison) for the scope of independent arity evidence.

## SIMD instructions

The binary prefix 0xfd is followed by an unsigned 32-bit LEB subopcode. Use `simd::operator(sub)` to inspect its mnemonic, immediate shape, typed stack inputs in bottom-to-top order and optional result. Memory addresses have a separate `Value::Address` role. With the `info` feature, effects include stack pop/push counts and the explicit operand read mask.

```rust
use varcha_wasm::{DEFAULT, decode, simd};

let (i, _) = decode(DEFAULT, &[0xfd, 0xae, 1], 0, Default::default(), true).unwrap();
assert_eq!(i.mnemonic, "i32x4.add");
assert_eq!(simd::subopcode(i.code), Some(0xae));
assert_eq!(simd::operator(0xae).unwrap().inputs.len(), 2);
```

With the `asm` feature, construct a validated operator by subopcode. The `instruction` function also accepts generic operands by public ID.

```rust
use varcha_wasm::{DEFAULT, MULTI_MEMORY, encode, simd::{assemble, Immediate}};

let i = assemble(DEFAULT.with_options(MULTI_MEMORY), 0x56, Immediate::Memory {
    align: 2, memory: 2, offset: 130, lane: Some(3),
}).unwrap();
let mut bytes = [0; 7];
assert_eq!(encode(&i, 0, &mut bytes), Ok(7));
assert_eq!(bytes, [0xfd, 0x56, 0x42, 2, 0x82, 1, 3]);
```

- `v128.const` and `i8x16.shuffle` borrow exactly 16 bytes as `Operand::Bytes`. Shuffle selectors must be below 32. Formatting shows constants as an i8x16 byte pattern and shuffle selectors as decimal indices.
- Extract and replace operations use a single `Operand::Imm`. A lane is one raw byte bounded by the shape's lane count.
- Memory operands are `Imm(align)`, `Index(memory)`, `Imm(offset)` and, for lane operations, `Imm(lane)`. Align is a base-two exponent bounded by the number of bytes accessed. Text formatting prints alignment in bytes. Memory remapping changes only the memory index.
- Single-byte IDs equal their opcode. Extended 0xfc IDs use `0xfc00 + sub`. The SIMD helpers `simd::code` and `simd::subopcode` translate fixed IDs `0xfd00 + sub` and relaxed IDs `0xfd0000 + sub`. The relaxed range starts at 0xfd0100 and leaves prefix 0xfe free.

## Atomics and shared memories

The [threads proposal](https://github.com/WebAssembly/threads/blob/cc535ada1aa21cfaa3cabf3ac73b89acef78a0a0/proposals/threads/Overview.md) assigns 0xfe followed by a u32 LEB subopcode. Varcha supports 0 through 3 and 0x10 through 0x4e. Other slots return `Unsupported`. Public IDs are `0xfe00 + sub`. The [atomic descriptors](src/atomic.rs) give the mnemonic, operation kind, exact alignment exponent, bottom-to-top stack input types and optional result. An `Address` input takes the selected memory's i32 or i64 type.

```rust
use varcha_wasm::{DEFAULT, THREADS, atomic::{self, Kind, Width}, encode};

let profile = DEFAULT.with_options(THREADS);
let add = atomic::memory(profile, Kind::Add, Width::I32, 0, 4).unwrap();
let mut bytes = [0; 4];
assert_eq!(encode(&add, 0, &mut bytes), Ok(4));
assert_eq!(bytes, [0xfe, 0x1e, 2, 4]);
assert_eq!(atomic::operator(0x1e).unwrap().align, Some(2));
```

- With `asm`, choose a kind and width as above or use `atomic::assemble(profile, sub, immediate)`. Narrow integer operations take the full integer stack type and access only the low bytes. Read-modify-write operations return the previous value. `memory.atomic.notify` takes an address and i32 count. Both wait forms take an address, an expected value of the specified width and an i64 timeout. All three return i32.
- Memory operands are `Imm(align), Index(memory), Imm(offset)`. Alignment must equal the natural exponent of the access, including for narrow operations. Text shows the byte count, for example `i32.atomic.rmw.add offset=4 align=4`. Static checks allow unaligned offsets. The actual address depends on the stack input. Remapping touches only the memory index. `atomic::fence(profile)` has one literal zero byte on the wire, no operands and no memory requirement.
- Imported and defined shared memories require an explicit maximum. Their limits flags are 3 for memory32 or 7 with `MEMORY64`. Shared tables are unsupported. Atomic accesses validate on ordinary memories too. Waiting on an unshared memory would trap at runtime. Checked edits resolve address width and offset limits from the same declarations as validation.
- The bindings expose `atomic::operator(sub)` through C `va_wasm_atomic`, C++ `wasm_atomic` and Python `wasm_atomic`. A fence has no alignment, represented by 255 in the C record and `None` in Python. Use the general instruction builder with the public ID and operands to assemble in the bindings.

## Tail calls

`return_call` (0x12) takes a function index. `return_call_indirect` (0x13) takes a type index and table index in that order. With `asm`, pass `TailCall::Direct(function)` or `TailCall::Indirect { ty, table }` to `tail_call(profile, target)`. Static flow is `Return`. The raw instruction has no signature, so its stack counts remain unknown. Validation checks the call arguments and requires the callee's results to match the enclosing function's declared results under the active subtyping rules, even inside a nested block. The indirect form consumes a selector matching the address width of a function table. Both calls make the current control frame unreachable. Index remapping distinguishes function, type and table indices.

## Typed function references

Enable `FUNCTION_REFERENCES` to validate [Core 3.0 function references](https://github.com/WebAssembly/spec/blob/9d36019973201a19f9c9ebb0f10828b2fe2374aa/interpreter/valid/valid.ml). `call_ref` (0x14) and `return_call_ref` (0x15, also requires `TAIL_CALL`) name a **type index**. The stack holds the arguments followed by a compatible reference. The reference may be nullable. Calling a null value would trap. Stack counts depend on the signature and remain unknown on the isolated instruction.

`ref.as_non_null` (0xd4) consumes one reference and returns its non-null form. `br_on_null` (0xd5) passes the label tuple to the branch and keeps a non-null reference on fallthrough. `br_on_non_null` (0xd6) passes the non-null value as the last label argument and consumes it on fallthrough. Both branches use a relative label depth. Standalone effects record the tested reference as one pop and leave the path-dependent push count unknown.

```rust
use varcha_wasm::{DEFAULT, FUNCTION_REFERENCES, encode, reference::*};

let p = DEFAULT.with_options(FUNCTION_REFERENCES);
let mut bytes = [0; 6];
let call = assemble(p, Operator::Call(64)).unwrap();
let n = encode(&call, 0, &mut bytes).unwrap();
assert_eq!(&bytes[..n], &[0x14, 64]);
let null = assemble(p, Operator::Null(HeapType::Type(64))).unwrap();
let n = encode(&null, 0, &mut bytes).unwrap();
assert_eq!(&bytes[..n], &[0xd0, 0xc0, 0]);
```

A call encodes the type index as unsigned LEB32. A concrete heap index in `ref.null`, `(ref null T)` or `(ref T)` uses signed LEB33. `ref.null` exposes a concrete type as `Operand::Index` and an abstract heap byte as `Operand::Imm`. For an explicit block result or typed select, use `RefType::parse` to inspect the type and `RefType::operand` to write the borrowed operand into caller storage. `module::remap` translates direct indices. Use `module::remap_with_storage` for changes to embedded type indices or catch tags. It borrows the replacement payloads and reports their combined capacity before writing. Replay retains the original padded bytes.

Validation supports plain function definitions (0x60) with earlier and self references. It compares structurally equivalent definitions across different indices, handles nullable and non-null forms of concrete, `func`, `nofunc`, `extern` and `noextern` heap types, and tracks non-defaultable local initialization. A defined table of non-null references needs an explicit initializer. Adding `EXCEPTIONS` also permits exception references and typed catch arguments. Explicit recursive groups, declared subtypes and GC heap types remain outside this profile.

With typed references enabled, [element segments](https://github.com/WebAssembly/spec/blob/9d36019973201a19f9c9ebb0f10828b2fe2374aa/interpreter/binary/decode.ml) using function indices (flags 0 through 3) have the non-null type `(ref func)`. The abbreviated expression list (flag 4) has type `(ref null func)` even if all entries happen to use `ref.func`. Both active initialization and `table.init` use the declared segment type.

## GC and recursive types

The `wasm-gc` preset selects mode 2 with mask 320. [Core 3.0 binary assignments](https://github.com/WebAssembly/spec/blob/9d36019973201a19f9c9ebb0f10828b2fe2374aa/interpreter/binary/decode.ml) use 0xd3 for `ref.eq`, and 0xfb followed by an unsigned LEB32 subopcode from 0 through 30. Public IDs are 0xd3 and 0xfb00 through 0xfb1e. Use `reference::Operator::Eq` for the first instruction and [gc::operator(sub)](src/gc.rs) to inspect each prefixed instruction. The descriptor exposes its name, immediate shape and stack counts. `struct.new` needs a declaration to determine arity. `array.new_fixed` takes its count from the instruction and reports an unknown pop count above 65,535. Branch push counts depend on the edge.

```rust
use varcha_wasm::{DEFAULT, FUNCTION_REFERENCES, GC, encode,
    gc::{self, Immediate}, reference::{HeapType, RefType}};

let profile = DEFAULT.with_options(FUNCTION_REFERENCES | GC);
let arg = Immediate::Branch {
    depth: 0,
    from: RefType { nullable: true, heap: HeapType::Any },
    to: RefType { nullable: false, heap: HeapType::Type(64) },
};
let i = gc::assemble(profile, 24, arg).unwrap();
assert_eq!(gc::operator(24).unwrap().immediate(i.operands()), Ok(arg));
let mut bytes = [0; 7];
assert_eq!(encode(&i, 0, &mut bytes), Ok(7));
assert_eq!(bytes, [0xfb, 24, 1, 0, 0x6e, 0xc0, 0]);
```

In the following table `Index` and `Depth` carry u32 values. Type, data and element indices, field ordinals, counts and depths use unsigned LEB32 on the wire. A heap operand uses `Index(type)` for a concrete type encoded with non-negative signed LEB33 or `Imm(byte)` for an abstract heap type. The six new abstract heap bytes are `any` 0x6e, `eq` 0x6d, `i31` 0x6c, `struct` 0x6b, `array` 0x6a and `none` 0x71. In value-type positions a single heap byte is nullable shorthand. Explicit references use 0x63 for nullable or 0x64 for non-null followed by the heap encoding.

| FB subopcode, decimal | Operand order |
| --- | --- |
| 0–1, 6–7, 11–14, 16 | `Index(type)` |
| 2–5 | `Index(type), Index(field)` |
| 8 | `Index(type), Imm(count)` |
| 9, 18 | `Index(type), Index(data)` |
| 10, 19 | `Index(type), Index(element)` |
| 17 | `Index(destination type), Index(source type)` |
| 20–23 | One heap. Odd subopcodes test or cast to a nullable reference |
| 24–25 | `Imm(flags), Depth(label), source heap, target heap` |
| 15, 26–30 | No operands |

Cast flags occupy one byte. Bits 0 and 1 mark nullable source and target respectively. All other bits must be zero. The example prints `br_on_cast 0 (ref null any) (ref 64)`. `module::remap` translates the type, data and element spaces independently and leaves field ordinals, counts, flags and relative depths alone. `Module::validate` and `replace_checked` check the target subtype, branch tuple and fallthrough refinement. They also check packed loads, mutable writes, default initialization, array-copy storage types and data or element segment compatibility.

The [type validator](src/module/validate/gc_types.rs) flattens each explicit recursive group (0x4e) into the module type index space. Plain function, struct and array types (0x60, 0x5f, 0x5e) are final. Explicit declarations (0x4f final, 0x50 open) may name one earlier open parent. [Equivalence and matching](https://github.com/WebAssembly/spec/blob/9d36019973201a19f9c9ebb0f10828b2fe2374aa/interpreter/valid/match.ml) use group-relative references within a group and canonical identities for earlier groups. The validator compares the complete group after a hash match. It checks contravariant function parameters, covariant results and immutable fields, invariant mutable fields and struct width. Cyclic field references need no host recursion.

GC constant expressions can nest struct constructors, `array.new`, `array.new_default`, `array.new_fixed`, `ref.i31` and extern conversions. The usual declaration and typing checks apply. Add `EXTENDED_CONST` separately to permit integer arithmetic and reads of earlier immutable global definitions. The validator never evaluates a constructor.

## Extended constant expressions

Use `DEFAULT.with_options(EXTENDED_CONST)` for the non-GC [Core 3.0 initializer rules](https://github.com/WebAssembly/spec/blob/9d36019973201a19f9c9ebb0f10828b2fe2374aa/interpreter/valid/valid.ml). Valid constants can use `i32.add`, `i32.sub`, `i32.mul` and their i64 counterparts. Each operation consumes two matching integers. Exactly one value of the declared type must remain at `end`. The validator checks types and stack height in one pass without evaluating the expression, executing instructions or reserving additional scratch for operands.

An initializer can read an immutable global with `global.get`. Without the option, only imports are visible. With the option, a global can also read earlier definitions. Self references, forward references and reads of mutable globals are invalid. Tables come before defined globals in the module, so their initializers still see only imports. Element and data segments see all definitions. Active offsets must match the selected table or memory's address width, including 64-bit addresses with `MEMORY64`.

```rust
use varcha_wasm::{DEFAULT, EXTENDED_CONST, module::Module};

// A single i32 global initialized with 1 + 2.
let bytes = [0,97,115,109,1,0,0,0,6,9,1,0x7f,0,0x41,1,0x41,2,0x6a,11];
let m = Module::parse(&bytes, DEFAULT.with_options(EXTENDED_CONST)).unwrap();
m.validate(&mut [0; 1]).unwrap();
```

`replace_checked` checks the same rules before writing a body. An initializer error points at the offending operator in the original section. This option introduces no additional wire opcodes or body stack effects.

## Exception handling

The [Core 3.0 binary decoder](https://github.com/WebAssembly/spec/blob/9d36019973201a19f9c9ebb0f10828b2fe2374aa/interpreter/binary/decode.ml) assigns `throw` (0x08), `throw_ref` (0x0a) and `try_table` (0x1f). Both throws transfer control indirectly and make the rest of the frame unreachable. A tag supplies a parameter tuple and must have no results. An isolated `throw` has an unknown pop count. A `throw_ref` consumes one exception reference.

```rust
use varcha_core::Operand;
use varcha_wasm::{DEFAULT, EXCEPTIONS, exception::{self, Catch}, encode};

let profile = DEFAULT.with_options(EXCEPTIONS);
let clauses = [Catch::Tag { tag: 0, depth: 0 }, Catch::All { depth: 0 }];
let mut storage = [0; 5];
let op = exception::try_table(profile, Operand::Signed(-64), &clauses, &mut storage).unwrap();
assert!(exception::catches(&op).unwrap().eq(clauses));
let mut wire = [0; 8];
assert_eq!(encode(&op, 0, &mut wire), Ok(8));
assert_eq!(wire, [31, 64, 2, 0, 0, 0, 2, 0]);
```

The first operand uses a signed block type (`-64` means empty) or an explicit reference type. The second borrows the encoded clauses without the count. Use `exception::catches` to read them in order. Catch depths refer to labels **before** the try frame opens. Depth zero targets the innermost enclosing label. A tagged catch supplies the tag parameters, and either reference-catching variant appends a non-null exception reference. Validation checks label types including loop inputs, exception reference subtyping, nullable abbreviations `exnref` (0x69) and `nullexnref` (0x74), explicit `ref null` and `ref` encodings and definite assignment for non-null locals.

The tag section (13) follows memory and precedes globals. Tag indices include imports. `Module::tag_types()` reads only defined tags. `replace_tags_checked` replaces an existing section and type-checks the proposed module including all uses. Index changes are explicit. Use `module::remap` for direct throws and block types. A changed catch payload requires `module::remap_with_catches` with caller storage for the re-encoded clauses. Both preserve structured depths.

In C use `va_wasm_exception` for caller-owned operator bytes, `va_wasm_catches` for the typed list, and `va_wasm_tag_types` and `va_wasm_replace_tags` for the module. C++ offers `wasm::try_table`, `wasm::throw_tag`, `wasm::throw_ref` and `instruction::wasm_catches`. In Python, `wasm_try_table(-64, [WasmCatch(WasmCatchKind.CATCH, depth=0, tag=0)])`, `wasm_throw(0)` and `wasm_throw_ref()` return independent instruction snapshots. Call `wasm_catches()` on a table. C++ and Python modules expose `tag_types` and `replace_tags_checked`.

## Constructing and editing branches

With `asm`, `from_encoding(profile, wire)` builds one fresh instruction from a complete operator. It borrows any variable operands, sets the encoded length in `advance` and leaves the original span empty. Several fresh instructions can share a placeholder IP during layout. Use `decode` for a source record and exact replay. With `encode`, `checked(&item)` validates effective operands and recomputes metadata while retaining the original span for relocation.

```rust
use varcha_wasm::{MVP, branch_depths, br_table, with_depths};

let mut arms = [0; 3];
let table = br_table(MVP, &[0, 128], 1, &mut arms).unwrap();
assert!(branch_depths(&table).unwrap().eq([0, 128, 1]));
let mut new_arms = [0; 1];
let edited = with_depths(&table, &[1, 0], &mut new_arms).unwrap();
assert_eq!(edited.advance, 4);
```

`branch_depths` checks the label operands and returns an allocation-free iterator. It yields one depth for direct, null and cast branches, all arms followed by the default for `br_table`, or one depth per `try_table` clause. With `relocate`, `with_depths` accepts this order. A table can grow or shrink to a single default. Other branches retain their depth count. Caller storage holds only the newly encoded arms or catch clauses. Insufficient capacity leaves it untouched. The label numbers refer to enclosing frames. Use `module::remap_with_storage` for index changes such as a catch tag or indexed heap type, and `Module::replace_checked` to validate the completed expression in context.

For symbolic labels, supply the active IDs in lexical order, starting with the function label. `label_depths` and `with_labels` resolve the innermost matching ID or return `Error::Unbound`. Even an unnamed frame takes a depth slot, so give each such frame an unused ID. Add a label on entering a block, loop, if or try, retain it at `else` and remove it at `end`. Resolve a `try_table`'s catches before adding its own label. The caller supplies the scope. This is separate from byte-address relocation.

```rust
use varcha_core::Operand::Depth;
use varcha_wasm::{MVP, select, with_labels};

let branch = select(MVP, "br", &[Depth(0)], None).unwrap();
let active = [100, 200, 300]; // function, block, loop
let rewritten = with_labels(&branch, &active, &[200], &mut [0], &mut []).unwrap();
assert_eq!(rewritten.operands(), &[Depth(1)]);
```

`with_labels` takes one scratch `u32` per reference, followed by the same output byte storage as `with_depths`. A rebuilt table or catch list may grow across LEB boundaries. Editing retains the source span for layout. A fresh selection has no original bytes.

## Streams and modules

IP counts bytes. Floats retain their exact bits. Block types use signed 33-bit values. `br_table` borrows the encoded depths followed by a separate default depth. `depths` iterates without allocating. The encoder uses canonical scalar [LEB128 encodings](https://webassembly.github.io/spec/core/binary/values.html), including vector subopcodes and memargs, and preserves borrowed table payloads. Replay a decoded record to retain padding throughout.

Raw operator decoding needs no expression stack. For checked expression framing use `Expression::new(&mut frames)`, `step` and `finish`. A missing terminal `end` gives `Truncated`. A failed transition leaves the previous depth intact. Supply a larger frame slice with `grow` after `Scratch`. Branch depth checks include the implicit function frame.

[Module::parse](src/module.rs) borrows the [core module envelope](https://webassembly.github.io/spec/core/binary/modules.html). It checks section ordering and lengths, code/function counts and local declaration framing. Use `body` with a zero-based defined function ordinal, excluding imports, or `bodies()` to traverse the code section in one pass. Each body exposes the absolute offset of its size field, the original bytes including the size field, and separate local declaration and expression slices.

For structural inspection on either profile, `check_body` checks framing, operator availability and branch depths. A buffer of `expression.len() / 2` frames suffices. With `encode`, `replace_expression` performs the same structural checks on the replacement. With `relocate`, `remap` changes explicit operator indices by space. These operations do not type-check the module.

## Typed validation and checked edits

[Module::validate](src/module/validate.rs) uses the profile supplied to `Module::parse`. With `MVP` it follows the [2019 validation rules](https://www.w3.org/TR/2019/REC-wasm-core-1-20191205/#validation).

- Type signatures, imports, function declarations, global mutability, constant initializers, local groups and all index spaces. Function and global imports precede definitions in their respective spaces.
- One optional table and one optional memory, their limits, active element and data segments, UTF-8 names, distinct export names and the empty start signature. Constant expressions can read immutable imported globals.
- The [typed operand and control stacks](src/module/validate/stack.rs) for all 172 Core 1.0 operators. Checks include natural memory alignment, direct and indirect calls, structured block results and both if arms, branch table agreement, loop labels, returns and stack polymorphism after unreachable transfers.

With `DEFAULT` the same validator also checks the following [Core 2.0 rules](https://github.com/WebAssembly/spec/blob/fffc6e12fa454e475455a7b58d3b5dc343980c10/interpreter/valid/valid.ml).

- Block type indices, parameter tuples, multi-value results, indirect calls through the selected function table and typed select. A loop branch supplies the loop's inputs. A branch to a block or function supplies its results. An omitted else arm requires identical input and result tuples.
- Function and external references, including the declaration requirement on `ref.func` in code. The validator tracks declarations in exports, element segments and constant initializers. It checks all eight element modes, active and passive data segments, data count consistency and the type and index requirements of bulk operations.
- Sign extension, saturating conversions and each fixed SIMD signature. Vector values can appear in function signatures, block types, locals, globals and constant initializers. The validator and `info` stack counts share the [SIMD operator descriptors](src/simd.rs).
- Enabled [Core 3.0 extensions](https://github.com/WebAssembly/spec/blob/9d36019973201a19f9c9ebb0f10828b2fe2374aa/interpreter/valid/valid.ml) add relaxed SIMD, memory64 including table64, and multi-memory. For a copy across address widths, the length operand uses the smaller width. Segment source offsets and lengths in `memory.init` and `table.init` stay i32.

```rust
use varcha_wasm::{MVP, module::Module};

let bytes = b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x03\x02\x01\0\x0a\x04\x01\x02\0\x0b";
let m = Module::parse(bytes, MVP).unwrap();
let mut scratch = [0; 64];
m.validate(&mut scratch).unwrap();
assert_eq!(m.bodies().next().unwrap().expression, &[0x0b]);

// With the encode feature, replace the expression with nop, end.
let mut output = [0; 64];
let n = m.replace_checked(0, &[1, 0x0b], &mut scratch, &mut output).unwrap();
Module::parse(&output[..n], MVP).unwrap().validate(&mut scratch).unwrap();
```

`replace_checked` validates the entire proposed module, including all untouched functions. This permits repairing a type error in a framed original body. Both rewrite methods retain the declaration vector, update the body and code section lengths, and preserve other bodies and custom sections byte for byte. A failing rewrite leaves the output untouched. `Error::Capacity(n)` reports the exact required output length. The caller must update any position-dependent references in opaque custom sections.

`validation_scratch(0)` returns a conservative byte bound for validation. For checked replacement pass the new expression length. Without `FUNCTION_REFERENCES` the validator uses four bytes per type and function, one per global and element segment, and single-byte table and memory slots reserved from bounded declaration and import counts. Export sorting and individual bodies reuse the remaining scratch. Local groups take five bytes each regardless of their repetition counts. Each live value takes one byte. A control frame takes six bytes on MVP and `6 + size_of::<usize>()` on mode 2. Custom and data payload sizes do not affect the bound. Large multi-value signatures can raise conservative estimates, especially for a replacement whose contents are unknown. A smaller initial buffer is fine. Retry with at least `n` bytes after `Error::Scratch(n)`, growing geometrically if needed. The next instruction may require more.

With `FUNCTION_REFERENCES` enabled, a value, table type, global type or element type takes eight bytes and a local declaration group takes twelve. Signature normalization reserves eight times the type section payload size and up to eight additional bytes per declared type for the equivalence table. A non-defaultable local can require an eight-byte assignment record per write. The validator never expands a repeated local group.

Adding `GC` raises normalization storage to sixteen times the type section payload size, plus up to eight bytes per recursive group for the equivalence table and four bytes per flattened type index. Internal normalized record offsets are u32. A larger offset gives `Overflow`. Reference constant expressions share the temporary stack area used by bodies. The bound includes eight bytes per byte of the largest table, global or element section and one control frame for these expressions.

With exceptions enabled, additional storage covers four-byte tag type indices, normalized signatures containing explicit exception reference types, and assignment records for non-null locals. For `replace_tags_checked`, add four scratch bytes per proposed tag to `validation_scratch(0)`.

`Module::parse` returns the common `Error` on framing failures. The validator and checked writer return `Diagnostic` with the error, section ID, optional defined function ordinal and byte offset. The offset identifies the relevant field, entry or operator in the module. If `replacement` is true the offset is relative to the replacement expression or tag section payload. Type mismatches use `Operand`, missing indices use `Range`, and inconsistent control structure or mutability can give `Context`.

Mode 2 combines Core 2.0 typing with the newer memarg padding rule described above. It does not enforce the historical five-byte offset encoding limit. Unsupported features include the legacy exception proposal (`try`, `catch`, `delegate`, `rethrow`), shared-everything threads, component binaries and nonstandard vector extensions. Static validation does not resolve imports against a host, check runtime segment bounds or execute modules. No WAT parser is provided.

## Verification

Run `cargo test -p varcha-wasm --all-features`. Tests exercise every assigned and reserved vector slot, all input split points, edited and typed instructions, profile checks, scalar integer limits, memory profiles, state retries, index remaps and length growth across the 127-byte boundary.

With Node.js 24 on PATH, add `-- --include-ignored` for independent validation. [MVP tests](tests/mvp.rs) compare 17 accepted and 54 rejected modules against `WebAssembly.validate`, including a checked edit. The negative cases avoid post-MVP extensions that a modern engine may accept. The [vector tests](tests/simd.rs) compare **279 accepted and 4,474 rejected** modules. They cover all 256 signatures, every alternative numeric, vector and reference type at each input and result position, absent or extra results, missing memories, 32-bit and 64-bit memory operands, a mixed-width lane load, all 20 reserved slots and 37 invalid alignments, lanes and shuffles. The Rust side runs even without Node. [Extended tests](tests/extended.rs) cover the other typed features, large signatures, scratch retries and failed checked edits.

The [proposal tests](tests/proposal_modules.rs) compare **798 accepted and 3,317 rejected** atomic and shared-memory modules and **7 accepted and 115 rejected** tail-call modules against Node 24.21.0. Cases cover mixed memory widths, shared and unshared declarations, imports, alignment errors, parameter substitutions, result tuples, unreachable code and table64 selectors. [Operator tests](tests/threads.rs) cover all assigned slots, reserved gaps, split inputs, exact fence encoding, remapping and typed construction.

The [exception tests](tests/exceptions.rs) compare **80 accepted and 1,630 rejected** modules against Node 24.21.0. They exercise all four catch forms, tag signatures, nested branch depths, reference types and local initialization. These are validation checks only.

### Operator assembly comparison

Run [check_wasm_operators.py](../../tools/check_wasm_operators.py) with an installed wheel, `wasm-tools` 1.240.0, and the original LF files [wast/src/core/expr.rs](https://raw.githubusercontent.com/bytecodealliance/wasm-tools/v1.240.0/crates/wast/src/core/expr.rs) and [wasmparser/src/lib.rs](https://raw.githubusercontent.com/bytecodealliance/wasm-tools/v1.240.0/crates/wasmparser/src/lib.rs). The script checks their SHA-256 digests and tool version.

```text
python tools/check_wasm_operators.py PATH_TO_WASM_TOOLS PATH_TO_EXPR_RS PATH_TO_LIB_RS
```

The test reads upstream visitor declarations and WAT immediate types, assembles two batches of nested WAT fragments and reads instruction boundaries from the resulting function bodies. It checks all **499 Core 3.0 and 67 threads** identities, including explicit operand order, names, profiles, construction by mnemonic, encoding, decoding, replay and two-block layout. All **194** forms with immediates have a changed second witness. It checks **165** index remappings, **16** symbolic branch or handler examples and **394** disabled forms under MVP. These are syntax samples, so they can refer to undeclared indices. No input is instantiated or executed.

Of the 566 identities, 543 have fixed arities in wasmparser, including 476 Core 3.0 and 67 threads forms. The remaining 23 use custom arities. Tests check only the counts known from immediate operands and the unknown markers on these forms. Display tests compare token consistency and independent mnemonic spellings. The formatted operands are diagnostic text.

The full Core 3.0 suite in [check_containers.py](../../tools/check_containers.py) separately compares fresh selection against 49,822 operators in 8,686 validated function bodies, resolves 993 depth-bearing instructions from active scopes, and validates 1,878 replacements. The C and C++17 example clients each select and encode all 566 identities with role-based examples.

### Scalar and reference inventory

The [installed-wheel comparison](../../tools/check_wasm_scalar.py) reads the [Core 1 decoder](https://github.com/WebAssembly/spec/blob/977f97014c962f7bd1291fcc6d28b41a924882bf/interpreter/binary/decode.ml), [Core 2 decoder](https://github.com/WebAssembly/spec/blob/fffc6e12fa454e475455a7b58d3b5dc343980c10/interpreter/binary/decode.ml) and [WABT 1.0.39 opcode definitions](https://github.com/WebAssembly/wabt/blob/1.0.39/include/wabt/opcode.def). It checks the three Git blob identities after CRLF normalization. It then asks WABT to compile, validate and disassemble a function per assigned operator. Neither the source trees nor WABT are required for normal builds.

| Profile | Non-vector operators | Fixed stack counts | Interior byte splits | Valid modules | Invalid modules |
|---|---:|---:|---:|---:|---:|
| MVP | 172 | 160 | 107 | 173 | 1,048 |
| Mode 2 | 201 | 189 | 145 | 202 | 1,776 |

The two inventories overlap. Mode 2 covers the same MVP instructions plus sign extension, typed select, table access, reference operations and the 18 FC operations. Both include the `else` and `end` delimiters. The comparison checks one canonical operand example per opcode through raw decoding, replay, construction from typed operands and encoding. It also checks all interior splits, 58 unassigned direct slots and FC subopcodes 18–255. The other prefix spaces are separate. Disabled tail calls, exception and typed reference operators including `ref.eq` remain recognizable. Formatting checks cover the mnemonic only.

The stack count comparison covers `nop` and the non-control operators. For types that depend on the surrounding module the witnesses supply concrete globals, locals, tables and 32-bit memory. Node 24.21.0 `WebAssembly.validate` checked each original module, each leading-nop edit and negative cases with missing inputs, wrong operand types, incorrect results and excessive alignment. The tool uses structural replacement for the negative modules and requires checked replacement to reject the same expression at its new location. It never instantiates a module.

Install the wheel and place both specification trees in a reference directory as `spec-977f97014c962f7bd1291fcc6d28b41a924882bf` and `spec-fffc6e12fa454e475455a7b58d3b5dc343980c10`. Put `include/wabt/opcode.def` and the `bin` directory with `wat2wasm`, `wasm-objdump` and `wasm-validate` under `wabt-1.0.39` in that directory. With Node on PATH run `python tools/check_wasm_scalar.py DIRECTORY`. The Windows package check accepts `--wasm-scalar DIRECTORY` independently of the manifest options.

The [function-reference tests](tests/references.rs) compare **526 accepted and 2,650 rejected** modules against Node 24.21.0. They exercise concrete and abstract references, null refinement, local initialization, typed tables, equivalent signatures, bad calls and label depths. No module is instantiated or executed.

The [constant-expression tests](tests/extended_const.rs) compare **45 accepted and 2,565 rejected** modules against Node 24.21.0. They vary integer widths, operator assignments, global visibility and mutability, memory and table address types and all eight element modes. Separate tests check exact failure offsets, unchanged output on invalid edits and a 65,537-value expression with one byte of validator scratch.

### Official binary validation suites

The [optional example](examples/verify_mvp.rs) invokes [WABT 1.0.39](https://github.com/WebAssembly/wabt/releases/tag/1.0.39) with validation disabled for most suites. The function-reference, extended-const, core3-non-gc, gc and core3-full suites use [wasm-tools 1.240.0](https://github.com/bytecodealliance/wasm-tools/releases/tag/v1.240.0) for the current text grammar. Node reads the resulting JSON, and the original script assertions provide the validation expectations. Use test directories from [wg-1.0](https://github.com/WebAssembly/spec/tree/977f97014c962f7bd1291fcc6d28b41a924882bf/test/core), [wg-2.0](https://github.com/WebAssembly/spec/tree/fffc6e12fa454e475455a7b58d3b5dc343980c10/test/core) and [wg-3.0](https://github.com/WebAssembly/spec/tree/9d36019973201a19f9c9ebb0f10828b2fe2374aa/test/core). Choose a new output directory for each run. The final argument selects the suite and defaults to `mvp`.

```sh
cargo run -p varcha-wasm --all-features --example verify_mvp -- path/to/wg-1.0/test/core path/to/wast2json target/core1-check
cargo run -p varcha-wasm --all-features --example verify_mvp -- path/to/wg-2.0/test/core/simd path/to/wast2json target/simd-check simd
cargo run -p varcha-wasm --all-features --example verify_mvp -- path/to/threads/test/core/threads path/to/wast2json target/threads-v1 threads
cargo run -p varcha-wasm --all-features --example verify_mvp -- path/to/wg-3.0/test/core path/to/wast2json target/tail-call-v1 tail-call
cargo run -p varcha-wasm --all-features --example verify_mvp -- path/to/wg-3.0/test/core/exceptions path/to/wast2json target/exceptions-v1 exceptions
cargo run -p varcha-wasm --all-features --example verify_mvp -- path/to/wg-3.0/test/core path/to/wasm-tools target/references-v1 function-references
cargo run -p varcha-wasm --all-features --example verify_mvp -- path/to/wg-3.0/test/core path/to/wasm-tools target/constants-v1 extended-const
cargo run -p varcha-wasm --all-features --example verify_mvp -- path/to/wg-3.0/test/core path/to/wasm-tools target/core3-v1 core3-non-gc
cargo run -p varcha-wasm --all-features --example verify_mvp -- path/to/wg-3.0/test/core path/to/wasm-tools target/gc-v1 gc
cargo run -p varcha-wasm --all-features --example verify_mvp -- path/to/wg-3.0/test/core path/to/wasm-tools target/core3-full-v1 core3-full
cargo run -p varcha-wasm --all-features --example verify_mvp -- path/to/wg-3.0/test/core path/to/wasm-tools target/core3-all-v1 core3-all
```

| Suite | Source under test/core | Scripts | Valid | Invalid | Malformed | Checked edits |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `mvp` | wg-1.0 root | 73 | 877 | 989 | 661 | 644 |
| `core2` | wg-2.0 root | 90 | 1,243 | 1,477 | 719 | 936 |
| `simd` | wg-2.0 simd | 58 | 473 | 669 | 0 | 470 |
| `simd3` | wg-3.0 simd | 59 | 474 | 669 | 0 | 471 |
| `relaxed-simd` | wg-3.0 relaxed-simd | 7 | 8 | 0 | 0 | 8 |
| `memory64` | wg-3.0 memory64 | 25 | 308 | 373 | 1 | 219 |
| `multi-memory` | wg-3.0 multi-memory | 41 | 120 | 2 | 2 | 54 |
| `threads` | [threads cc535ada, atomic.wast](https://github.com/WebAssembly/threads/blob/cc535ada1aa21cfaa3cabf3ac73b89acef78a0a0/test/core/threads/atomic.wast) | 1 | 5 | 93 | 0 | 5 |
| `tail-call` | wg-3.0 return_call.wast and return_call_indirect.wast | 2 | 6 | 27 | 0 | 6 |
| `exceptions` | [wg-3.0 exception scripts, subset](https://github.com/WebAssembly/spec/tree/9d36019973201a19f9c9ebb0f10828b2fe2374aa/test/core/exceptions) | 4 | 8 | 14 | 0 | 6 |
| `function-references` | wg-3.0 root and exceptions | 10 | 48 | 80 | 0 | 32 |
| `extended-const` | wg-3.0 global, data, elem and func_ptrs | 4 | 145 | 93 | 4 | 87 |
| `core3-non-gc` | wg-3.0 root subset | 93 | 1,246 | 1,295 | 707 | 849 |
| `gc` | wg-3.0 gc, exceptions and four root scripts | 25 | 150 | 91 | 1 | 108 |
| `core3-full` | wg-3.0 root, gc and exceptions | 118 | 1,396 | 1,386 | 708 | 957 |
| `core3-all` | wg-3.0 root and all seven subdirectories | 258 | 2,476 | 2,703 | 711 | 1,878 |

The `core3-all` mode uses wasm-tools 1.240.0 on every wg-3.0 core script with no source edits. It adds bulk-memory, memory64, multi-memory, relaxed-simd and simd to `core3-full`, selecting all mode 2 bits except `THREADS` (mask 503). Each non-root script gets a directory prefix to keep similarly named files distinct. All **5,890 binary cases** match the official validation assertions. This count includes the narrower suites. Node 24.21.0 agrees on 5,886. The checker allows four exact modules at V8 implementation limits. These are the table32 case below, minimum and maximum memory64 limits of 2⁴⁸ pages in [memory64.wast lines 8–9](https://github.com/WebAssembly/spec/blob/9d36019973201a19f9c9ebb0f10828b2fe2374aa/test/core/memory64/memory64.wast#L8-L9) and the minimum of 2⁶⁴−1 entries in [table64.wast line 9](https://github.com/WebAssembly/spec/blob/9d36019973201a19f9c9ebb0f10828b2fe2374aa/test/core/memory64/table64.wast#L9). It checks each exception by filename, line, command kind and exact bytes.

The `gc` suite adds the four root scripts omitted by `core3-non-gc` to all 17 [GC scripts](https://github.com/WebAssembly/spec/tree/9d36019973201a19f9c9ebb0f10828b2fe2374aa/test/core/gc) and all four exceptions scripts. The `core3-full` suite covers these 25 scripts and all 93 scripts from `core3-non-gc`. Both enable `GC` on top of mask 242 (combined mask 498). Other subdirectories such as SIMD and memory64 use their own suites. All **3,490** cases match the official validation assertions. Node 24.21.0 agrees on 3,489, including all 242 GC cases. The only divergence is the table minimum described below. The checker uses the typed constructors to rebuild **555** GC instructions from valid function bodies. Their encodings match wasm-tools byte for byte and cover all 32 IDs.

The [GC tests](tests/gc.rs) independently compare **903 accepted and 4,904 rejected** modules against Node 24.21.0, covering packed storage, field mutability, array copy, casts, heap domains, branch refinement and subtyping. Separate tests check truncated recursive declarations, repeated equivalent groups, deep inheritance, initializer expressions, remapping and checked edit diagnostics.

The extended-const suite enables `EXTENDED_CONST`, `FUNCTION_REFERENCES` and `MULTI_MEMORY` (mask 194). The broader core3-non-gc suite adds `TAIL_CALL` and `EXCEPTIONS` (mask 242). It includes the four extended-const scripts. It reads only the root of `test/core` and omits the four complete scripts `ref_null`, `type-canon`, `type-equivalence` and `type-rec` because they include GC heap types, explicit recursive groups or subtyping. These inventories overlap earlier suites.

All 3,248 binary cases of core3-non-gc match the official assertions. The checker also compares these modules with Node 24.21.0. It agrees on 3,247 cases including all 242 extended-const cases. [table.wast line 9](https://github.com/WebAssembly/spec/blob/9d36019973201a19f9c9ebb0f10828b2fe2374aa/test/core/table.wast#L9) declares an initial table of 4,294,967,295 entries. Varcha follows the script and accepts it. Node rejects that module and also rejects a minimum of 10,000,001 in a standalone check, while accepting 10,000,000. The comparison reports this exact module separately and fails on other divergences.

The function-reference suite combines `FUNCTION_REFERENCES`, `TAIL_CALL` and `EXCEPTIONS`. It includes all of `call_ref`, `return_call_ref`, `ref_as_non_null`, `br_on_null`, `br_on_non_null`, `ref_func`, `table`, `local_init`, `select` and `exceptions/try_table`. It reassembles the first five operators wherever they occur in valid bodies and matches all **75** encodings from wasm-tools (24, 29, 7, 7 and 8 respectively).

The threads suite excludes execution-only thread scripts. The exception suite enables both exceptions and tail calls. It includes `throw.wast` and `throw_ref.wast` in full. It uses the prefix of `tag.wast` before link-time typing and of `try_table.wast` before indexed function references. The separate function-reference suite covers the full `try_table.wast` file. The GC suite covers both files in full, including the recursive groups in `tag.wast`.

To repeat the proposal comparisons through an installed wheel, run this command from the workspace. Each option can run separately. The reference parent contains the fNET and fLUA checkouts required by the other container checks.

```sh
python -I tools/check_containers.py path/to/reference-parent --wasm-proposals target --wasm-exceptions target/exceptions-v1 --wasm-function-references target/references-v1 --wasm-extended-const target/constants-v1 --wasm-core3 target/core3-v1
```

`--wasm-proposals` expects a parent directory containing `threads-v1` and `tail-call-v1`. The remaining options above point directly to the directory containing the corresponding JSON files and binaries. For the earlier suites, `--mvp` takes the MVP manifest directory and `--wasm-extensions` takes the parent of `core2-v3`, `simd-v3`, `simd3-v3`, `relaxed-simd-v3`, `memory64-v3` and `multi-memory-v3`. Windows packaging accepts the same manifest options alongside `--containers path/to/reference-parent`.

The SIMD suites overlap. The wg-3.0 run adds a multi-memory script. The memory64 suite also enables multiple memories. Five wg-1.0 scripts need old runtime assertion names normalized. In two memory64 scripts, WABT requires the script directive `module definition` to be written as `module`. These adjustments affect temporary copies only and preserve the module contents and validation assertions. No module is instantiated or executed.

Link and instantiation failures count as valid at the validation stage. Text-only malformed cases and runtime assertions are excluded. With `encode`, the checker also inserts a nop into the first body of every valid module containing code, revalidates the output and checks the untouched bytes.

To compare the descriptors directly to independent listings, supply local copies of the [wg-3.0 binary decoder](https://raw.githubusercontent.com/WebAssembly/spec/9d36019973201a19f9c9ebb0f10828b2fe2374aa/interpreter/binary/decode.ml) and [WABT 1.0.39 opcode definitions](https://raw.githubusercontent.com/WebAssembly/wabt/1.0.39/include/wabt/opcode.def). The example reads those files as text and checks names, slot coverage, immediate categories, stack signatures and memory widths. Neither file is needed to build Varcha.

```sh
cargo run -p varcha-wasm --example verify_simd -- path/to/decode.ml path/to/opcode.def
cargo run -p varcha-wasm --example verify_threads -- path/to/opcode.def
```

The second command checks the 67 atomic names, subopcodes, signatures and access widths against WABT along with the direct and indirect tail-call names and opcode assignments. Both commands also run through `tools/references.py --simd path/to/decode.ml path/to/opcode.def`. The function-reference suite above checks `return_call_ref` separately.

## Benchmarks

On `rustbox` (23 December 2026, P-core 3 `nice -20`), across `wasm-mvp`, `wasm-simd` and `wasm-gc-eh`: `varcha-compact` runs in `6.17–7.13` ns/insn (**0.30–0.48×** `fWASM-decode`, **0.41–0.67×** `wasmparser-read`, `296–720` MB/s), `varcha-record+print` runs in `63.95–95.64` ns/insn, and zero-heap `validate` runs at `8.86` vs `5.68` ns/op (`wasmparser`, `1.56×`). See [benchmarks/vm/README.md](../../benchmarks/vm/README.md#webassembly-median-nsinsn).
