# Varcha CPython wordcode

Pass the byte string from a code object's `co_code` attribute and choose the matching baseline release with zero options. For a runtime snapshot select the corresponding adaptive profile below. IDs are physical opcode numbers scoped to the release. For example, 173 is a backward conditional jump in 3.11 and a unary intrinsic call in 3.12.

| Rust profile | Mode | Pinned baseline | Named physical slots | Logical forms |
|---|---:|---|---:|---:|
| `PY311` or `DEFAULT` | 311 | [3.11.9](https://github.com/python/cpython/blob/v3.11.9/Lib/opcode.py) | 110 | 108 |
| `PY312` | 312 | [3.12.10](https://github.com/python/cpython/blob/v3.12.10/Lib/opcode.py) | 111 | 108 |

During multi-block layout a direct jump into a typed record must hit the first word, including its first EXTENDED_ARG when present. Layout checks the final spans after resizing, so a newly placed prefix or inline CACHE cannot silently absorb a previously external target. Raw data and addresses outside the supplied instructions remain the caller's responsibility. The [layout tests](../../crates/disasm/tests/vm_bounds.rs) cover both baseline releases.

`word_for` classifies a physical two-byte unit. Logical decode groups up to three EXTENDED_ARG prefixes, the opcode and all required zero CACHE words. Neither CACHE nor EXTENDED_ARG is a standalone logical instruction. The 3.12 physical map names RESERVED (17) for diagnostics. Logical decode rejects it and recognizes the interpreter's internal INTERPRETER_EXIT as a return. Monitoring instructions 237–254, adaptive specializations and compiler-only pseudo-opcodes are outside this baseline.

```rust
use varcha_cpython::{DEFAULT, decode};
let (i, _) = decode(DEFAULT, &[144, 1, 124, 0], 0, Default::default(), true).unwrap();
assert_eq!((i.mnemonic, i.opcode_offset, i.advance), ("LOAD_FAST", 2, 4));
```

Use `name_for`, `word_for`, `cache_words_for`, `stack_io_for` and `assemble_for` with a profile. Their shorter names retain the original 3.11 behavior.

## Adaptive snapshots

The `ADAPTIVE` option (bit 0) accepts a copy of CPython's private `_co_code_adaptive` stream. Select the matching interpreter explicitly. The same byte value can refer to unrelated operations across releases.

| Rust profile | Named preset | Additional specialized slots | Total named slots | Logical forms |
|---|---|---:|---:|---:|
| `PY311_ADAPTIVE` | `cpython311-adaptive` | 71 | 181 | 178 |
| `PY312_ADAPTIVE` | `cpython312-adaptive` | 64 | 175 | 172 |

The physical opcode and mnemonic survive decoding. `baseline_opcode` supplies the family used for operand types, packed flags, control flow, cache width and compiler stack transport. In 3.11, EXTENDED_ARG_QUICK and ordinary prefixes can mix. JUMP_BACKWARD_QUICK uses the normal backward displacement. The 3.12 FOR_ITER specializations and SEND_GEN measure their forward displacement from the end of one cache word.

Like [3.11 dis](https://github.com/python/cpython/blob/v3.11.9/Lib/dis.py#L558) and [3.12 dis](https://github.com/python/cpython/blob/v3.12.10/Lib/dis.py#L585), Varcha retains both logical steps of [a fused pair](https://github.com/python/cpython/blob/v3.12.10/Python/bytecodes.c#L201). LOAD_FAST__LOAD_FAST contributes the first load. The next code unit remains independently addressable and contributes the second load. Effects describe the logical baseline steps, including PRECALL and CALL in 3.11. Dispatch fusion, guards, runtime fast paths and cache hit behavior lie outside this model. Decoding a single word does not establish that its interpreter specialization preconditions hold.

Inline cache contents can resemble arbitrary opcodes and may include raw process pointers. Only call `word_for` at known opcode or prefix positions. `cache_layout(profile, opcode)` reports CPython's field names in disassembly order and their widths in two-byte units. The first field starts at `i.opcode_offset + 2` inside `i.bytes`. The decoder borrows these bytes without interpreting pointers, numeric byte order or runtime object identity. Unknown slots return `Error::Unsupported`. The ordinary adaptive profiles also reject monitoring slots 237–254.

### Replay and editing

Retain `i.bytes` to replay the original snapshot exactly. Adaptive records are read-only. Direct encoding, movement and typed assembly return `Error::Context`, even for ordinary opcodes in an adaptive stream. Call `deoptimize(&i)` before changing operands. It checks the original opcode, extent, opcode offset, modifiers and operands against the bytes and returns an owned baseline record with empty replay bytes. Re-encoding that record clears the caches.

`deoptimize_stream` converts every instruction, including prefixed ones, and clears all cache words. It preserves byte offsets, ignored argument bytes and jump distances, following CPython's [3.11](https://github.com/python/cpython/blob/v3.11.9/Objects/codeobject.c#L1376) and [3.12](https://github.com/python/cpython/blob/v3.12.10/Objects/codeobject.c#L1435) conversion rules for unmonitored code. Both conversion APIs require an adaptive profile. The stream function checks framing and arithmetic before any output and permits destinations outside the supplied slice. Use `metadata::validate_code_object` for full jump and table boundary checks. No table remapping is needed until lengths or positions change.

```rust
use varcha_cpython::{PY311_ADAPTIVE, deoptimize_stream};
// LOAD_FAST__LOAD_FAST, LOAD_FAST, BINARY_OP_ADD_INT with a live cache, RETURN_VALUE
let raw = [46, 0, 124, 1, 5, 0, 0xde, 0xad, 83, 0];
let mut baseline = [0; 10];
deoptimize_stream(PY311_ADAPTIVE, &raw, 0, &mut baseline).unwrap();
assert_eq!(baseline, [124, 0, 124, 1, 122, 0, 0, 0, 83, 0]);
```

In C, use `va_python_opcode_info`, `va_python_deoptimize` or `va_python_deoptimize_stream`. Both conversions return bytes for the same mode with options cleared. The C++ and Python helpers `python_opcode`, `python_deoptimize` and `python_deoptimize_stream` expose the same operations. The single-instruction helper in those languages decodes the baseline bytes into an editable snapshot. Python's `PythonCode.from_code(code, adaptive=True).deoptimize()` and C++ `python_code::deoptimize` validate both metadata tables and preserve them in the result. Calling `remap` on an adaptive snapshot returns a context error.

## Monitored snapshots on CPython 3.12.10

Select `PY312_MONITORED` or `cpython312-monitored` to inspect [sys.monitoring](https://docs.python.org/3.12/library/sys.monitoring.html) snapshots. Mode 312 requires both `ADAPTIVE` and `MONITORING` (options 3). Other releases reject the monitoring bit. This profile names 193 physical slots, including 188 directly decodable logical forms, three structural words and two wrappers.

* Opcodes 237–252 have [fixed families and event types](https://github.com/python/cpython/blob/v3.12.10/Python/instrumentation.c#L31-L82). The decoded name and replay bytes retain the instrumentation. The baseline family determines operands, cache size, jumps, flow and compiler stack transport. For example, `[248, 1, 254, 253]` at address zero decodes as `INSTRUMENTED_FOR_ITER 0x6`. The last word is its cache. Deoptimization yields `[93, 1, 0, 0]`.
* Opcode 253 (`INSTRUMENTED_INSTRUCTION`) and 254 (`INSTRUMENTED_LINE`) hide the operation. [CPython consults per-code-object tables](https://github.com/python/cpython/blob/v3.12.10/Python/instrumentation.c#L541-L558) to recover it. These wrappers can even cover an EXTENDED_ARG. `word_for` still reports the physical name and argument. `baseline_opcode`, `stack_io_for` and `cache_layout` return `None`. The legacy `cache_words_for` fallback of zero gives no width information here. Logical decode and deoptimization return `Error::Context` at an unresolved wrapper.
* `monitoring_event(profile, code, argument_byte)` returns the visible event bit at a physical opcode or prefix. RESUME with a zero argument selects PY_START and other RESUME arguments select PY_RESUME. A LINE wrapper can conceal another event. Hidden events, dispatch behavior, callback delivery, tool IDs and cache contents remain unknown.

To recover hidden operations use the same code object's [deoptimized co_code](https://github.com/python/cpython/blob/v3.12.10/Objects/codeobject.c#L1514-L1543). `resolve_monitoring` checks matching lengths, complete baseline groups, arguments and all visible families before writing. It replaces only wrapper opcodes, preserving every other byte and offset. The caller must provide matching context. A different object with compatible visible fields can pass these checks. Keep the original snapshot to replay wrappers and inspect events. Validate the resolved snapshot and deoptimize before any edits.

```rust
use varcha_cpython::{PY312_MONITORED, resolve_monitoring, deoptimize_stream};
let raw = [254, 1, 253, 0, 242, 0];
let plain = [144, 1, 100, 0, 83, 0];
let mut view = [0; 6];
resolve_monitoring(PY312_MONITORED, &raw, &plain, 0, &mut view).unwrap();
assert_eq!(view, [144, 1, 100, 0, 242, 0]);
let mut output = [0; 6];
deoptimize_stream(PY312_MONITORED, &view, 0, &mut output).unwrap();
assert_eq!(output, plain);
```

In C use `va_python_monitoring_event` and `va_python_resolve_monitoring`. C++ and Python omit the `va_` prefix. For wrappers the C and C++ opcode records have `baseline == UINT32_MAX`, `cache_words == SIZE_MAX`, no fields and an empty baseline name. Python returns `None` for the hidden values. In C++ pass matching baseline bytes to `python_code::resolve_monitoring`. On CPython 3.12, `snapshot = PythonCode.from_code(code, monitored=True)` captures both byte strings. Its `read()` and `deoptimize()` methods use the saved context. Iterate `Decoder(snapshot.profile, snapshot.resolve_monitoring().code)` for grouped instructions, using the original `snapshot.code` at the same offsets for event queries.

## Targets and edited operands

Offsets, labels and targets use byte addresses. A [3.12 jump](https://docs.python.org/3.12/library/dis.html) counts two-byte units from the end of its caches. For example, `[93, 1, 0, 0]` at address zero is FOR_ITER with target 6. SEND also has a cache word. For either release, bind a label to operand zero of a jump. Modifier bits 0–1 prescribe the minimum EXTENDED_ARG count. Encoding recalculates the origin for each candidate width before writing and validates the target even when measuring with an empty buffer. Modifier bits 8–15 retain the unused high byte of a no-argument instruction.

With `asm`, pass `Argument::Oparg` for packed arguments, `Argument::Target` for an absolute jump destination or `Argument::None`. Edited instructions expose these fields separately.

| Form | Operands in order |
|---|---|
| LOAD_GLOBAL | Name index, push-NULL bit |
| 3.12 LOAD_ATTR | Name index, method bit |
| 3.12 LOAD_SUPER_ATTR | Name index, method bit, explicit two-argument super bit |
| 3.12 COMPARE_OP | Predicate, low four-bit specialization mask |
| 3.12 CALL_INTRINSIC_1 and CALL_INTRINSIC_2 | Selector, resolved for display by `intrinsic_name` |

Use `load_attr` to choose between LOAD_ATTR, LOAD_METHOD and LOAD_SUPER_ATTR, and `compare` to calculate the [compiler's matching mask](https://github.com/python/cpython/blob/v3.12.10/Python/compile.c#L2771). Raw edits preserve both comparison fields independently.

```rust
use varcha_cpython::{PY312, Comparison, compare, encode};
let i = compare(PY312, Comparison::Equal).unwrap();
let mut out = [0; 4];
encode(&i, 0, &mut out).unwrap();
assert_eq!(out, [107, 40, 0, 0]);
```

`checked` validates an edited baseline instruction and recomputes metadata independently of placement. Like the typed constructors, it returns an empty source span. For a known non-branch argument, `opcode_offset` accounts for the required prefixes. A branch reports its minimum requested width until `encode` sees the actual output IP. An odd absolute jump target returns `Alignment`.

Stack counts use the CPython compiler convention. The PRECALL/CALL split in 3.11 becomes a single CALL in 3.12. The 3.12 FOR_ITER and SEND effects account for cleanup at END_FOR and END_SEND. Use `stack_io_for` with an edge for 3.11 conditional effects. Counts describe stack transport. They omit retained values, reference ownership and branch-dependent error exits. An unknown count can also mean it exceeded the 16-bit field. The independent count remains visible in `effects`. For example, 3.11 SEND pushes one item on both edges while its pop count depends on the selected edge.

The [C API](../../bindings/c/include/varcha.h) exposes `va_python_make`, `va_python_compare`, `va_python_load_attr` and `va_python_stack_io`. Initialize `out->size` before construction. Pass the original packed argument and `taken` of 0, 1 or -1 (unspecified) for stack transport. Missing or oversized counts give `VA_CONTEXT`. The [C++ wrappers](../../bindings/cpp/include/varcha.hpp) and [Python functions](../../bindings/python/README.md#inspect-and-remap-cpython-code-object-metadata) drop the `va_` prefix. Python returns a pair or `None` for the stack query.

The baseline decoder rejects nonzero caches. All profiles reject overlong prefixes and arguments beyond signed 31-bit magnitude. The decoder does not resolve frame or pool indices, check that every numeric argument is meaningful to the interpreter, execute code, or read marshal or .pyc files.

## Typed selection and canonical encoding

| Rust | C | C++17 and Python |
|---|---|---|
| `operand_spec` | `va_python_operand_spec` | `python_operand_spec` |
| `select` | `va_python_select` | `python_select` |
| `canonical` | `va_python_canonical` | `python_canonical` |
| `compiler_window` | `va_python_compiler_window` | `python_compiler_window` |

Select one of 108 logical instructions per baseline profile by ASCII mnemonic, ignoring case. The first operand is absent, an immediate, an absolute byte target or an index in the constant, name, local or cell/free-variable space. Use `Operand::Index` for all four index spaces. `operand_spec` reports the number of trailing one-bit name flags. For 3.12 COMPARE_OP supply the predicate alone to calculate its mask or include a matching mask explicitly. C passes an explicit name length and operand count. Initialize `out->size` first. The Python binding takes one `Operand` per argument.

```rust
use varcha_core::{Operand, State};
use varcha_cpython::{PY312, canonical, decode, encode, select};
let op = select(PY312, "load_global", &[Operand::Index(3), Operand::Imm(1)]).unwrap();
let mut buf = [0; 12];
assert_eq!(encode(&op, 0, &mut buf), Ok(10));
assert_eq!(&buf[..2], &[116, 7]);
let (old, _) = decode(PY312, &[144, 0, 124, 3], 12, State::default(), true).unwrap();
assert_eq!(encode(&old, 12, &mut buf), Ok(4));
assert_eq!(encode(&canonical(&old).unwrap(), 12, &mut buf), Ok(2));
assert_eq!(&buf[..2], &[124, 3]);
```

Decoding and numeric assembly preserve packed arguments, including selector values found in malformed inputs. Exact replay uses the original bytes. Normal encoding keeps the minimum prefix count and ignored argument byte of an unedited baseline record. `canonical` checks the effective fields and returns a detached record retaining the instruction address. It clears the ignored byte and chooses the smallest prefix count compatible with the argument. A jump retains its absolute destination. Its final encoding can require a leading zero prefix because a longer instruction changes the origin. Use layout when moving several instructions together.

Both named selection and canonicalization enforce the following local domains from the [3.11 interpreter](https://github.com/python/cpython/blob/v3.11.9/Python/ceval.c), [3.12 instruction definitions](https://github.com/python/cpython/blob/v3.12.10/Python/bytecodes.c) and [3.12 compiler](https://github.com/python/cpython/blob/v3.12.10/Python/compile.c).

| Selector | Accepted values |
|---|---|
| COPY, LIST_APPEND, SET_ADD, MAP_ADD, LIST_EXTEND, SET_UPDATE, DICT_MERGE, DICT_UPDATE | Positive depth |
| SWAP | At least 1 on 3.11 and at least 2 on 3.12 |
| COMPARE_OP, BINARY_OP | Six rich comparisons, 26 numeric operations respectively |
| IS_OP, CONTAINS_OP, CALL_FUNCTION_EX | 0 or 1 |
| GET_AWAITABLE, RAISE_VARARGS | 0 through 2 |
| RESUME, FORMAT_VALUE, MAKE_FUNCTION | 0 through 3, 7 and 15 respectively |
| BUILD_SLICE | 2 or 3 |
| 3.12 CALL_INTRINSIC_1 and CALL_INTRINSIC_2 | 1 through 11 and 1 through 4 respectively |

An unassigned name or opcode yields `Unsupported`. CACHE, EXTENDED_ARG and 3.12 RESERVED are physical markers and yield `Invalid` for logical selection. An operand shape or selector mismatch yields `Operand`. Numeric overflow and odd targets yield `Range` and `Alignment` respectively. Adaptive and monitored assembly needs explicit conversion first and returns `Context`. The shape query can describe the known baseline family of those snapshots. Resolving hidden monitoring wrappers requires matching context. Pool bounds, stack depth, cleanup targets and frame limits require additional context.

### Compiler windows

For 3.12, `compiler_window` reports separate 32-bit input and output counts from the [compiler metadata convention](https://github.com/python/cpython/blob/v3.12.10/Python/opcode_metadata.h). This includes forwarded stack inputs declared by the opcode. COPY 7 has a window of 7 to 8, while its ordinary transport is 0 to 1. Both give a net change of one. Some implementations also inspect deeper values, so the count cannot establish stack safety. A specialized or monitored operation uses the baseline family's window, including each member of a fused pair separately. CPython 3.11 supplies only compiler deltas and returns `Unsupported` for this new query. Its existing edge-dependent transport remains available.

With the matching wheel installed, run the following separately on both pinned Windows interpreters. Use the final command on 3.12.10 with the source file from that tag. The checker verifies the header hash, reads only the two arithmetic definitions and never executes the reference or any bytecode samples.

```text
python -B -m unittest discover -s bindings/python/tests -p test_python_operands.py
python -B backends/cpython/tests/stdlib.py --operands
python -B backends/cpython/tests/compiler_window.py PATH_TO_CPYTHON/Python/opcode_metadata.h
```

The [installed tests](../../bindings/python/tests/test_python_operands.py) check every physical baseline slot, all 108 logical operations per release with typed operands and edited forms, and all 71 or 64 specializations. The [window comparison](tests/compiler_window.py) checks 15 arguments against each of 111 baseline, 64 specialized and 16 fixed monitoring families. Two monitored wrappers have no static window. The [standard-library sweep](tests/stdlib.py) rebuilds the first occurrence of every distinct group of physical bytes found by `dis`. These counts overlap the code-object sample below.

| Interpreter | Modules | Logical groups scanned | Distinct byte groups rebuilt | Prefixed | Jump groups |
|---|---:|---:|---:|---:|---:|
| 3.11.9 | 540 | 803,066 | 8,500 | 4,700 | 2,573 |
| 3.12.10 | 547 | 690,777 | 8,231 | 4,703 | 2,121 |

## Code-object metadata

The Rust `metadata` module reads [exception handlers](https://github.com/python/cpython/blob/v3.11.9/Objects/exception_handling_notes.txt) and [source positions](https://github.com/python/cpython/blob/v3.11.9/Objects/locations.md) in both releases. [CPython 3.12's assembler](https://github.com/python/cpython/blob/v3.12.10/Python/assemble.c) retains the same table encodings. Pass the original byte length of `co_code`. Every offset is a byte offset from the beginning of that code object. Ranges include their start and exclude their end.

- `exceptions(Some(co_exceptiontable), code_len)` yields `ExceptionEntry` records with start, end, handler target, stack depth and the lasti flag.
- `locations(Some(co_linetable), code_len, co_firstlineno)` yields `Location` runs. Artificial instructions have no position. A known position may lack column numbers. A nonempty table must cover the entire code object.
- Both parsers are lazy. Consume the full iterator to validate every entry. `None` means the table is unavailable and returns `Error::Context`. `Some(&[])` means the caller supplied an empty table.
- `validate_code_object(profile, code, exceptions, lines, first_line, scratch)` checks both tables, instruction grouping and jump and handler boundaries in one pass over the bytecode. Supply `code.len().div_ceil(8)` scratch bytes. It rejects jumps into caches or the middle of an EXTENDED_ARG series. Source position runs may cross or subdivide instructions.
- Complete objects follow the compiler's cleanup layout. A [3.12 FOR_ITER](https://github.com/python/cpython/blob/v3.12.10/Python/bytecodes.c#L2299-L2340) names END_FOR, even when a fast path skips it. A [3.12 SEND](https://github.com/python/cpython/blob/v3.12.10/Python/compile.c#L1504-L1517) names END_SEND. These checks include their specialized families and do not apply to 3.11.
- CPython 3.12.10 stores the inlined [SEND and SEND_GEN](https://github.com/python/cpython/blob/v3.12.10/Python/bytecodes.c#L824-L892) continuation in a [16-bit frame field](https://github.com/python/cpython/blob/v3.12.10/Include/internal/pycore_frame.h#L65-L71). Whole-object validation and splice return `Error::Range` above 65,535 code units. Only [FOR_ITER_GEN](https://github.com/python/cpython/blob/v3.12.10/Python/specialize.c#L2207-L2235) has the separate 32,767-unit specialization limit. Baseline FOR_ITER and the list, tuple and range specializations retain full-width offsets, as does [3.11 SEND](https://github.com/python/cpython/blob/v3.11.9/Python/ceval.c#L2577-L2618). The low-level wordcode APIs still support raw displacements for inspection and reconstruction.
- On adaptive objects Varcha also checks physical companions for the five fused load/store pairs, in-place Unicode addition, [3.11 fused comparisons](https://github.com/python/cpython/blob/v3.11.9/Python/ceval.c#L3541-L3580), [3.11 PRECALL paths that skip CALL](https://github.com/python/cpython/blob/v3.11.9/Python/ceval.c#L4618-L5010) and both releases' list append fast paths that [skip POP_TOP](https://github.com/python/cpython/blob/v3.12.10/Python/bytecodes.c#L3050-L3067). An overlapping pair can start at the second word of a pair. This validates structural relationships only. Raw `decode` and `deoptimize_stream` can still inspect an isolated slice.
- The `encode` feature adds `encode_exceptions` and `encode_locations` for slices of edited records. The `relocate` feature adds `remap_exceptions` and `remap_locations` for direct rewriting without heap allocation. Pass a deterministic mapping function. A validation and sizing pass precedes output, and a short buffer returns `Error::Capacity(required)`.

For example, inserting one word at byte offset 4 moves both the end of the protected range and the handler.

```rust
use varcha_cpython::metadata::{exceptions, remap_exceptions};

let old = [0x81, 2, 4, 3]; // [2, 6), handler at 8, depth 1, lasti
let mut out = [0; 20];
let map = |p| Some(if p < 4 { p } else { p + 2 });
let n = remap_exceptions(Some(&old), 10, 12, map, &mut out).unwrap();
let entry = exceptions(Some(&out[..n]), 12).unwrap().next().unwrap().unwrap();
assert_eq!((entry.start, entry.end, entry.target), (2, 8, 10));
```

Use `remap_locations(Some(&line_bytes), old_len, new_len, first_line, map, &mut out)` separately. The map must preserve order and cover zero, the exclusive end and physical run boundaries, including boundaries inside a long inline cache. Widened runs retain their source coordinates and split every eight words. Deleted position runs become empty and disappear. Later deltas use the last surviving line. Each protected exception range must remain nonempty. Return `None` for an unresolved boundary to get `Error::Context`. For deleted handlers, reordered ranges or new source coordinates, edit the entries explicitly before encoding.

The caller supplies both tables separately from the instruction stream and remains responsible for stack validity, pool indices and installing the results on the enclosing code object. Moving a block alone leaves its code-object metadata untouched.

## Splicing a baseline code object

With `relocate`, use [`metadata::CodeObject::splice`](src/metadata/splice.rs) to edit one contiguous range of whole groups and rebuild code, exception handlers and source positions together. Choose `PY311` or `PY312`. Adaptive snapshots require explicit deoptimization first. No allocator or host interpreter is needed.

```rust
use varcha_cpython::{PY312, metadata::CodeObject};

let original = CodeObject {
    profile: PY312,
    code: &[93, 0, 0, 0, 4, 0, 121, 0], // FOR_ITER, CACHE, END_FOR, RETURN_CONST
    exceptions: Some(&[]),
    locations: Some(&[0x83, 1]),
    first_line: 10,
};
let mut scratch = [0; 20];
let plan = original.splice(4..4, &[9, 0], &mut scratch).unwrap(); // insert NOP
assert_eq!(plan.sizes().code, 10);
let mut code = [0; 10];
let mut lines = [0; 5];
plan.write(&mut code, &mut [], &mut lines).unwrap();
assert_eq!(code, [93, 1, 0, 0, 9, 0, 4, 0, 121, 0]);
```

Use `original.splice_scratch(replacement.len())` to size the scratch buffer in bytes. The placement map takes four bytes per original word plus four for the end boundary. Validation reuses that storage and can require more for a large insertion. The plan borrows both inputs and the map. `sizes()` returns all three exact lengths. `write` checks all three capacities before touching output.

- Offsets are bytes. Both ends of the half-open range must be logical starts or the exclusive end. The replacement must decode as a self-contained baseline stream. Its branches stay inside it. Fallthrough at its end is allowed.
- Retained branches and handler targets follow their original group. Inserting in front of a target moves it past the insertion. Replacing a targeted first group redirects incoming edges to the first replacement group, subject to the 3.12 cleanup rules. Deleting a target or losing an interior target or protected boundary returns `Error::Context`. Use explicit assembly and remapping for cross-stream references or a different target policy.
- Insertion strictly inside a protected range extends it. Insertion at either endpoint stays outside. A replaced range keeps its protection when its endpoints survive. Removing every protected word returns `Error::Range`.
- Each layout pass measures a jump from the end of its group, including [3.12 caches](https://docs.python.org/3.12/library/dis.html). Widening repeats until all displacements fit. A shrinking edit starts ordinary branches at minimum width. Explicitly redundant prefixes remain a lower bound. Opcode, cache and remaining prefix coordinates are preserved. Added prefixes inherit the first word's position. Removed words lose their positions. Replacement words receive no source coordinates. A known empty position table remains empty.

These are structural checks. They do not prove stack behavior, call sequences, frame or pool validity. The [binding tests](../../bindings/python/tests/test_python_splice.py) compare growth and shrinkage with twenty independently compiled guarded loops per release. Each comparison checks exact code and exception table bytes in both directions. [Rust tests](tests/splice.rs) also exercise cascading promotions through the 16-bit boundary, cuts inside prefix and cache groups, unresolved destinations and short buffers.

The binding tests also compile a guarded loop with 260 extra locals and 32,768 assignments. Its FOR_ITER spans 65,553 words. A backward jump targets the first of two new prefixes and a conditional targets a prefixed local access. The tests compare exact code and exception table bytes, adaptive deoptimization, artificial positions and restoration of every original source position. A separate guarded `yield from` example checks the 65,535 and 65,536 SEND boundary on both interpreters.

## Verification

Run `cargo test -p varcha-cpython --all-features` for the offline suite. The optional oracles use the selected version of CPython directly. Each requires its exact patch version.

* With CPython 3.11.9 on PATH as `python`, add `-- --ignored --skip py312_` to check all baseline names, cache counts, 2,200 edge-specific net stack changes and four code object streams.
* Set `VARCHA_PYTHON312` to a [CPython 3.12.10](https://www.python.org/downloads/release/python-31210/) executable and add `-- --ignored py312_` to check all 256 slots, cache counts, 17 intrinsic selector names, 2,220 net stack changes and 15 compiled code objects. The latter cover 865 logical instructions in 1,059 physical words, including generics, async iteration, super lookups, comprehensions and wide jumps.
* With both interpreters available, use `-- --include-ignored`. Each release's metadata test reproduces the tables byte for byte, doubles every offset and checks the result via `dis.Bytecode.exception_entries` and `co_positions()`. It runs three fixtures with and without debug ranges. No rewritten code is executed.

With `VARCHA_PYTHON312` set, run `cargo test -p varcha-cpython --all-features --test monitoring_runtime -- --ignored`. The [3.12.10 oracle](tests/monitoring_312.py) compiles four functions and sets twelve local event masks on each code object without calling the functions. It observes all 18 monitoring slots under individual event masks, checks the 256-slot catalogue and 320 baseline compiler stack deltas, and compares 48 snapshots with `dis` and `co_code`. Their 8,436 physical words include 1,629 wrapper sites, 80 covering prefixes. The Rust test checks 7,716 grouped instructions, jump destinations, metadata structure and byte-exact deoptimization. Repeat the same snapshots through the installed wheel using `python -I -B backends/cpython/tests/monitoring_312.py --bindings` on 3.12.10.

Run `cargo test -p varcha-cpython --all-features --test adaptive_runtime -- --ignored --nocapture` with both pinned interpreters for the adaptive comparisons. Per release the reference checks all 256 slots, every cache layout, one synthetic disassembly per specialization and 20 edge-sensitive net stack deltas per specialization. Those byte strings go directly to the pinned disassembler. The test also reads six existing frozen importlib functions from interpreter startup. It checks their logical boundaries, physical names, targets, metadata structure and exact deoptimization and re-encoding against `co_code`. No inspected function is called.

| Interpreter | Synthetic cases | Net stack deltas | Startup logical instructions | Physical words | Specialized sites observed |
|---|---:|---:|---:|---:|---:|
| 3.11.9 | 71 | 1,420 | 845 | 1,987 | 336 |
| 3.12.10 | 64 | 1,280 | 775 | 1,880 | 161 |

These are local Windows startup observations. Specialization counts can vary with interpreter startup state. The [binding tests](../../bindings/python/tests/test_python_adaptive.py) check host snapshots and both explicit profiles. The standalone [C ABI and C++ regression](../../bindings/cpp/tests/python_adaptive.cpp) uses the installed headers and library.

With the Varcha wheel installed, run `python -I -B backends/cpython/tests/stdlib.py` from the workspace for a broader [standard library comparison](tests/stdlib.py). It reads installed sources or code objects through the interpreter's standard zip loader. It compares grouped instruction counts with `dis`, protected ranges with `dis.Bytecode`, and every physical source position with `co_positions()`. It does not execute the inspected code. The exact sample depends on the Windows distribution. These checks overlap the earlier twelve-module [instruction-by-instruction comparison](../../tools/check_python.py).

| Windows distribution | Modules | Code objects | Instructions | Position runs | Handlers | Prefixes |
|---|---:|---:|---:|---:|---:|---:|
| 3.11.9 source installation | 540 | 17,389 | 803,066 | 828,388 | 10,958 | 11,902 |
| 3.12.10 embeddable zip | 547 | 15,718 | 690,777 | 585,591 | 12,108 | 12,122 |

The 3.12 sample includes 2,967 FOR_ITER and 246 SEND edges. Replacing the first targeted cleanup with a same-size NOP in each applicable object produced 2,143 rejected controls. The 3.11 sample contains 3,122 FOR_ITER and 239 SEND edges without the new restriction. [Typed binding tests](../../bindings/python/tests/test_python_asm.py) additionally compare all 108 baseline logical forms per release and the net stack grid against the host interpreter.

The same [standard library check](tests/stdlib.py) inserts 256 NOP words across the first relative branch to a different group in each eligible object. It compares all surviving jumps by logical destination with `dis`, every handler with `dis.Bytecode`, and all physical coordinates with `co_positions()`. It never executes a rewritten object. These samples overlap the preceding table.

| Windows distribution | Spliced objects | Relocated edges | Relocated handlers | Added prefixes |
|---|---:|---:|---:|---:|
| 3.11.9 | 8,232 | 43,966 | 10,869 | 10,490 |
| 3.12.10 | 7,319 | 40,438 | 11,937 | 9,357 |

## Benchmarks

On `rustbox` (22 December 2026, P-core 3 `nice -20`, 12 stdlib modules on CPython `3.11.16` and `3.12.14`): `ctypes va_cpython_decode` runs in `58.75–60.81` ns/logical insn (**24.7–26.6× faster** than `dis.get_instructions` at `1,449–1,617` ns), Rust `varcha-compact` runs in `20.29–21.80` ns/insn (`201.8–222.7` MB/s), and zero-heap `.pyc` parsing runs in `951.98–995.21` ns/code object. See [benchmarks/vm/README.md](../../benchmarks/vm/README.md#cpython-31116--31214-12-stdlib-modules-median-nslogical-insn).
