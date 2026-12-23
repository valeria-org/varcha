# Varcha Lua and LuaJIT

Mode 51, 52, 53 or 54 selects the corresponding PUC Lua release. Mode 210 selects classic LuaJIT 2.1 and 211 selects the 104-opcode bit-operations dialect. Default mode is 54. The option flags are BIG_ENDIAN (1) and RAW_WORDS (2). The public ID is `(mode << 8) | opcode`. Dialect::form returns the operand roles of each encoded field.

```rust
use varcha_lua::{DEFAULT, decode};
let (i, _) = decode(DEFAULT, &[0x96, 0, 8, 7], 0, Default::default(), true).unwrap();
assert_eq!(i.mnemonic, "ADDK");
```

Logical decoding groups Lua 5.1 SETLIST data, LOADKX, extended SETLIST and Lua 5.4 NEWTABLE with their payload. The last operand stores the continuation value. RAW_WORDS treats each input as a single opcode word, including isolated EXTRAARG. Arithmetic companions remain visible because they can execute. Use metamethod_companion to identify the expected 5.4 fallback opcode.

Register, indexed constant, prototype and upvalue operands follow encoded field order. The role descriptor distinguishes index spaces. Effects indicate explicit field reads and writes, excluding dynamic register ranges and VM side effects. Signed jumps use byte targets and wrapping 64-bit addresses. Encoding checks word distances, direction and range relative to the relocated instruction. Unused bits are retained in modifiers. The asm feature adds assemble(profile, opcode, operands).

A function stream alone lacks chunk tables, closure captures, debug records and patched LuaJIT trace state. The caller must preserve companions and skip-next adjacency when changing layout. For compiler-produced files, use `chunk::Chunk` for PUC Lua and `jit::Chunk` for LuaJIT.

After placement, direct jumps into typed code must reach a valid instruction start in the [fragment model](src/pairs.rs). Layout refuses grouped payloads, captured binding words, separate EXTRAARGs, arithmetic fallbacks, iterator continuations and the JMP required by a LuaJIT test. A simple skip may legally precede a destination, including LOADTRUE after LFALSESKIP. The [placement tests](../../crates/disasm/tests/vm_bounds.rs) exercise both byte orders. Use prototype checks for dynamic top and frame constraints.

## LuaJIT 2.1 binary dumps

`jit::Chunk::parse` reads a complete [version 2 dump](https://github.com/LuaJIT/LuaJIT/blob/2a8e017ef1ece6a95b983ffca073d30609dce7c4/src/lj_bcdump.h). It borrows the input and needs no heap. The header selects big or little endian, FR1 or FR2 slot layout, and optional stripped, FFI and bit-operator flags. Mode 211 is selected when the dump declares bit operators. A newer compiler can still produce mode 210 dumps for code that uses none of them.

Prototype indexes follow **serialized postorder**. The root is last. Use `chunk.prototypes()` for a sequential scan, `chunk.root()` for the entry point, or `chunk.prototype(index)` for a lookup. `p.parent()` gives the parent index. `p.child(n)` uses declaration order. `p.resolve_child(k)` takes the GC pool index from an FNEW instruction, which may have other constants before it.

```rust
use varcha_lua::jit::Chunk;
use varcha_core::Operand;

fn inspect_dump(bytes: &[u8]) -> varcha_core::Result<()> {
    let c = Chunk::parse(bytes)?;
    for record in c.prototypes() {
        let p = record?;
        for item in p.instructions() {
            let i = item?;
            let _line = p.line(i.ip as usize)?;
            if i.mnemonic == "FNEW" {
                let Operand::Index(k) = i.operands[1] else { unreachable!() };
                let child = p.resolve_child(k as usize)?;
                for capture in child.upvalues() {
                    let _binding = capture?;
                }
            }
        }
    }
    Ok(())
}
```

The loader synthesizes the function header. The first stored word has byte offset zero and appears as PC 1 in `luajit -bl`. Branch targets, local ranges and splice offsets use bytes relative to the stored code. `code_offset` is relative to the file. The methods below expose the original data.

- `p.gc_constants()` yields `(index, GcConstant)` in file order, with **descending** bytecode indexes. Values include arbitrary strings, children, template tables, signed and unsigned 64-bit FFI integers, and complex doubles. `Table::array()` begins at index zero. `Table::hash()` yields key-value pairs in stored order, with nil markers retained.
- `p.numbers()` yields the separate numeric pool in increasing index order. It distinguishes signed 32-bit integers from IEEE binary64 values and preserves the 33rd bit of the tagged low word.
- `p.upvalues()` distinguishes local captures, immutable local captures and inherited upvalues. A standalone root can have external upvalues. `p.locals()` returns byte names and half-open byte ranges, including the compiler's six special loop names. `p.word_lines()` and `p.line(offset)` read 8-, 16- or 32-bit source line deltas. Missing lines and names are explicit.

With the `encode` feature, `chunk.rewrite(index, code, policy, output)` checks the replacement and writes a complete dump, updating the prototype and instruction count lengths. A short buffer returns `Error::Capacity(required)` without modifying output. `jit::DebugPolicy::Preserve` requires equal word counts when debug records exist. `DropLocations` removes the entire selected prototype's packed debug section, **including upvalue names**. Other prototypes, the chunk name, constants and captures remain unchanged.

```rust
# #[cfg(feature = "relocate")]
fn insert_mov(bytes: &[u8], scratch: &mut [u8], output: &mut [u8])
    -> varcha_core::Result<usize>
{
    use varcha_lua::{BIG_ENDIAN, jit::{Chunk, DebugPolicy}};
    let c = Chunk::parse(bytes)?;
    let p = c.root()?;
    let mov = if p.profile.options & BIG_ENDIAN != 0 {
        18u32.to_be_bytes()
    } else {
        18u32.to_le_bytes()
    };
    let code = p.splice(0..0, &mov, scratch)?;
    c.rewrite(p.index, code, DebugPolicy::DropLocations, output)
}
```

With `relocate`, `splice` repairs surviving direct targets, including UCLO, LOOP and iterator jumps. Its replacement bytes must contain their final jumps. Insertions keep ordinary branches aimed at the original instruction. A target at the start of a replaced range follows the first replacement. Deleting a live destination or splitting a comparison and JMP, iterator pair or open-result chain fails. The checker accounts for FR2 gaps, variable-result calls, TSETM and a return moved by the compiler behind UCLO. Scratch needs enough space for the new code and can change on failure.

### LuaJIT loops and packed debug records

`p.for_loop(offset)` resolves the setup or either step word into code-relative byte offsets `prep`, `body`, `step` and `exit`. The [classic compiler](https://github.com/LuaJIT/LuaJIT/blob/14d8a7a27dc8c626ab9e7c7e9e50b6df6def4f03/src/lj_parse.c) and [bit-operator compiler](https://github.com/LuaJIT/LuaJIT/blob/2a8e017ef1ece6a95b983ffca073d30609dce7c4/src/lj_parse.c) use three shapes.

| Kind | Setup | Step | Setup target |
|---|---|---|---|
| Numeric | FORI | FORL | First word after FORL |
| Generic | JMP | ITERC, ITERL | ITERC |
| Specialized generic | ISNEXT | ITERN, ITERL | ITERN |

The back edge stays at the first word after setup. An insertion there participates in every iteration, including when `body == step` in an empty loop. The numeric exit remains just after FORL. The `registers()` range covers control registers, results and any iterator scratch or FR2 gap.

`p.debug_locals()` retains exact half-open [debug PCs](https://github.com/LuaJIT/LuaJIT/blob/2a8e017ef1ece6a95b983ffca073d30609dce7c4/src/lj_debug.c). PC 0 denotes the implicit header and PC 1 the first stored word. Both project to byte offset zero in `p.locals()`. `DebugLocal.special` preserves the [six compact compiler names](https://github.com/LuaJIT/LuaJIT/blob/2a8e017ef1ece6a95b983ffca073d30609dce7c4/src/lj_debug.h) even when a literal name has identical text.

- With `relocate`, `chunk.splice_with_debug(index, range, replacement, lines, scratch, out)` takes one absolute source line per new word, or no lines if the prototype has no debug data. Definition bounds and upvalue names stay unchanged. Local endpoints at an insertion stay fixed except that a scope spanning exactly a loop body ends at its relocated step. A local endpoint strictly inside a removed range needs a complete rewrite.
- With `encode`, `chunk.rewrite_with_debug(index, code, info, out)` takes fully linked code and a complete `jit::DebugInfo`. Supply a line for every stored word within `first_line..=first_line+line_span`, a name for every upvalue and local records sorted by start PC. Names exclude NULs. Literal local names must start above byte 6. The writer selects 1, 2 or 4 bytes per line delta, in dump byte order, and adjusts the [packed record lengths](https://github.com/LuaJIT/LuaJIT/blob/2a8e017ef1ece6a95b983ffca073d30609dce7c4/src/lj_bcwrite.c). A globally stripped dump cannot acquire debug records through this method.

Both operations return a complete dump. A short output buffer reports the exact size without changing its bytes. C exposes `va_jit_for_loop`, `va_jit_debug_locals`, `va_jit_splice_with_debug` and `va_jit_rewrite_with_debug` in [varcha.h](../../bindings/c/include/varcha.h). C++17 `jit_chunk` and [Python `JitPrototype`](../../bindings/python/README.md#inspect-and-edit-a-luajit-dump) expose `for_loop`, `debug_info`, `splice_with_debug` and `rewrite_with_debug` with owned metadata.

The reader checks record lengths, canonical bounded ULEBs, child stack balance, parent capture bounds, pools and their operand types, frame references, source ranges and compiler control conventions. Very wide pools and child stacks use additional passes with bounded scratch. Dumps exclude function headers, trace-patched instructions and internal ISTYPE and ISNUM library checks. This is a structural check of compiler output. It does not infer runtime types or prove the behavior of edited code. Constant pool replacement, changing frame layout or dialect, private dump versions and native traces are outside this API.

### Recover a copied LuaJIT prototype

Use `jit::recover_snapshot(runtime, fr2, input, starts, out)` for a complete copy of the word array of one Lua prototype. Select the opcode table used by the **runtime**. A modern compiler can write a mode 210 dump containing no bit operations, yet its loaded prototype uses mode 211 headers. For example, opcode 89 is FUNCF in mode 210 and BNOT in mode 211. Supply the actual byte order and frame layout.

The input includes the [loader header](https://github.com/LuaJIT/LuaJIT/blob/2a8e017ef1ece6a95b983ffca073d30609dce7c4/src/lj_bcread.c#L282-L298) at word PC 0. Output follows the [classic writer](https://github.com/LuaJIT/LuaJIT/blob/14d8a7a27dc8c626ab9e7c7e9e50b6df6def4f03/src/lj_bcwrite.c#L292-L319) and the [bit-operator writer](https://github.com/LuaJIT/LuaJIT/blob/2a8e017ef1ece6a95b983ffca073d30609dce7c4/src/lj_bcwrite.c#L292-L319). It omits the header, so input PC 1 becomes byte offset 0. Decode recovered bytes for logical operands, effects, jumps and editing. Retain the original bytes separately for physical replay.

Call `jit::patch(runtime, word)` to identify a physical word. Numeric words always carry the opcode in bits 0–7. Its result has a known original word or a required trace number. The [root patch rules](https://github.com/LuaJIT/LuaJIT/blob/2a8e017ef1ece6a95b983ffca073d30609dce7c4/src/lj_trace.c#L500-L528) determine what can be recovered.

| Physical site | Recovered word and required evidence |
|---|---|
| IFUNCF, IFORL, IITERL, ILOOP | Restore the ordinary opcode and retain the other fields. |
| JFORI | Restore FORI and its displacement. Require the paired JFORL. |
| JFUNCF, JFORL, JITERL | Restore FUNCF, FORL or ITERL from the trace start. Check the preserved A field. |
| JLOOP | The trace start can be LOOP, ITERN, RET, RET0 or RET1. Only LOOP retains A. The others replace A with a snapshot slot count. |

Supply one `TraceStart { pc, trace, word }` per active root patch in this prototype, including JFUNCF. Sort by increasing trace number (1–65,534). Use the original numeric instruction from that trace's `startins`. Missing, extra, duplicate, misplaced or incompatible entries fail before output. Numeric loop endpoints must agree, and [ITERN reads the unmodified ITERL displacement directly](https://github.com/LuaJIT/LuaJIT/blob/2a8e017ef1ece6a95b983ffca073d30609dce7c4/src/vm_x64.dasc#L4306-L4368). An already [despecialized JMP and ITERC](https://github.com/LuaJIT/LuaJIT/blob/2a8e017ef1ece6a95b983ffca073d30609dce7c4/src/lj_trace.c#L379-L389) stays that way.

```rust
use varcha_lua::{Dialect, jit::{TraceStart, recover_snapshot}};
let runtime = Dialect::Jit21.profile();
// FUNCV followed by JLOOP hiding RET0.
let input = [92, 1, 0, 0, 87, 3, 7, 0];
let starts = [TraceStart { pc: 1, trace: 7, word: 0x1004b }];
let mut code = [0; 4];
recover_snapshot(runtime, true, &input, &starts, &mut code).unwrap();
assert_eq!(code, [75, 0, 1, 0]);
```

Recovery checks framing, register windows, control flow and patch references without allocating. A short buffer returns `Error::Capacity(input.len() - 4)` after validation. If a matching dump is available use `prototype.recover_snapshot(runtime, input, starts, out)` to check the code length, parameter count where encoded, stack size, variadic flag, constant pools and upvalue bounds with the dump's frame layout. This requires matching byte order. The caller must supply matching data. A structurally plausible but unrelated trace or dump may pass. Recovery assumes a consistent snapshot between patches. It does not read a running process, validate native traces or support internal library stubs, foreign frame markers or C function headers.

In C use `va_jit_patch`, `va_jit_recover_snapshot` and `va_jit_snapshot_for` in [varcha.h](../../bindings/c/include/varcha.h). C++17 exposes `jit_patch`, `jit_recover_snapshot` and `jit_chunk::recover_snapshot`. Python exposes `jit_patch`, `jit_recover_snapshot(profile, data, starts, fr2=True)` and `JitPrototype.recover_snapshot(profile, data, starts)`. The Python trace records are `JitTraceStart(pc, trace, word)`.

## PUC Lua binary chunks

The Rust `chunk` module selects the version and byte order from the binary header. `Chunk::parse` validates one complete chunk, including nested prototypes, and borrows its original bytes. The parser needs no heap and limits nesting to 64 active functions including the root. The earlier `chunk54::Chunk` entry point still requires a 5.4 header.

All supported layouts use 32-bit instructions and IEEE binary64 numbers. Both byte orders are supported. The following table links each version's official loader.

| Version | Lengths and constants | Capture sources |
|---|---|---|
| [5.1.5](https://www.lua.org/source/5.1/lundump.c.html) | 32-bit C int, 32- or 64-bit size_t, terminated strings | Binding words after each CLOSURE |
| [5.2.4](https://www.lua.org/source/5.2/lundump.c.html) | Same scalar widths as 5.1, source name in debug section | Two-byte descriptors following child prototypes |
| [5.3.6](https://www.lua.org/source/5.3/lundump.c.html) | 32-bit C int, 32- or 64-bit size_t, 64-bit integer constants, short and long string lengths | Two-byte descriptors before child prototypes |
| [5.4.8](https://www.lua.org/source/5.4/lundump.c.html) | Variable-length counts, 64-bit integer constants, relative line records | Three-byte descriptors including the upvalue kind |

```rust
use varcha_lua::chunk::Chunk;

fn inspect(bytes: &[u8]) -> varcha_core::Result<()> {
    let chunk = Chunk::parse(bytes)?;
    let root = chunk.prototype(0)?;
    for item in root.instructions() {
        let i = item?;
        let _source_line = root.line(i.ip as usize)?;
        if i.mnemonic == "CLOSURE" {
            let varcha_core::Operand::Index(n) = i.operands[1] else { unreachable!() };
            let nested = root.child(n as usize)?;
            for slot in 0..nested.upvalue_count {
                let _source = root.closure_capture(i.ip as usize, slot)?;
            }
        }
    }
    Ok(())
}
```

Prototype numbers use depth-first preorder. Each `chunk.prototype(index)` scans the chunk. A CLOSURE operand indexes the **direct children** of the enclosing prototype. Use `child(n)` to resolve it or `children()` to visit siblings in operand order. A prototype exposes its parent index, effective source name, frame size, parameters and borrowed code. The byte position `code_offset` is relative to the file. The methods below use byte offsets relative to the start of that code slice.

- `instructions()` walks logical instructions. `instruction(offset)` rejects jumps into payloads and Lua 5.1 binding words. Use the prototype methods for 5.1 closures. A bare stream cannot tell how many following words belong to each CLOSURE.
- `closure_capture(offset, slot)` resolves the source for one binding in any version. In 5.1 the grouped instruction carries the exact MOVE and GETUPVAL binding words as a borrowed `Operand::Bytes` at slot 2 when the child has captures. `encode` preserves these words. `Capture::binding_word` builds an edited word in the chosen byte order. In 5.2 through 5.4, `child.capture(slot)` also gives the descriptor directly.
- `constants()` preserves integer and floating point types and arbitrary byte strings. `locals()` yields names with half-open byte ranges, `upvalue_names()` reads available names, and `line(offset)` returns `None` if line information was stripped.

### Lua 5.4 arithmetic pairs

`prototype.arithmetic(offset)` resolves the two instructions at a binary expression into its destination and source-order inputs. The first word tries the operation directly. The second calls a metamethod if necessary, using the [first word's destination](https://www.lua.org/source/5.4/lvm.c.html#OP_MMBIN). The [compiler](https://www.lua.org/source/5.4/lcode.c.html#finishbinexpneg) sometimes swaps arguments or negates an immediate on the fast path. For example, `r - 3` uses ADDI with −3 followed by MMBINI with +3 and the subtraction event.

```rust
use varcha_lua::{DEFAULT, arithmetic::{Arithmetic, Input, Operation}};

let expr = Arithmetic {
    operation: Operation::Sub,
    destination: 1,
    left: Input::Register(0),
    right: Input::Immediate(3),
};
let mut pair = [0; 8];
expr.encode(DEFAULT, &mut pair).unwrap();
assert_eq!(Arithmetic::decode(DEFAULT, &pair, true), Ok(expr));
```

With `encode`, replace both words together. With `asm`, `expr.instructions(profile, ip)` returns the adjacent records for block assembly. Pair encoding zeros ignored k bits. Individual instruction encoding keeps them. Immediate inputs range from −127 to +128. Subtraction and register-first left shift also need the negation to fit. Select a representable constant or register form when needed. The chunk checker validates the companion, event, flip, input correspondence, and numeric constant kind. The three bitwise K forms require integers. The standalone pair decoder has no frame or constant table.

### PUC loop boundaries

`prototype.for_loop(offset)` accepts a loop setup or step word and returns the byte offsets `prep`, `body`, `step` and `exit`. Its `registers()` range includes the loop controls and iterator scratch or result slots. Validation checks matching bases, frame bounds, directions, paired targets and the required step sequence.

| Compiler | Generic setup | Generic step | Numeric forward target |
|---|---|---|---|
| [5.1](https://www.lua.org/source/5.1/lparser.c.html#forbody) | JMP | TFORLOOP followed by JMP | FORLOOP |
| [5.2](https://www.lua.org/source/5.2/lparser.c.html#forbody) and [5.3](https://www.lua.org/source/5.3/lparser.c.html#forbody) | JMP | TFORCALL at A followed by TFORLOOP at A+2 | FORLOOP |
| [5.4](https://www.lua.org/source/5.4/lparser.c.html#forbody) | TFORPREP | TFORCALL and TFORLOOP at the same A | [Word after FORLOOP](https://www.lua.org/source/5.4/lvm.c.html#OP_FORPREP) |

When splicing a loop, its back edge stays at the first word after setup. An insertion there participates in every iteration. An empty body has `body == step`. The 5.4 numeric skip stays immediately after FORLOOP, including when a new word is inserted at the exit. These checks assume compiler-style loops and do not recognize arbitrary equivalent control flow.

### Reading these relationships from other languages

The C functions `va_lua_for_loop` and `va_lua_arithmetic` take a complete chunk, a prototype index, a code-relative byte offset and an output pointer. C++17 exposes the same queries on `lua_chunk` as `for_loop(index, offset, out)` and `arithmetic(index, offset, out)`. The loop range `[base, register_end)` includes iterator scratch registers. A zero result count denotes a numeric loop. The arithmetic result contains a static metamethod name and two source-order operands. `VA_INDEX` refers to the prototype's constant pool.

Python returns immutable snapshots. This example uses the pinned `common54.luac` fixture.

```python
from pathlib import Path
from varcha import LuaChunk, Operand

p = LuaChunk.parse(Path("common54.luac").read_bytes()).prototype(1)
loop = p.for_loop(28)
assert loop.registers == range(2, 6) and loop.step == 40
pair = p.arithmetic(loop.body)
assert pair.metamethod == "__add" and pair.right == Operand.reg(5)
```

Each query validates the entire file. The bindings expose read-only metadata. Use the Rust arithmetic constructor to select and encode both words. After installing the wheel and setting `VARCHA_LUA_FIXTURES` as below, run `python -m unittest discover -s bindings/python/tests -p test_lua_pairs.py` from the workspace for eight stripped and unstripped files, both synthetic byte orders and all twelve arithmetic events.

### Fragment and frame checks

Use `pairs::check_stream` to check cuts in byte offsets, including cuts at a fragment boundary. The shared block assembler checks fixed partners across each instruction run. A label, alignment, data item or block edge cannot separate a required pair. This includes arithmetic fallbacks, test and jump pairs, generic iterators and grouped payloads where required by the dialect. A Lua 5.1 SETLIST continuation stays opaque, even when its bits resemble a valid opcode. [Archived compiler listings](tests/pairs.rs) provide 1,060 cut decisions across 30 prototypes in grouped and raw modes.

Chunk parsing and rewriting also [check fixed register spans](src/chunk/frame.rs) against the prototype frame. Open results depend on runtime state. A [compiler comparison](tests/frame_compiler.rs) checks 400 words in 24 frames, including byte-exact splices. Retain the prototype context when editing captures or remapping constant pools. Lua 5.1 closure records returned by the chunk reader keep their capture words through normalization. A standalone stream lacks the child prototype needed to infer that length.

## Editing and movement

Parsing, `prototype.check_code`, splicing and rewriting all validate fixed register windows against the function's stack size. `Error::Range` covers an out-of-frame window or a malformed range. For example, `CALL A B C` needs B slots starting at A for the function and arguments, then C−1 slots starting at A for fixed results. A zero count selects the open path. `TAILCALL` only needs the input window. The checks include `SELF`'s second destination, `SETLIST`'s source slots and fixed returns and varargs. Lua 5.1 `LOADNIL` ends at B, later versions end at A+B. Concatenation uses B through C until 5.3 and B slots from A in 5.4. A nonzero close level on a 5.2 or 5.3 `JMP` refers to slot A−1. See [5.1 checks](https://www.lua.org/source/5.1/ldebug.c.html#symbexec), [5.2 opcodes](https://www.lua.org/source/5.2/lopcodes.h.html) and [5.4 opcodes](https://www.lua.org/source/5.4/lopcodes.h.html).

An in-range constant of the wrong kind returns `Error::Context`. Lua 5.1 global names and constant method keys for [5.3](https://www.lua.org/source/5.3/lvm.c.html#luaV_execute) and [5.4](https://www.lua.org/source/5.4/lvm.c.html#luaV_execute) `SELF` must be strings. Lua 5.4 `GETTABUP`, `SETTABUP`, `GETFIELD` and `SETFIELD` need a short string key. The [stock loader](https://www.lua.org/source/5.4/lundump.c.html#loadString) uses [at most 40 bytes](https://www.lua.org/source/5.4/llimits.h.html#LUAI_MAXSHORTLEN) regardless of the serialized string tag. A custom build with a different threshold may disagree. Register contents, dynamic result counts and run-time behavior remain outside these structural checks.

With the `encode` feature, `chunk.rewrite(index, new_code, policy, out)` replaces one prototype's code and writes the entire chunk to caller storage. Pass a complete code slice in the original byte order with all branches already resolved. A short buffer returns `Error::Capacity(required)` before any output is written.

- `DebugPolicy::Preserve` copies all metadata. If line records or local lifetimes exist, a changed word count fails with `Error::Context`. Use this policy only when the original per-word source locations remain meaningful.
- `DebugPolicy::DropLocations` removes line records and local lifetimes for the selected function. This permits size changes while preserving source names, upvalue names, captures, constants and all other prototypes. Fully stripped functions can change size under either policy.

With the `relocate` feature, `prototype.splice(start..end, replacement, scratch)` returns a borrowed code slice ready for `rewrite`. Use a scratch buffer at least as large as the new code. The replacement bytes must contain their final jumps. The helper moves surviving direct branches and disallows cuts inside binding groups, payloads, comparison pairs, skipped words and required companions. Ordinary jumps keep targeting the original instruction on insertion. A jump to the first removed instruction follows the first replacement. Removing another live destination or deleting a targeted instruction without replacement fails with `Error::Context`. Loop edges follow the rules above. Scratch is temporary and can change on failure.

Open results must stay adjacent to their consumer. For example, replace the entire `VARARG → CALL → TAILCALL → RETURN` chain when every step passes a variable number of values. `CALL` with C equal to zero, `VARARG` with zero result count (B through 5.3, C in 5.4) and every `TAILCALL` must be followed by `CALL`, `TAILCALL`, `RETURN` or `SETLIST` with B equal to zero. A consumer remains individually inspectable. The chunk checker rejects an unmatched producer or consumer, a splice between them, and direct jumps or skips into the consumer. See [Lua 5.1 open operations](https://www.lua.org/source/5.1/ldebug.c.html#luaG_checkopenop) and [Lua 5.4 compiler checks](https://www.lua.org/source/5.4/lcode.c.html#luaK_finish).

```rust
# #[cfg(feature = "relocate")]
fn insert_move(bytes: &[u8], at: usize, scratch: &mut [u8], output: &mut [u8])
    -> varcha_core::Result<usize>
{
    use varcha_lua::chunk::{Chunk, DebugPolicy};
    let chunk = Chunk::parse(bytes)?;
    let root = chunk.prototype(0)?;
    let code = root.splice(at..at, &[0; 4], scratch)?; // MOVE R0, R0
    chunk.rewrite(0, code, DebugPolicy::DropLocations, output)
}
```

### Rebuilding line records and local scopes

Use the following APIs for edits that change a prototype's word count and need to retain debug locations.

| Rust | C | C++17 `lua_chunk` | Python `LuaPrototype` |
|---|---|---|---|
| `Prototype::word_lines` | `va_lua_word_lines` | `word_lines` | `word_lines()` |
| `Chunk::splice_with_debug` | `va_lua_splice_with_debug` | `splice_with_debug` | `splice_with_debug` |
| `Chunk::rewrite_with_debug` | `va_lua_rewrite_with_debug` | `rewrite_with_debug` | `rewrite_with_debug` |

With `relocate`, `chunk.splice_with_debug(index, range, replacement, lines, scratch, out)` moves surviving branches and emits a complete chunk. Supply one absolute source line for each replacement **word**, including payloads, capture bindings and arithmetic companions. If the function has no line table, pass an empty slice. The Rust line iterator returns `None` per word for a missing table. C, C++ and Python return zero elements in that case.

An insertion at a local's start makes the new words part of that scope. An insertion at the end ordinarily stays outside it. A scope covering precisely a loop body follows its step, so an inserted body in an empty loop makes its variables visible. Endpoints after a removed range move with the surviving code. An endpoint strictly inside the removed range gives `Error::Context` because its new position is ambiguous.

With `encode`, use `chunk.rewrite_with_debug(index, code, lines, locals, out)` to specify complete tables when lexical scopes or surviving source lines change. Supply already linked code, one line per word, and named locals in order of increasing start position with ties in declaration order. Their half-open ranges use aligned byte offsets. Each empty table is omitted. For a structural edit, first use `Prototype::splice` to link the code. In C, C++ or Python the existing splice with dropped locations produces the corresponding code for a complete rewrite. Both APIs preserve source names, function definition lines, child prototypes and upvalue names. All failures leave the destination untouched.

This Python example grows the numeric loop in `common54.luac` and restores the original debug records. Only the original caller knows which source line to assign to each new word.

```python
updated = p.splice_with_debug(loop.body, loop.body, bytes(4), [p.word_lines()[loop.body // 4]])
q = updated.prototype(1)
assert q.for_loop(loop.prep).step == loop.step + 4
assert q.splice_with_debug(loop.body, loop.body + 4, b"", []).prototype(1) == p
```

The writer follows the [5.1](https://www.lua.org/source/5.1/ldump.c.html#DumpDebug), [5.2](https://www.lua.org/source/5.2/ldump.c.html#DumpDebug) and [5.3](https://www.lua.org/source/5.3/ldump.c.html#DumpDebug) line arrays and string formats. For 5.4 it recomputes [relative lines](https://www.lua.org/source/5.4/lcode.c.html#savelineinfo) from the function's definition line, with absolute records for differences outside −127 through +127 and [128-word intervals](https://www.lua.org/source/5.4/ldebug.h.html#MAXIWTHABS). This can canonicalize extra anchors left by compiler optimizations. Use `DebugPolicy::Preserve` when retaining their exact encoding matters.

Structural checks cover the chunk header, bounded lengths, constants, parent capture indices, local ranges, line anchors, explicit register and table references, direct branch destinations, required extra words and arithmetic companion opcodes. The parser expects compiler-style functions, including the initial VARARGPREP for variadic Lua 5.4 functions. It cannot certify executable behavior, infer dynamic register ranges, establish capture lifetimes or infer new source locations. It preserves the input ABI and does not transcode chunks or change the constant pool.

## Verification

Run `cargo test -p varcha-lua --all-features` for both byte orders, 832 possible slots across six dialects, branch and payload cases. For the independent checks set VARCHA_LUA_REFERENCE to [the pinned Lua headers](https://github.com/valeria-org/fLUA/tree/83cef2a/research) and VARCHA_LUA_FIXTURES to [the compiler listings and chunks](https://github.com/valeria-org/fLUA/tree/83cef2a/tests/fixtures). Add `-- --include-ignored --skip compiler_debug_locations --skip both_compilers` to compare 409 name/number pairs and the first listed prototype in each of five fixtures without requiring live compilers. Remove the two filters when the compiler directories below are available. Instruction roles were checked against [Lua 5.4 opcodes](https://www.lua.org/source/5.4/lopcodes.h.html) and [LuaJIT opcode modes](https://github.com/LuaJIT/LuaJIT/blob/2a8e017ef1ece6a95b983ffca073d30609dce7c4/src/lj_bc.h).

The Lua 5.4 chunk tests also compare every word and line in the three nested functions in `common54.listing`, compare code with the stripped chunk, verify numeric and long-string constants in `numbers54.luac`, and reparse edited chunks at each nesting depth. The rewritten chunks are never executed.

The corresponding 5.1, 5.2 and 5.3 tests use nine compiled fixtures. The three listings cover 152 physical words, 147 logical instructions, 15 direct branches and 17 closure bindings. The offline cases cover all twelve combinations of these versions, byte orders and size_t widths.

For an additional live comparison, place the [official Lua compilers](https://www.lua.org/ftp/) in a directory named by `VARCHA_LUAC_DIR` under the executable names `luac-5.1.5`, `luac-5.2.4`, `luac-5.3.6` and `luac-5.4.8`, with `.exe` on Windows. Set `VARCHA_LUA_FIXTURES` as above and run the following command.

```sh
cargo test -p varcha-lua --all-features --test older_compiler --test paired_compiler --test frame_compiler -- --include-ignored --nocapture
```

Each compiler produces fresh stripped and unstripped chunks containing four functions. The test rejects 32 attempts to split open-result chains, inserts a word at valid boundaries and compares the resulting opcodes with `luac -l -p` for all 32 edited chunks. Without `VARCHA_LUAC_DIR` this command checks only the pinned fixtures.

The [frame comparison](tests/frame_compiler.rs) checks four invalid edits and four valid neighbors in each pinned Lua 5.4 root. With the compiler directory set, it separately compiles a three-function source with and without debug data on all four releases. It compares 400 opcode names and 24 frame sizes to the listings and round-trips each function through splice and rewrite. Offline tests also cover both byte orders, the full 18-bit Lua 5.1 global index range and 40- and 41-byte keys.

The [paired compiler comparison](tests/paired_compiler.rs) checks 66 loop edits against independently recompiled source, including empty and nested loops. It compares the complete stripped and unstripped files, reverses each edit and runs each compiler's parser and listing mode. On 5.4.8 it also checks 82 arithmetic expressions across all 25 fast-path opcodes and three fallback opcodes, plus six whole-chunk comparisons after changing the arithmetic. The [offline arithmetic tests](tests/arithmetic.rs) cover 3,122 constructions across both byte orders. No input or edited function is executed.

With the same compiler directory, run the [debug comparisons](tests/debug_compiler.rs) and the separate installed-wheel check.

```sh
cargo test -p varcha-lua --all-features --test debug_compiler -- --ignored --nocapture
python tools/check_lua_debug.py "$VARCHA_LUAC_DIR"
```

Rust compares 152 complete files across the four compilers, covering 128 size changes, 16 local renames and eight group edits. The installed-wheel check covers 336 complete files, including numeric and generic loops, empty bodies, changes at the step and long local names. For isolated Windows packaging, `tools/package_windows.py --lua-fixtures ../fLUA/tests/fixtures --luac-dir target/worker-lua-chunks` selects the two checks independently of `--containers`. Adjust both paths to match the reference checkout and compiler directory.

### LuaJIT reference checks

The default `jit` tests use small fixture dumps for both byte orders, all three line widths, high numeric bits, malformed metadata, control flow, relocation and ULEB length changes. For the optional live checks, set `VARCHA_LUA_FIXTURES` as above and `VARCHA_LUAJIT_DIR` to a directory containing two built source trees.

- `classic/src/luajit` comes from [14d8a7a](https://github.com/LuaJIT/LuaJIT/tree/14d8a7a27dc8c626ab9e7c7e9e50b6df6def4f03), before the bit-operator extension.
- `reference/src/luajit` comes from [2a8e017](https://github.com/LuaJIT/LuaJIT/tree/2a8e017ef1ece6a95b983ffca073d30609dce7c4), with all seven bit operators.

Keep the corresponding `src/jit` modules with each binary. Use `luajit.exe` on Windows. The tests use the compiler's `-bW` and `-bX` modes for FR1 and FR2. Set both variables before running the following command.

```sh
cargo test -p varcha-lua --all-features --test jit_compiler -- --include-ignored --nocapture
```

The test compares five pinned dumps, then checks twelve fresh originals (752 words) and 48 edits (3,640 words). It compares the bytes, source lines, upvalue names, function metadata and listing operands with LuaJIT's own loader, `jit.util` and `jit.bc`. It inserts a word in loop bodies or at entry and never calls the loaded functions. To check the five pinned files alone, use `-- --ignored existing_dumps`.

For snapshot recovery, install the matching wheel and use the same two GC64 reference trees with Clang on PATH. The optional [writer comparison](tests/jit_snapshot.py) checks SHA-256 pins for the opcode definitions, writer and trace rules. It compiles a [test-only C harness](tests/jit_writer.c) against each original writer source. No C compiler or LuaJIT installation is needed for the Rust product or its [offline tests](tests/jit_snapshot.rs).

```sh
python backends/lua/tests/jit_snapshot.py "$VARCHA_LUAJIT_DIR" --modules
```

The two writers provide 18 independent outputs for fixed synthetic root patches and interpreter-only words. Repeating each numeric word sequence across both byte orders and frame layouts checks 72 recoveries. A separate comparison compiles twelve fresh dumps, checking 40 prototypes against `jit.util.funcbc`. The loader uses a non-native marker for 20 cross-frame headers. For those cases the test substitutes the requested frame layout's native header, using the reported stack size and variadic flag. Two simulated patch sets per prototype exercise 80 recoveries, 88 root records and 856 restored body words. The check compares the original dump bytes after rewriting, plus decoded operands, effects and encodings.

The optional `--modules` pass repeats recovery on 108 LuaJIT and DynASM module dumps spanning 2,184 prototypes. Both recovery entry points matched the loader's 221,172 words across 4,368 simulated snapshots with 5,822 root records. Half use cross-frame headers as above. These checks cover static patch shapes. No test calls the inspected functions or observes live trace generation.

For complete debug file comparisons, retain the pinned `dynasm` directories too. Run the Python check with the wheel installed or pass `--luajit-dir target/worker-jit` to `tools/package_windows.py` with the path to your reference trees.

```sh
cargo test -p varcha-lua --all-features --test jit_debug -- --ignored --nocapture
python tools/check_jit_debug.py "$VARCHA_LUAJIT_DIR"
```

The [Rust check](tests/jit_debug.rs) compares 144 complete rewritten dumps to compiler output, including empty and resized loops, insertions at body, step and exit, and long local names. The [wheel check](../../tools/check_jit_debug.py) compares 132 complete dumps, including changes to corresponding parent locals and child upvalue names. Both cover both frame layouts and all three line widths. Each edited file is listed without running the function. The wheel check also compiles each tree's 27 LuaJIT and DynASM modules for both frame layouts and checks byte-identical metadata rewrites and loop anchor consistency. Those round trips are internal consistency checks.

## Benchmarks

On `rustbox` (23 December 2026, P-core 3 `nice -20`), across Lua 5.1/5.4 and LuaJIT 2.1 word streams: `varcha-compact` runs in `1.73–1.96` ns/insn (**0.15–0.19×** `fLUA-decode`, `1,946–2,205` MB/s), `varcha-inst+print` runs in `45.04–46.72` ns/insn (**0.32–0.60×** `fLUA-decode+print` across all 4 dialects), and verified `lua54-chunk` runs at `49.59` vs `16.83` ns/insn (`2.95×`). See [benchmarks/vm/README.md](../../benchmarks/vm/README.md#lua-and-luajit-median-nsinsn).
