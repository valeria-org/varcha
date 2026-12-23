# Common Intermediate Language

`DEFAULT` selects ECMA-335, mode 335. Option bits (`RAW_PREFIXES`, `STATIC_VIRTUAL`, `DEFAULT = 0`, `MASK`) are also grouped under `pub mod opt` for symmetry with `varcha_x86::opt` and `varcha_arm::opt`. Code IDs are the opcode bytes in reading order, e.g. `0xfe01` for `ceq`. For private Mono instructions the same code can have different meanings and lengths across [profiles](#mono-private-instructions). Select the producer explicitly.

By default, the decoder validates prefix kinds and groups them with the following opcode. The last operand stores the prefix bytes when present. `opcode_offset` identifies the actual opcode. Set `RAW_PREFIXES` for individual records. Operands distinguish signed constants, float bit patterns, variable indices, opaque metadata tokens and address targets. The borrowed `switch` table stores only little-endian relative offsets. `switch_targets` interprets every offset relative to the table end. Unresolved stack arity, including signature-dependent calls, uses `None`.

`instruction` constructs a standard instruction by code and operand. `construct` accepts an explicit profile. The encoder validates the exact width. Layout promotes short branch and leave forms when necessary. The module [method](src/method.rs) handles tiny and fat method headers and small and fat exception sections. `replace_code` accepts already laid out bytes. `rewrite` also patches retained direct branches and switches using a deterministic code-relative boundary map. The caller supplies legal new instruction widths, stack limits and metadata context.

Multi-block layout checks the final destination of each branch and every switch arm against typed instructions. A target inside a prefix group, operand or switch table returns `Context` at the referring statement, including on a sizing pass. Addresses outside typed spans and raw fragments stay under caller control. See the [placement tests](../../crates/disasm/tests/vm_bounds.rs) for prefix, promotion and wrapping examples.

The input begins at a method header or a sequence of instructions, depending on the API. For self-contained managed images, [container](src/container.rs) provides zero-heap `#![no_std]` PE32/PE32+ and ECMA-335 metadata table parsing, RVA-to-body lookup, token validation, call-site/`MethodSpec` signature resolution and local-count resolution. The optional checks below use [ECMA-335, partitions I, II and III](https://ecma-international.org/publications-and-standards/standards/ecma-335/).

## Mono private instructions

Each profile adds the assigned F0 slots from one pinned producer to the common ECMA decoder. The dates distinguish historical private maps. The standard instruction set and prefix rules remain the same across profiles.

| Rust profile | Preset | Mode | Assigned F0 slots | Source |
|---|---|---:|---:|---|
| `MONO_JUL_2002` | `mono-2002-07` | 200207 | 7 | [mono/mono e9af8130](https://github.com/mono/mono/blob/e9af813033456c0be99842ac680444cdfc38bb5a/mono/cil/opcode.def#L293-L299) |
| `MONO_MAR_2004` | `mono-2004-03` | 200403 | 12 | [mono/mono 6d80e780](https://github.com/mono/mono/blob/6d80e780be940b906044ff2777f32e73e1e3cbff/mono/cil/opcode.def) |
| `MONO_MAY_2004` | `mono-2004-05` | 200405 | 15 | [mono/mono f284ad8d](https://github.com/mono/mono/blob/f284ad8dc662c6e5dc1c68c0d08926c927d844bf/mono/cil/opcode.def#L293-L307) |
| `MONO_JUN_2018` | `mono-2018-06` | 201806 | 31 | [mono/mono 832e3122](https://github.com/mono/mono/blob/832e31227b921b383aec433d7ca161f322fa7249/mono/cil/opcode.def) |
| `MONO_SEP_2018` | `mono-2018-09` | 201809 | 30 | [mono/mono 2cee7211](https://github.com/mono/mono/blob/2cee7211900fda7f3a19171dc6f484520dce820f/mono/cil/opcode.def) |
| `MONO_612` | `mono612` | 612 | 31 | [Mono 6.12.0.182](https://github.com/mono/mono/blob/mono-6.12.0.182/mono/cil/opcode.def) |
| `MONO` | `mono900` | 900 | 34 | [dotnet/runtime 9.0.0](https://github.com/dotnet/runtime/blob/v9.0.0/src/mono/mono/cil/opcode.def) |
| `MONO_RUNTIME` | `mono-runtime-b9bafb9d` | 1000 | 35 | [dotnet/runtime b9bafb9d](https://github.com/dotnet/runtime/blob/b9bafb9d14ef9e02a3940f97164b6b231d3595bb/src/mono/mono/cil/opcode.def#L294-L330) |

Across these eight snapshots the [descriptor set](src/mono.rs) distinguishes 43 operations. Use `name_for(profile, code)` for the full wire ID or `mono::operator(profile, sub)` for the byte after F0. The latter returns the semantic operation, operand kind, normal flow and fixed stack counts when available. `name(code)` retains the original .NET 9 private assignments. `Operation::subopcode(profile)` resolves the same operation across versions. With `asm`, pass the operation and a typed argument to `mono::assemble`.

```rust
use varcha_cil::{MONO_MAY_2004, MONO_RUNTIME, mono::{self, Argument, Operation}};

let item = mono::assemble(MONO_MAY_2004, Operation::Func2, Argument::Conversion(255)).unwrap();
assert_eq!((item.code, item.advance), (0xf001, 3));
assert_eq!(mono::operator(MONO_RUNTIME, 1).unwrap().operation, Operation::Objaddr);
assert_eq!(Operation::Func2.subopcode(MONO_RUNTIME), None);
```

- F0 01 is PROC3, PROC2 or FUNC2 across the first three snapshots. These conversion helpers take an unsigned one-byte identifier, exposed as `Operand::Imm`. In later maps F0 01 means OBJADDR and takes no operand. The [May 2004 consumer](https://github.com/mono/mono/blob/f284ad8dc662c6e5dc1c68c0d08926c927d844bf/mono/mini/mini.c#L5179-L5198) reads the third byte and consumes two stack entries for FUNC2. Four-byte private values use `Operand::Index`. Token enumeration excludes these opaque runtime values.
- F0 11 and F0 12 are JIT_ATTACH and JIT_DETACH only in the June 2018 snapshot. In both 2018 maps F0 1B [pushes the last error](https://github.com/mono/mono/blob/2cee7211900fda7f3a19171dc6f484520dce820f/mono/mini/method-to-ir.c#L11362-L11371). Later it saves the error and pushes nothing. Only the pinned b9bafb9d snapshot has F0 24, [LDVIRTFTN_DELEGATE](https://github.com/dotnet/runtime/blob/b9bafb9d14ef9e02a3940f97164b6b231d3595bb/src/mono/mono/mini/method-to-ir.c#L11712-L11718).
- Flow describes ICALL and DYN_CALL as calls. [LDNATIVEOBJ](https://github.com/mono/mono/blob/f284ad8dc662c6e5dc1c68c0d08926c927d844bf/mono/mini/mini.c#L5311-L5321) falls through. In all five assigning profiles the JIT consumes two stack inputs for F0 0F DYN_CALL and pushes nothing. The handler subtracts two from the stack pointer and uses both entries as source registers. This corrects the former 612 and 900 results. The opcode tables declare zero pops and one push.

`mono::Operator::declared_stack()` and `declared_flow()` project the original opcode table. `stack` and `flow` report the effective interpretation used for instructions. `ERROR` projects to `Flow::Trap` and variable arities to `None`. Use `mono::checked_operator` to distinguish a bad profile from an unassigned slot. C exposes both sets of fields in `va_cil_mono_info` through `va_cil_mono_operator`. C++17 exposes `cil::mono_operator` and Python exposes [`cil_mono_operator`](../../bindings/python/README.md#inspect-a-cil-stack).

The [source comparison](../../tools/check_mono_jit.py) reads the following five pinned JIT consumers. Save the raw file from each link under the indicated name in one directory and run `python tools/check_mono_jit.py DIRECTORY` with the wheel installed. Windows packaging takes `--mono-jit DIRECTORY`. The check verifies the Git blob identities after CRLF normalization.

| Producer | Local copy of method-to-ir.c | Fixed stack handlers |
|---|---|---|
| [June 2018](https://github.com/mono/mono/blob/832e31227b921b383aec433d7ca161f322fa7249/mono/mini/method-to-ir.c#L11094-L11118) | `mono-june2018-method-to-ir.c` | 27 |
| [September 2018](https://github.com/mono/mono/blob/2cee7211900fda7f3a19171dc6f484520dce820f/mono/mini/method-to-ir.c#L11159-L11183) | `mono-sep2018-method-to-ir.c` | 26 |
| [Mono 6.12.0.182](https://github.com/mono/mono/blob/mono-6.12.0.182/mono/mini/method-to-ir.c#L10593-L10622) | `mono-6.12.0.182-method-to-ir.c` | 27 |
| [.NET 9.0.0](https://github.com/dotnet/runtime/blob/v9.0.0/src/mono/mono/mini/method-to-ir.c#L11535-L11564) | `v9.0.0-method-to-ir.c` | 30 |
| [dotnet/runtime b9bafb9d](https://github.com/dotnet/runtime/blob/b9bafb9d14ef9e02a3940f97164b6b231d3595bb/src/mono/mono/mini/method-to-ir.c#L11655-L11679) | `runtime-b9bafb9d-method-to-ir.c` | 31 |

Across 141 fixed handlers only DYN_CALL differs from the declared counts. The check compares explicit stack updates, including the shared pointer-load path and the exception operand consumed by RETHROW before the block ends. Each source also has two variable calls (ICALL and CALLI_EXTRA_ARG) and lacks handlers for two declared historical instructions (CISINST and CCASTCLASS). The counts exclude those four per source. No methods run.

The decoder cannot infer a dialect from the bytes. These snapshots exclude unrelated interpreter wordcode, JIT IR, unassigned marker descriptors, vendor extensions and intervening revisions with different layouts. `MethodBody::analyze_stack` and `analyze_stack_with_locals` also support Mono profiles without `RAW_PREFIXES`, succeeding when reachable instructions have fixed arities and returning `Error::Context` on reachable variable calls such as `mono_icall`. Grouped boundary checks and method editing support the private profiles.

## Typed construction

The `asm` feature provides [typed forms](src/asm.rs) for all 219 assigned ECMA opcode identities. Use `simple` for operations without explicit operands, `constant` for integer values or floating-point bit patterns and `variable` for argument and local indexes. Integer and variable builders choose the smallest applicable encoding. Use `branch` with `BranchWidth::Short` or `Long` and an absolute target. `switch` builds a borrowed table from absolute destinations and an instruction address, with four caller-provided bytes per destination. The encoder supplies the opcode and count.

The `token` builder checks metadata tags. Use `prefixed` to attach typed prefixes to an unprefixed instruction, or `prefix` to construct a standalone record in raw mode. Grouped `no.` masks must request checks applicable to the following opcode. Duplicate and incompatible prefixes are rejected. Proving that `readonly. call` refers to an array Address method or that a static virtual target is legal still requires metadata.

```rust
use varcha_cil::{DEFAULT, asm, encode, effects_with, Signature};
use varcha_core::Result;

fn example() -> Result<()> {
    let call = asm::token(DEFAULT, asm::Reference::Callvirt, 0x0a00_0002)?;
    let mut storage = [0; 6];
    let i = asm::prefixed(call, &[asm::Prefix::Constrained(0x0200_0001)], &mut storage)?;
    let mut bytes = [0; 11];
    assert_eq!(encode(&i, 0, &mut bytes)?, 11);

    // The resolved method takes one int32 argument and returns int32.
    let effects = effects_with(&i, None, None, |target| {
        assert_eq!(target.value, 0x0a00_0002);
        Ok(Some(Signature::parse(&[0x20, 1, 8, 8])?))
    })?;
    assert_eq!((effects.pop, effects.push), (Some(2), Some(1)));
    Ok(())
}
```

### Exact spellings and Mono variants

`operators(p)` enumerates every assigned instruction in wire ID order. `operator(p, code)` and `named(p, mnemonic)` look up one entry. Use `asm::select` when spelling, operand width or the dialect's private F0 meaning matters. For example, `ldarg` always uses FE 09 with a two-byte index. `ldarg.s` takes a one-byte index and `ldarg.1` takes no argument. `Operator::width` counts fixed bytes after the opcode, including the four-byte count for `switch`. The six prefixes remain in the catalog even if `standalone` is false.

| Argument | Required input |
|---|---|
| `None` | No argument |
| `Signed` | `Operand::Signed` with the requested integer width |
| `FloatBits`, `Alignment`, `Checks`, `Conversion` | `Operand::Imm` for IEEE bits, alignment, a nonzero `no.` mask, or a Mono conversion byte |
| `Variable`, `Token`, `RuntimeIndex` | `Operand::Index` for variable indexes, tagged metadata references, or four-byte private runtime values |
| `Target` | One absolute `Operand::Target`. An absent destination is an error. |
| `Switch` | One absolute `Operand::Target` per arm. An empty table is valid. |

Use the original producer profile for F0. A private runtime value never appears as a metadata token. A direct displacement is checked when encoded at its final address. A switch stores offsets relative to the end of the complete table, so pass the intended address and four storage bytes per destination. Effects read the explicit encoded operands. Grouped prefix bytes and switch table bytes each occupy a single slot. The stack counts remain separate.

### Builders and editors across languages

The C++ builders live in `varcha::cil`. C++ and Python expose the last six rows as instruction methods. Rust exports `operators`, `switch_targets` and `token_sites` at crate level. The other functions are in `asm`.

| Rust | C | C++17 | Python |
|---|---|---|---|
| `operators` | `va_cil_operators` | `operators` | `cil_operators` |
| `select` | `va_cil_select` | `select` | `cil_select` |
| `simple` / `simple_code` | `va_cil_simple` | `simple` | `cil_simple` |
| `constant` | `va_cil_constant` | `constant` | `cil_constant` |
| `variable` | `va_cil_variable` | `variable` | `cil_variable` |
| `token` / `token_code` | `va_cil_reference` | `token` | `cil_token` |
| `branch` | `va_cil_branch` | `branch` | `cil_branch` |
| `prefix` | `va_cil_raw_prefix` | `raw_prefix` | `cil_raw_prefix` |
| `switch` | `va_cil_switch` | `switch_table` | `cil_switch` |
| `switch_targets` | `va_cil_switch_targets` | `cil_switch_targets` | `cil_switch_targets` |
| `prefixes` | `va_cil_prefixes` | `cil_prefixes` | `cil_prefixes` |
| `with_switch_targets` | `va_cil_with_switch_targets` | `with_cil_switch_targets` | `with_cil_switch_targets` |
| `with_prefixes` | `va_cil_with_prefixes` | `with_cil_prefixes` | `with_cil_prefixes` |
| `token_sites` | `va_cil_token_sites` | `cil_token_sites` | `cil_token_sites` |
| `with_tokens` | `va_cil_with_tokens` | `with_cil_tokens` | `with_cil_tokens` |

Supply a wire opcode for a simple operation. Use the typed constant and variable selectors even for compact forms. C and C++ take a sign-extended 64-bit integer representation for I4 and I8. R4 and R8 take exact IEEE bits. A branch target is absolute and the encoder checks its displacement at placement. Layout may widen short branches. A fresh switch has explicit absolute targets, even when a target happens to equal a moved source address.

The prefix reader returns entries in wire order. A raw prefix counts as one entry. Use a grouped profile to replace the entire group or remove it with an empty list. The prefix editor rejects switches. The switch editor allows changing the number and order of arms. Editors retain the decoded source span so layout maps destinations at original instruction boundaries, including when a table or prefix group changes length. `advance` gives the new encoded size. A fresh instruction has no original span.

```python
from varcha import Block, Decoder, Target, assemble

table, ret = Decoder(Target.CIL, bytes.fromhex("4501000000000000002a"), ip=4096)
edited = table.with_cil_switch_targets([4105, 4105])
assert edited.cil_switch_targets() == (4105, 4105)
result = assemble([Block(8192, (edited, ret))])
assert result.data == bytes.fromhex("450200000000000000000000002a")
assert [fix.target for fix in result.fixups] == [8205, 8205]
```

In C initialize `out.size` and probe with zero capacity. On `VA_CAPACITY`, builders report required storage in bytes and getters report required entries. Short buffers remain untouched. Allocate fresh storage disjoint from all inputs and keep both the storage and any original span immutable while the resulting view or layout inputs use them. Rust borrows the corresponding slices. C++ and Python typed helpers retain the payload and source for you. Raw pointers supplied through C++ `edit()` remain caller-owned. For an edited decoded C or C++ view, original formatting reads the source span. Encode and decode the result to display the changed instruction. Python formatting normalizes edited instructions automatically.

The [C](../../consumers/examples/client.c) and [C++17](../../consumers/examples/client.cpp) consumers exercise the installed headers and library. With the wheel installed, run `python -I -m unittest discover -s bindings/python/tests -p test_cil_asm.py` from the workspace root to check all 219 identities, grouped edits, switch ownership and placement.

## Metadata and stack heights

Raw decode and exact encoding preserve opaque operands. [tokens](src/metadata.rs) checks the ECMA table and nonzero row number, including a grouped `constrained.` reference before the primary operand. User strings use #US offsets. `MethodBody::visit_tokens` visits the optional local signature, catch types, then instruction references in byte order. The visitor can reject missing rows or a MemberRef of the wrong kind. Mono-private operands remain runtime-specific. With `format`, `render_with_tokens` uses optional metadata names independently of branch symbols and falls back to hex for unknown tokens.

[Signature::parse](src/signature.rs) consumes one method signature blob without a heap length prefix. It follows II.23.2, including nested function pointers, generics, arrays, modifiers, explicit receivers and optional arguments. It also recognizes .NET's unmanaged convention and [augmented type signatures](https://github.com/dotnet/runtime/blob/main/docs/design/specs/Ecma-335-Augments.md), including pointers to TypedReference. Types may nest 64 levels and parameter counts must fit in 16 bits. Supply the actual method or call-site signature for a MethodSpec after following its link. A MethodSpec instantiation blob alone gives no call arity.

With `info`, `effects_with` resolves call-site arity, including the implicit receiver and the function pointer for `calli`. A constructor consumes its declared arguments and creates one result. `ret` uses the caller-supplied enclosing signature. `leave` consumes the incoming height. Missing context preserves known counts and leaves others unset. Resolver errors propagate.

[MethodBody::analyze_stack](src/method/stack.rs) checks grouped ECMA methods, including the static virtual profile. Provide the enclosing signature, a call-site resolver and `stack_scratch()?` bytes. For n code bytes the bound is `6*n + n.div_ceil(8)`. The returned map borrows this buffer. `height(offset)` reads a reachable instruction's incoming stack height. `maximum` and `reachable` report the peak and instruction count.

The analysis validates structural boundaries and token shapes throughout, follows reachable normal edges and seeds each handler and filter. It checks declared stack limits, argument indexes, underflow, equal join heights, return and jump depths and reachable tail calls followed by `ret`. An unresolved reachable call returns `Error::Context`. It does not establish type assignability, local bounds, access rules, jump signature equivalence, exception-region legality or arbitrary runtime-specific behavior. It never invokes a method.

## Checked method editing

Use `token_sites` to locate references in an instruction's current encoding. Each offset starts at the first prefix or opcode. `asm::with_tokens` takes all occurrences in wire order, so a grouped `constrained. callvirt` needs the constraint type followed by the method. The replacement borrows prefix storage and retains the original span for layout.

For a complete body, `MethodBody::visit_token_sites` returns offsets from the **method header**. It follows `visit_tokens` order, which can differ from offset order. Supply the optional local signature first, catch types in section order next and code references last. `MethodBody::replace_tokens` validates boundaries and the tag and row shape of every old and new occurrence before writing. It uses one scratch bit per code byte and preserves padding, branches, exception ranges and all unrelated bytes. The C functions are `va_cil_method_token_sites` and `va_cil_method_replace_tokens`. The C++ and Python wrappers provide `token_sites` and `replace_tokens` on a method. Callers must resolve rows and verify stack effects against the new signatures. These operations do not change metadata tables.

The default profile applies the ECMA prefix rules. The `dotnet-static-virtual` preset adds `STATIC_VIRTUAL` for `constrained. call` and `constrained. ldftn` as documented in [Microsoft's ECMA-335 augmentations](https://github.com/dotnet/runtime/blob/main/docs/design/specs/Ecma-335-Augments.md). The corpus contains 30 methods with the extended call pattern. Use this profile for those methods. `RAW_PREFIXES` is incompatible with grouped boundary checks.

[MethodBody::validate](src/method/checked.rs) takes one scratch bit per code byte and checks every grouped instruction, direct target, switch arm, protected region, filter and handler boundary. `replace_checked` checks the source, offset map and proposed result. Query `replacement_scratch` first. The methods are allocator-free. The C, C++17 and Python wrappers allocate their own scratch buffers.

- Use `BranchHandling::Placed` when providing the final displacements or removing a transfer. The map must contain all original exception boundaries, including filter starts.
- Use `BranchHandling::Remap` to patch branches, leave instructions and switch tables. Map every original site and destination as well as the exception boundaries. New transfers must already contain final displacements. Choose widths before remapping.

Both editing paths preserve the original stack limit. Parse the rewritten body and run `analyze_stack` separately to check its heights against that limit. The [container comparison](../../tools/check_containers.py) wraps PEReader code slices in synthetic fat headers with no exception clauses and inserts a leading nop. It checks all 3,056 methods against the original physical opcode boundaries. [Separate tests](tests/body.rs) exercise section alignment, filters, small and fat clauses.

## Evidence

With an installed package, .NET SDK 10 and runtime 10.0.13, run the [operator comparison](../../tools/check_cil_operators.py) with the two `opcode.def` files and the historical research directory used by `check_mono.py`.

```text
python tools/check_cil_operators.py mono-6.12.0.182/opcode.def v9.0.0/opcode.def ../fNET/research
```

The [independent encoder](tests/operators.cs) uses .NET's [InstructionEncoder](https://github.com/dotnet/runtime/blob/v10.0.13/src/libraries/System.Reflection.Metadata/src/System/Reflection/Metadata/Ecma335/Encoding/InstructionEncoder.cs) and label fixups for 218 standard opcodes. Reflection.Emit omits [ECMA-335 III.2.2 `no.`](https://github.com/stakx/ecma-335/blob/master/docs/iii.2.2-no.md), checked separately with two masks against the standard and the Mono listings. Two witnesses per profile-local identity cover the nine standard maps and 195 private assignments across eight Mono snapshots, giving 4,332 selection, encoding and placement comparisons. A second operand value changes 819 encodings. The [C](../../consumers/examples/client.c) and [C++17](../../consumers/examples/client.cpp) clients also construct every profile-local identity.

The [container comparison](../../tools/check_containers.py) rebuilds 65,861 grouped instructions from 66,130 PEReader records, checks 40 switches and compares 18,888 in-place token replacements with expected byte positions. The nine-assembly comparison below verifies every original reference position and the bytes after synthetic replacement. No fixture or edited code executes.

The [installed-package check](../../tools/check_cil.py) reads the Mono 6.12 and .NET 9 `opcode.def` files, verifies their Git blob IDs and compares raw-prefix identity, instruction length, partial input status, stack arity, pristine replay and construction through the Python and C bindings. It checks every single-byte and FE/F0 slot, treating FE and F0 as escape bytes. Prefix markers, unused slots and the internal ILLEGAL and ENDMAC markers do not add instruction forms. The check uses zero operands except for `unaligned.` and uses an empty switch. The runtime corpus below exercises nonzero operands and real switch tables.

The [standalone Mono comparison](examples/verify_mono.rs) checks the other six F0 maps using the local fNET research checkout and Git. Run `cargo run --frozen -p varcha-cil --all-features --example verify_mono -- ../fNET/research` from the workspace. It verifies source blob IDs after line-ending normalization, reads five opcode listings and either `mono-opcode-history-audit.tsv` (`6b76a425625a981de375b49146f8663f893b13f9`) or the upstream `mono-june2018-opcode.def` (`ecf7e26c4090198c4176a3d4dd277ccb42a0ab57`, `mono/mono` `832e31227b921b383aec433d7ca161f322fa7249`), and checks 1,536 private slots. For `mono/mono` `2cee7211900fda7f3a19171dc6f484525dce820f` (`mono-legacy-getter-opcode.def`), the exact upstream Git blob is `99e7be8195aeb5ff1878522120069c9a652919ed`; the previously pinned `ff5973b4d93925255390ed7a5c755f06ef22bc76` differs solely by one extra trailing newline. The 130 assigned profile and opcode pairs use nonzero payloads where applicable. Checks include names, operand shapes, stack counts and flow with the documented exceptions, partial input, encoding and typed selection. The remaining 1,406 slots must be rejected. [Offline tests](tests/mono.rs) check all eight profiles, grouped method boundaries and colliding assignments. Neither check executes a method.

With the wheel installed, run `python -I tools/check_mono.py ../fNET/research` to repeat these six comparisons through the Python and C interfaces. The [binding checker](../../tools/check_mono.py) also verifies preset selection, default text, empty ECMA token lists, metadata-aware effects and construction through the generic instruction API.

The callee-side [ret](https://learn.microsoft.com/en-us/dotnet/api/system.reflection.emit.opcodes.ret) and [newobj](https://learn.microsoft.com/en-us/dotnet/api/system.reflection.emit.opcodes.newobj) have unknown input counts without signatures. They push zero and one item respectively. [Leave](https://learn.microsoft.com/en-us/dotnet/api/system.reflection.emit.opcodes.leave) clears the incoming stack, so the input count depends on its current height even though the opcode listing shows zero explicit pops. These conventions apply to ordinary control flow without exceptions.

Run `cargo test -p varcha-cil --all-features`. The suite checks all 219 assigned ECMA identities for simple construction and truncation, private opcode slots, prefix grouping, large switch operands, branch relaxation and method repair. For a separate PEReader corpus, set `CIL_CORPUS` to the directory containing `reflection-opcodes.tsv` and the runtime fixtures and run `cargo test -p varcha-cil --all-features --test reference -- --ignored`. The comparison covers boundaries, IDs, numeric operands, targets and byte re-encoding for 66,130 instructions across 3,056 methods including 40 switches.

[Reflection.Emit](tests/emit.cs) supplies independent direct, indirect, constructor/virtual and switch examples. Run `cargo test -p varcha-cil --all-features --test emit -- --include-ignored` with a .NET 10 SDK to compare freshly emitted bytes, resolved signatures and declared stack limits. The default tests retain the four .NET 10.0.13 cases. The observed constructor example peaks at two slots within ILGenerator's conservative limit of three.

The [independent PEReader and OpCodes comparison](../../tools/cil_reference/README.md) covers 177,000 signatures, 142,424 bodies, 7,433 exception clauses, 894,963 metadata references and 2,807,462 grouped instruction heights across nine Windows .NET 6, 8 and 10 assemblies, and 104,612 signatures, 83,321 bodies, 5,073 exception clauses, 572,339 metadata references and 1,705,032 reachable grouped instruction heights (from 1,709,793 physical instructions) across seven Linux x64 .NET 10.0.16 assemblies (SDK 10.0.405). [FORMS.psv](FORMS.psv) and [tests/form_identity.rs](tests/form_identity.rs) provide an append-only identity lock for all 219 standard ECMA-335 opcodes and all 195 profile-local Mono `F0` assignments (414 rows total). [Negative cases](tests/stack.rs) cover joins, limits, local bounds, missing context, dead code, Mono profiles and malformed transfers.

## PE container, compact records, block assembly and live execution

- **Container and signature resolution (`src/container.rs`, `src/signature.rs`):** Zero-heap `#![no_std]` `Metadata` (`BSJB`, `#~`, `#Strings`, `#US`, `#GUID`, `#Blob`, all 45 standard ECMA-335 II.22 tables plus Portable PDB `0x30..=0x37`, typed `TypeRef`/`TypeDef`/`FieldDef`/`MethodDef`/`MemberRef`/`MethodSpec`/`StandAloneSig`/`TypeSpec` accessors, `validate_token`, `resolve_call_signature`, `resolve_local_count`, `token_name`) and `PeImage` (PE32/PE32+ section scanner with no fixed section cap, CLI header, `rva_to_offset`, `method_body`, `method_def_body`, `analyze_method`). Signature validators add `LocalSignature::parse` (`0x07`), `Signature::parse_local_count`, `validate_field_signature` (`0x06`), `validate_type_spec`, and `parse_method_spec_arity` (`0x0a`). [tests/container.rs](tests/container.rs) checks offline fixtures and seven Linux `.NET 10.0.16` runtime assemblies (`49,229` methods, `46,967` bodies, `10,313` local signatures, `249,501` validated tokens, `46,967` `PeImage::analyze_method` checks, zero mismatches).
- **Local bounds and Mono stack analysis (`src/method/stack.rs`):** `MethodBody::analyze_stack_with_locals` validates `ldloc*`/`stloc*`/`ldloca*` indices against declared locals (and `analyze_stack` enforces zero locals on tiny headers and fat headers with `local_signature == 0`), and supports all valid Mono profiles without `RAW_PREFIXES`.
- **Compact streams, owned records and `exact` (`src/compact.rs`, `src/inst.rs`, `src/lib.rs`):** `CompactDecoder` and 32-byte `CompactInstruction<'a>` cover every ECMA-335 and Mono instruction including grouped prefixes and multi-arm `switch`. Owned 32-byte `Inst` (`to_bits`, `from_bits`, `next_ip`, `operand_count`, `format_inst`, `encode_inst`, `to_instruction`, `from_instruction`, `CilInstText`, `cil_effects`) packs every non-`switch` instruction and its wire-order prefix group (`switch` returns `Error::Unsupported`). `from_bits` validates every field (unused high bits, profile tag, non-`switch` opcode/dialect/`RAW_PREFIXES`, `flow`, contiguous prefix slots, payload fields, lengths and canonical scalar operands). `cil::exact` (and `va_exact` on `VA_CIL`) validates current fields and detaches source bytes. `Snapshot` and `Decoder::try_snapshot` / `CompactStream::try_snapshot` retain CIL instructions up to 15 bytes and return `Error::Unsupported` without advancing on larger ones. `diagnose` supplies bounded prefix evidence up to 32 bytes. [tests/records.rs](tests/records.rs) exercises all 414 locked forms across nine profiles and four option sets at every byte split, plus 12 prefix permutations, `switch` tables and `to_bits`/`from_bits` bit-flip rejections; [crates/disasm/tests/cil_streams.rs](../../crates/disasm/tests/cil_streams.rs) checks all 10 CIL presets across every byte cut.
- **Partition III type verification (`src/method/verify.rs`, `src/signature.rs`, `src/container.rs`):** Zero-heap `#![no_std]` `VerifyMode::{Valid, Verifiable}`, `MethodBody::verify_scratch` (stack capacity bounded by `max_stack.min(code.len() + 1)`), `Metadata::verify_method_body` and `PeImage::verify_method` track 4-byte `StackType` categories across CFG joins and exception handlers using zero-allocation signature and generic substitution cursors (`TypeDef` binary search, enum underlying types, `TypeSpec`/`MethodSpec` substitution, Mono `0xf0xx` ops), and enforce ECMA-335 Partition I.12.4.2.7, I.12.4.2.8 & Partition III exception-clause geometry (disjoint try/filter/handler spans, lexical `endfilter` termination, pairwise nesting, `Catch` type-token validation and handler seeding) and control-flow containment (`ret`/`jmp`/`tail.` forbidden inside regions, `endfinally`/`endfilter`/`rethrow` enclosing-region and stack checks, `leave` vs normal edge boundary rules). `VerifyMode::Valid` checks execution-engine stack-type validity (allowing `[SkipLocalsInit]`, unsafe pointer ops and `Ptr`/`NativeInt` arithmetic used in CoreLib); `VerifyMode::Verifiable` additionally requires `init_locals == true` when locals are declared and rejects unverifiable instructions, pointer/byref reinterpretation, and value-type `Catch` clauses. [tests/verify.rs](tests/verify.rs) sweeps all `46,967` method bodies across seven Linux `.NET 10.0.16` runtime assemblies (`Valid`: `0` failures; `Verifiable`: `36,292` verifiable, `10,675` unverifiable) and confirms live CoreCLR 10.0.16 throws `System.InvalidProgramException` on all 9 negative type-corruption cases and all 15 negative EH geometry/containment cases.
- **Label-aware block assembly (`crates/disasm/src/cil_asm.rs`):** `varcha::cil::Assembler` (`BlockAssembler`), C++17 `varcha::cil::assembler`, and Python `CilAssembler` provide label-bound branching with automatic short-to-long widening, typed constants/variables/tokens/prefixes/Mono ops, and `va_check_item` validation.
- **Bindings (additive within C ABI 8):** Adds `va_cil_parse_local_signature`, `va_cil_pe_methods`, `va_cil_pe_method_body`, `va_cil_pe_token_name`, `va_cil_pe_analyze_method`, `va_cil_pe_verify_method`, `va_cil_analyze_stack_locals`, `va_cil_method_def`, `va_cil_decode` and `va_cil_inst_{header,operands,mnemonic,expand,pack,format,encode}`, wrapped in C++17 (`cil::parse_local_signature`, `cil_pe`, `cil_pe::verify_method`, `cil_method::analyze_stack(..., local_count)`, `cil_inst`, `cil::{header,operands,mnemonic,expand,pack,format,encode}`, `decoder::decode_cil`) and Python (`cil_parse_local_signature`, `CilMethodInfo`, `CilPeImage`, `CilPeImage.verify_method`, `CilMethod.analyze_stack(..., locals=...)`, `CilInst`, `Decoder.decode_cil`, `Instruction.cil_pack`).
- **Live `.NET 10.0.16` execution ([tests/execute.rs](tests/execute.rs)):** Builds a `net10.0` assembly, rewrites `Arith` (`replace_checked(Remap)` widening a short branch across 140 `nop`s), `Dispatch` (`switch` resized from 4 to 5 arms), `Caller` (`replace_tokens` redirecting a `call` and `ldstr`), and `AssembledEh` (rebuilt via `cil::asm` with a local variable and `try`/`filter`/`catch`/`finally` EH table), verifies `PeImage::analyze_method` on all rewritten bodies (plus a `STATIC_VIRTUAL` constrained call check), runs `dotnet` on the modified assembly, and asserts exit code 0 and expected stdout.

## Benchmarks

On `rustbox` (23 December 2026, P-core 3 `nice -20`), across `cil-ecma`, `cil-mono` and 627,055-insn `.NET 10.0.16` `System.Private.CoreLib.dll`: `varcha-compact` runs in `8.21–15.93` ns/insn (**0.52–0.59×** `fNET`, **0.56–0.65×** `cildec` on ECMA-335 and CoreLib) and full PE parse + IL walk runs at `11.61` vs `13.79` ns/insn (**0.84×** `cildec`, `2,040.0` MB/s). See [benchmarks/vm/README.md](../../benchmarks/vm/README.md#cil-median-nsinsn-net-10016-systemprivatecorelibdll).
