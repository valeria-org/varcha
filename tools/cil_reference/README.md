# Live CIL metadata comparison

This optional check compares Varcha with the .NET SDK's PEReader, signature decoder and System.Reflection.Emit opcode descriptors. It reads local managed PE files as data. It does not load the inspected assemblies into the runtime, invoke their methods or save their bytes as fixtures.

## Running the comparison

Use Rust with Cargo and a .NET 10 SDK on PATH. The Rust executable depends only on the two local crates. The C# helper uses the .NET base class library. From the Varcha root, supply one or more managed assemblies with CIL bodies.

```sh
cargo run --release --locked --manifest-path tools/cil_reference/Cargo.toml -- path/to/assembly.dll
```

The executable builds the helper under `target/cil_reference` and reads its binary output over a pipe, one assembly at a time. Cargo uses the standalone package's own target directory unless `CARGO_TARGET_DIR` is set. Both build locations are ignored by Git. The tool exits unsuccessfully on a discrepancy. Keep the assembly path and the reported metadata token or method-relative IL offset when investigating.

The following PowerShell command selects the nine files used for the recorded comparison. Adjust the installed runtime paths as needed. Assemblies can be from earlier runtimes even though the helper targets .NET 10.

```powershell
$base = Join-Path $env:ProgramFiles "dotnet/shared/Microsoft.NETCore.App"
$runtime = Join-Path $base "10.0.13"
$files = @(
    "$base/6.0.36/System.Private.CoreLib.dll"
    "$base/8.0.32/System.Private.CoreLib.dll"
    "$runtime/System.Private.CoreLib.dll"
    "$runtime/System.Private.Xml.dll"
    "$runtime/System.Text.Json.dll"
    "$runtime/System.Linq.Expressions.dll"
    "$runtime/System.Data.Common.dll"
    "$runtime/System.Security.Cryptography.dll"
    "$runtime/System.Private.DataContractSerialization.dll"
)
cargo run --release --locked --manifest-path tools/cil_reference/Cargo.toml -- @files
```

## Checks

The Rust driver also checks token byte offsets in the original method, including the local signature, catch entries and grouped prefixes. PEReader supplies the physical instruction boundaries and exception order. The test substitutes synthetic row values within each original table and verifies the entire method byte for byte, including unchanged padding. It never writes the result back to a managed assembly.

- [Reader.cs](Reader.cs) asks .NET to decode MethodDef, method MemberRef and standalone method signatures. It follows MethodSpec records to their generic declarations for arity. Its type provider distinguishes void from a returned value. The comparison includes parameter counts, implicit and explicit receivers and return presence.
- It extracts each method's physical header, local signature token, IL and exception regions directly from the PE. It walks the IL with `OpCodes` operand descriptors. It checks row bounds, distinguishes field and method MemberRefs, and resolves user strings through the metadata reader.
- The [Rust driver](src/main.rs) compares raw instruction boundaries, opcode IDs, token roles, values and normal-path stack effects. It re-encodes every physical instruction and compares the full code buffer. Variable stack effects use the independently decoded signatures. The grouped comparison uses `STATIC_VIRTUAL` to include modern .NET constrained calls.
- A separate queue traversal in the C# helper calculates stack heights from the physical opcodes, branch and switch displacements, resolved signatures, and catch, filter, finally and fault entries. Prefixes are zero-effect instructions in this traversal. The helper publishes a height at the first instruction of each group. Varcha must match every reachable height, the absence of heights at interior offsets, the peak and the reachable count.

## Recorded scope

The nine Windows x64 assemblies above matched with .NET SDK 10.0.402. Counts are per assembly and include common methods shared across runtime versions.

| Measurement | Matched |
|---|---:|
| MethodDef signatures | 150,430 |
| Method MemberRef signatures | 26,526 |
| Standalone method signatures | 44 |
| Total signatures | 177,000 |
| MethodSpec links | 12,077 |
| Method bodies | 142,424 |
| Exception clauses | 7,433 |
| Physical instructions | 2,816,234 |
| Grouped instructions, all reachable in this sample | 2,807,462 |
| Metadata references including locals and catch types | 894,963 |
| call and callvirt | 469,308 |
| calli | 67 |
| newobj | 49,590 |
| ret | 172,967 |

The seven .NET 10 assemblies were also verified on Linux x64 with .NET SDK 10.0.405 (runtime 10.0.16), with zero signature errors and zero stack errors:

| Measurement | Matched |
|---|---:|
| MethodDef signatures | 87,243 |
| Method MemberRef signatures | 17,352 |
| Standalone method signatures | 17 |
| Total signatures | 104,612 |
| MethodSpec links | 7,175 |
| Method bodies | 83,321 |
| Exception clauses | 5,073 |
| Physical instructions | 1,709,793 |
| Grouped instructions, all reachable in this sample | 1,705,032 |
| Metadata references including locals and catch types | 572,339 |
| call and callvirt | 305,085 |
| calli | 33 |
| newobj | 28,442 |
| ret | 101,895 |

This is a positive corpus comparison. It skips methods without an IL body and relies on well-formed metadata. It tests stack height and signature arity without verifying assignability, generic constraints, exception nesting legality, local variable types or execution behavior. The backend tests cover malformed inputs and unreachable code separately.
