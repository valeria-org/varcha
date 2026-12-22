# Disabled work in progress

The active [release scope](STATUS.md) covers all 10 targets under C ABI 10: x86 (`1`), Arm (`2`, A64, A32 and T32 including Thumb-16 and Armv8.1-M MVE/Mainline), MIPS (`3`, standard, microMIPS, MIPS16e and MIPS16e2), Power (`4`, classic, POWER10 prefixed and VLE), EVM (`5`, legacy and EOF), Lua (`6`, PUC 5.1–5.4 and LuaJIT v2), CPython (`7`, 3.11/3.12), WebAssembly (`8`), CIL (`9`, ECMA-335 and Mono `F0`), and RISC-V (`10`, RV32/RV64). Zero dormant backends or reserved target IDs remain in `1..=10`.

All 14 workspace crates are active in [Cargo.toml](Cargo.toml). Earlier development evidence and historical archives remain where applicable outside the active build; `bindings/c/wip/`, `bindings/cpp/wip/`, `bindings/python/wip/`, and `consumers/wip/` have been merged into the active ABI 10 headers, libraries, wrappers, and tests and removed.

All 10 target IDs `1..=10` are active under ABI 10 across Rust, C, C++17, and Python.
