//! Internal declarative macros for 10-target feature-gated dispatch.

macro_rules! target_match {
    ($target:expr, { $(($name:ident, $feat:literal) => $body:expr),+ $(,)? }, _ => $fallback:expr $(,)?) => {
        match $target {
            $(
                #[cfg(feature = $feat)]
                Target::$name => $body,
            )+
            _ => $fallback,
        }
    };
}

macro_rules! each_target {
    ($macro:ident) => {
        $macro!(
            (X86, x86, "x86"),
            (Arm, arm, "arm"),
            (Mips, mips, "mips"),
            (Power, power, "power"),
            (Cil, cil, "cil"),
            (Evm, evm, "evm"),
            (Lua, lua, "lua"),
            (CPython, cpython, "cpython"),
            (Wasm, wasm, "wasm"),
            (Riscv, riscv, "riscv"),
        )
    };
}
