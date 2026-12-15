//! Standalone x86-64 experiment for SHLD and SHRD with a masked count of
//! zero. No engine linkage or dynamic code.
//! Run with rustc --edition 2024 -O tools/check_shld_zero.rs -o target/check_shld_zero
//! and pin it to the cores under test, for example
//! `(ulimit -c 0; taskset -c 8 target/check_shld_zero)`. The limit keeps the
//! deliberately faulting child processes from writing core files.
//!
//! The SDM calls a masked count of zero "no operation" and leaves the flags
//! unchanged. The program checks what happens to the destination:
//! * A 32-bit register destination in 64-bit mode starts with bits 63:32
//!   set. The program prints RSI after counts 0, 32 (masked to 0), CL = 0
//!   and 1, and after SHL with a zero count for comparison.
//! * RFLAGS is loaded once with every status flag set and once with all of
//!   them clear. The status flags are printed after each instruction.
//! * In a child process, a memory destination in a read-only static is
//!   shifted by 0 and by 1. The child faults if the instruction writes. A
//!   plain load from the same address is the control.
//!
//! See backends/x86/EFFECTS.md#double-shifts-by-zero-and-vex-gather-destinations.
use std::arch::asm;
use std::process::Command;

/// CF, PF, AF, ZF, SF and OF.
const STATUS: u64 = 0x8d5;
const RSI: u64 = 0xdead_beef_1234_5678;
static READ_ONLY: u32 = 0x1122_3344;

/// Run one register form with RFLAGS preloaded. Returns RSI and the status
/// flags afterwards.
macro_rules! register {
    ($insn:literal, $ecx:expr, $flags:expr) => {{
        let (mut rsi, mut flags) = (RSI, $flags | 2);
        unsafe {
            asm!(
                "push {f}",
                "popfq",
                $insn,
                "pushfq",
                "pop {f}",
                f = inout(reg) flags,
                inout("rsi") rsi,
                inout("ecx") $ecx => _,
            );
        }
        (rsi, flags & STATUS)
    }};
}

macro_rules! row {
    ($name:literal, $insn:literal, $ecx:expr) => {{
        let (rsi, set) = register!($insn, $ecx, STATUS);
        let (_, clear) = register!($insn, $ecx, 0);
        println!(
            "{:22} RSI {rsi:#018x}  status after {set:#05x} / {clear:#05x}",
            $name
        );
    }};
}

/// Child side: run one memory form on the read-only static.
fn memory_form(case: &str) {
    let p = &raw const READ_ONLY;
    unsafe {
        match case {
            "shld0" => asm!("shld dword ptr [{p}], ecx, 0", p = in(reg) p, in("ecx") 1u32),
            "shrd0" => asm!("shrd dword ptr [{p}], ecx, 0", p = in(reg) p, in("ecx") 1u32),
            "shld1" => asm!("shld dword ptr [{p}], ecx, 1", p = in(reg) p, in("ecx") 1u32),
            "load" => asm!("mov ecx, dword ptr [{p}]", p = in(reg) p, out("ecx") _),
            _ => panic!("unknown case {case}"),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let [_, flag, case] = &args[..]
        && flag == "--child"
    {
        memory_form(case);
        return;
    }
    println!("RSI before {RSI:#018x}, status flags loaded as {STATUS:#05x} / 0x000");
    let ecx = 0x9abc_def0u32;
    row!("shld esi, ecx, 0", "shld esi, ecx, 0", ecx);
    row!("shld esi, ecx, 32", "shld esi, ecx, 32", ecx);
    row!("shrd esi, ecx, 0", "shrd esi, ecx, 0", ecx);
    row!("shld esi, ecx, cl=0", "shld esi, ecx, cl", 0u32);
    row!("shld rsi, rcx, 0", "shld rsi, rcx, 0", ecx);
    row!("shl esi, 0", "shl esi, 0", ecx);
    row!("shld esi, ecx, 1", "shld esi, ecx, 1", ecx);
    let exe = std::env::current_exe().unwrap();
    for case in ["shld0", "shrd0", "shld1", "load"] {
        let status = Command::new(&exe).args(["--child", case]).status().unwrap();
        if status.success() {
            println!("read-only memory {case:6} completes");
        } else {
            println!("read-only memory {case:6} faults ({status})");
        }
    }
}
