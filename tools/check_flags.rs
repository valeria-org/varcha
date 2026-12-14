//! Standalone x86-64 arithmetic experiment. No engine linkage or dynamic code.
//! Run with rustc --edition 2024 -O tools/check_flags.rs -o target/check_flags.exe
//! `--zf-destination` tests the alternative product hypothesis in which ZF
//! reports a zero destination (see coverage/x86-ultra7-265.md).
use std::arch::{
    asm,
    x86_64::{__cpuid, __cpuid_count},
};

const PF: u8 = 4;
const AF: u8 = 16;
const ZF: u8 = 64;
const SF: u8 = 128;
const UNDEFINED: u8 = PF | AF | ZF | SF;
const SAMPLES: [u64; 22] = [
    0,
    1,
    2,
    3,
    0x7f,
    0x80,
    0xff,
    0x100,
    0x7fff,
    0x8000,
    0xffff,
    0x10000,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0x1_0000_0000,
    i64::MAX as u64,
    1 << 63,
    u64::MAX,
    u64::MAX - 1,
    0xaaaa_aaaa_aaaa_aaaa,
    0x5555_5555_5555_5555,
];

struct Record {
    name: &'static str,
    zf_destination: bool,
    trials: u64,
    mismatches: u64,
    hash: u64,
}

impl Record {
    fn new(name: &'static str, zf_destination: bool) -> Self {
        Self {
            name,
            zf_destination,
            trials: 0,
            mismatches: 0,
            hash: 0xcbf29ce484222325,
        }
    }
    fn observe(&mut self, actual: u8, expected: u8) {
        self.trials += 1;
        self.mismatches += u64::from(actual != expected);
        self.hash = (self.hash ^ u64::from(actual)).wrapping_mul(0x100000001b3);
    }
    fn product(&mut self, ax: u16, result: u64, width: u8) {
        // Independent hypothesis for the reported Coffee Lake environment.
        // Compare only the four architecturally unspecified flags.
        let mut predicted = if result & (1 << (width - 1)) != 0 {
            SF
        } else {
            0
        };
        if (result as u8).count_ones().is_multiple_of(2) {
            predicted |= PF;
        }
        // The alternative: ZF set exactly when the destination is zero.
        if self.zf_destination && result & (u64::MAX >> (64 - width)) == 0 {
            predicted |= ZF;
        }
        self.observe((ax >> 8) as u8 & UNDEFINED, predicted);
    }
    fn shift(&mut self, ax: u16, prior: u8, count: u8, mask: u8) {
        self.observe(
            (ax >> 8) as u8 & AF,
            if count & mask == 0 { prior & AF } else { 0 },
        );
    }
}

fn main() {
    // CPUID is mandatory on x86-64. Check long-mode LAHF and SAHF first.
    assert!(__cpuid(0x8000_0000).eax >= 0x8000_0001 && __cpuid(0x8000_0001).ecx & 1 != 0);
    let id = __cpuid(1);
    eprintln!("CPUID.1 EAX={:08x}, hypervisor={}", id.eax, id.ecx >> 31);
    // Leaf 1A names the core type of a hybrid processor: 0x40 for a Core
    // and 0x20 for an Atom core. Pin the process to one core to read it.
    if __cpuid(0).eax >= 0x1a && __cpuid_count(7, 0).edx & (1 << 15) != 0 {
        eprintln!("CPUID.1A EAX={:08x}", __cpuid_count(0x1a, 0).eax);
    }
    let z = std::env::args().any(|a| a == "--zf-destination");
    let mut mul8 = Record::new("mul dl", z);
    let mut imul16 = Record::new("imul cx/dx", z);
    let mut imul32 = Record::new("imul ecx/edx", z);
    let mut imul64 = Record::new("imul rcx/rdx", z);
    let mut shl16 = Record::new("shl dx/cl", z);
    let mut shl32 = Record::new("shl edx/cl", z);
    let mut shl64 = Record::new("shl rdx/cl", z);
    let mut memory = Record::new("shl word ptr [r8]/cl", z);

    for prior in (0u8..=255).filter(|v| v & !UNDEFINED == 0) {
        let start = u16::from(prior) << 8;
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                let out: u16;
                // SAFETY: Fixed register-only arithmetic with explicit inputs and
                // outputs. SAHF installs the four incoming bits, LAHF captures them.
                unsafe {
                    asm!("sahf", "mul dl", "lahf", inout("ax") start | u16::from(a) => out,
                         in("dl") b, options(nomem, nostack));
                }
                mul8.product(out, u64::from(a) * u64::from(b), 8);
            }
        }
        for a in SAMPLES {
            for b in SAMPLES {
                let (r16, r32, r64): (u16, u16, u16);
                // SAFETY: Fixed register-only signed multiplication. All modified
                // registers are outputs. Rust models the status flags as clobbered.
                unsafe {
                    asm!("sahf", "imul cx, dx", "lahf", inout("ax") start => r16,
                         inout("rcx") a => _, in("rdx") b, options(nomem, nostack));
                    asm!("sahf", "imul ecx, edx", "lahf", inout("ax") start => r32,
                         inout("rcx") a => _, in("rdx") b, options(nomem, nostack));
                    asm!("sahf", "imul rcx, rdx", "lahf", inout("ax") start => r64,
                         inout("rcx") a => _, in("rdx") b, options(nomem, nostack));
                }
                let product = a.wrapping_mul(b);
                imul16.product(r16, product, 16);
                imul32.product(r32, product, 32);
                imul64.product(r64, product, 64);
            }
            for cl in 0..=255u8 {
                let (r16, r32, r64, mem): (u16, u16, u16, u16);
                let mut word = a as u16;
                // SAFETY: Each block writes just the listed outputs. The memory
                // form uses a live, exclusively borrowed two-byte stack object.
                unsafe {
                    asm!("sahf", "shl dx, cl", "lahf", inout("ax") start => r16,
                         inout("rdx") a => _, in("cl") cl, options(nomem, nostack));
                    asm!("sahf", "shl edx, cl", "lahf", inout("ax") start => r32,
                         inout("rdx") a => _, in("cl") cl, options(nomem, nostack));
                    asm!("sahf", "shl rdx, cl", "lahf", inout("ax") start => r64,
                         inout("rdx") a => _, in("cl") cl, options(nomem, nostack));
                    asm!("sahf", "shl word ptr [r8], cl", "lahf", inout("ax") start => mem,
                         in("r8") &mut word, in("cl") cl, options(nostack));
                }
                assert_eq!(word, ((a as u16 as u32) << (cl & 31)) as u16);
                shl16.shift(r16, prior, cl, 31);
                shl32.shift(r32, prior, cl, 31);
                shl64.shift(r64, prior, cl, 63);
                memory.shift(mem, prior, cl, 31);
            }
        }
    }
    println!("form,trials,mismatches,fnv64");
    let mut differences = 0;
    for r in [mul8, imul16, imul32, imul64, shl16, shl32, shl64, memory] {
        println!("{},{},{},{:016x}", r.name, r.trials, r.mismatches, r.hash);
        differences += r.mismatches;
    }
    if differences != 0 {
        std::process::exit(1);
    }
}
