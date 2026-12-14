//! Standalone MXCSR experiment. No engine linkage or dynamic code.
//! Run with rustc --edition 2024 -O tools/check_mxcsr.rs -o target/check_mxcsr
//!
//! Each listed SSE, SSE2, SSE3, SSE4.1, FMA, F16C and AVX-NE-CONVERT form
//! runs on special operands under the four RC values with DAZ and FTZ clear
//! or set, always with every exception masked. CPUID is checked before a
//! group runs, and a group the processor lacks is skipped. For each form the
//! program prints the union of the exception flags set, and whether the
//! result or the flags depend on RC, on DAZ and on FTZ. The MXCSR of the
//! surrounding code is saved and restored inside each assembly block. See
//! coverage/x86-ultra7-265.md and the `measured_mxcsr` regression in
//! backends/x86/tests/fp_state.rs.
use std::arch::{
    asm,
    x86_64::{__cpuid, __cpuid_count},
};

const NAMES: [&str; 6] = ["IE", "DE", "ZE", "OE", "UE", "PE"];
const MASKED: u32 = 0x1f80;
const DAZ: u32 = 1 << 6;
const FTZ: u32 = 1 << 15;

type Block = [u8; 32];
type Run = fn(&Block, &Block, u32) -> (Block, u32);
/// A CPUID-gated group: its name, whether the processor has it and its forms.
type Group<'a> = (&'a str, bool, &'a [(&'a str, Run, Data)]);

/// One instruction between a load of xmm0 (or ymm0) from `a` and of the
/// source from `b`, and a store of xmm0 to the result. `ldmxcsr` installs the
/// control word under test and `stmxcsr` reads the flags back.
macro_rules! form {
    // xmm0 <- a, xmm1 <- b.
    (xmm $name:ident, $insn:literal) => {
        fn $name(a: &Block, b: &Block, csr: u32) -> (Block, u32) {
            let mut r = [0u8; 32];
            let mut m = [csr, 0];
            // SAFETY: SSE/AVX register arithmetic on the three local buffers.
            // MXCSR is saved first and restored last.
            unsafe {
                asm!(
                    "stmxcsr [{m} + 4]", "ldmxcsr [{m}]",
                    "movups xmm0, [{a}]", "movups xmm1, [{b}]",
                    $insn,
                    "movups [{r}], xmm0",
                    "stmxcsr [{m}]", "ldmxcsr [{m} + 4]",
                    a = in(reg) a.as_ptr(), b = in(reg) b.as_ptr(),
                    r = in(reg) r.as_mut_ptr(), m = in(reg) m.as_mut_ptr(),
                    out("xmm0") _, out("xmm1") _, options(nostack),
                );
            }
            (r, m[0])
        }
    };
    // The EFLAGS result of a comparison: LAHF and SETO.
    (flags $name:ident, $insn:literal) => {
        fn $name(a: &Block, b: &Block, csr: u32) -> (Block, u32) {
            let mut r = [0u8; 32];
            let mut m = [csr, 0];
            // SAFETY: as above; AX is clobbered by LAHF.
            unsafe {
                asm!(
                    "stmxcsr [{m} + 4]", "ldmxcsr [{m}]",
                    "movups xmm0, [{a}]", "movups xmm1, [{b}]",
                    $insn,
                    "lahf", "seto al", "mov [{r}], ax",
                    "stmxcsr [{m}]", "ldmxcsr [{m} + 4]",
                    a = in(reg) a.as_ptr(), b = in(reg) b.as_ptr(),
                    r = in(reg) r.as_mut_ptr(), m = in(reg) m.as_mut_ptr(),
                    out("ax") _, out("xmm0") _, out("xmm1") _, options(nostack),
                );
            }
            (r, m[0])
        }
    };
    // A general-purpose source: rax <- b.
    (gpr $name:ident, $insn:literal) => {
        fn $name(a: &Block, b: &Block, csr: u32) -> (Block, u32) {
            let mut r = [0u8; 32];
            let mut m = [csr, 0];
            // SAFETY: as above; RAX is clobbered.
            unsafe {
                asm!(
                    "stmxcsr [{m} + 4]", "ldmxcsr [{m}]",
                    "movups xmm0, [{a}]", "mov rax, [{b}]",
                    $insn,
                    "movups [{r}], xmm0",
                    "stmxcsr [{m}]", "ldmxcsr [{m} + 4]",
                    a = in(reg) a.as_ptr(), b = in(reg) b.as_ptr(),
                    r = in(reg) r.as_mut_ptr(), m = in(reg) m.as_mut_ptr(),
                    out("rax") _, out("xmm0") _, options(nostack),
                );
            }
            (r, m[0])
        }
    };
    // An MMX source: mm0 <- b, then EMMS.
    (mmx $name:ident, $insn:literal) => {
        fn $name(a: &Block, b: &Block, csr: u32) -> (Block, u32) {
            let mut r = [0u8; 32];
            let mut m = [csr, 0];
            // SAFETY: as above; MM0 is clobbered and EMMS empties the x87 tags.
            unsafe {
                asm!(
                    "stmxcsr [{m} + 4]", "ldmxcsr [{m}]",
                    "movups xmm0, [{a}]", "movq mm0, [{b}]",
                    $insn,
                    "emms",
                    "movups [{r}], xmm0",
                    "stmxcsr [{m}]", "ldmxcsr [{m} + 4]",
                    a = in(reg) a.as_ptr(), b = in(reg) b.as_ptr(),
                    r = in(reg) r.as_mut_ptr(), m = in(reg) m.as_mut_ptr(),
                    out("mm0") _, out("xmm0") _, options(nostack),
                );
            }
            (r, m[0])
        }
    };
    // A memory source at `b`; the instruction text names it as {b}.
    (mem $name:ident, $insn:literal) => {
        fn $name(a: &Block, b: &Block, csr: u32) -> (Block, u32) {
            let mut r = [0u8; 32];
            let mut m = [csr, 0];
            // SAFETY: as above; the instruction reads at most 32 bytes at `b`.
            unsafe {
                asm!(
                    "stmxcsr [{m} + 4]", "ldmxcsr [{m}]",
                    "vmovups ymm0, [{a}]",
                    $insn,
                    "vmovups [{r}], ymm0", "vzeroupper",
                    "stmxcsr [{m}]", "ldmxcsr [{m} + 4]",
                    a = in(reg) a.as_ptr(), b = in(reg) b.as_ptr(),
                    r = in(reg) r.as_mut_ptr(), m = in(reg) m.as_mut_ptr(),
                    out("ymm0") _, options(nostack),
                );
            }
            (r, m[0])
        }
    };
}

form!(xmm addps, "addps xmm0, xmm1");
form!(xmm mulps, "mulps xmm0, xmm1");
form!(xmm divps, "divps xmm0, xmm1");
form!(xmm sqrtps, "sqrtps xmm0, xmm1");
form!(xmm minps, "minps xmm0, xmm1");
form!(xmm cmpltps, "cmpps xmm0, xmm1, 1");
form!(xmm rcpps, "rcpps xmm0, xmm1");
form!(xmm rsqrtps, "rsqrtps xmm0, xmm1");
form!(xmm cvtps2dq, "cvtps2dq xmm0, xmm1");
form!(xmm cvttps2dq, "cvttps2dq xmm0, xmm1");
form!(xmm cvtdq2ps, "cvtdq2ps xmm0, xmm1");
form!(xmm cvtps2pd, "cvtps2pd xmm0, xmm1");
form!(xmm addpd, "addpd xmm0, xmm1");
form!(xmm divsd, "divsd xmm0, xmm1");
form!(xmm sqrtsd, "sqrtsd xmm0, xmm1");
form!(xmm maxsd, "maxsd xmm0, xmm1");
form!(xmm cvtpd2ps, "cvtpd2ps xmm0, xmm1");
form!(xmm cvtsd2ss, "cvtsd2ss xmm0, xmm1");
form!(xmm cvtss2sd, "cvtss2sd xmm0, xmm1");
form!(xmm cvtpd2dq, "cvtpd2dq xmm0, xmm1");
form!(xmm cvttpd2dq, "cvttpd2dq xmm0, xmm1");
form!(xmm cvtdq2pd, "cvtdq2pd xmm0, xmm1");
form!(flags comiss, "comiss xmm0, xmm1");
form!(flags ucomiss, "ucomiss xmm0, xmm1");
form!(flags comisd, "comisd xmm0, xmm1");
form!(gpr cvtsi2sd32, "cvtsi2sd xmm0, eax");
form!(gpr cvtsi2sd64, "cvtsi2sd xmm0, rax");
form!(gpr cvtsi2ss32, "cvtsi2ss xmm0, eax");
form!(gpr cvtsi2ss64, "cvtsi2ss xmm0, rax");
form!(mmx cvtpi2pd, "cvtpi2pd xmm0, mm0");
form!(mmx cvtpi2ps, "cvtpi2ps xmm0, mm0");
form!(xmm haddps, "haddps xmm0, xmm1");
form!(xmm addsubpd, "addsubpd xmm0, xmm1");
form!(xmm roundps4, "roundps xmm0, xmm1, 4");
form!(xmm roundps1, "roundps xmm0, xmm1, 1");
form!(xmm roundps12, "roundps xmm0, xmm1, 12");
form!(xmm roundsd4, "roundsd xmm0, xmm1, 4");
form!(xmm dpps, "dpps xmm0, xmm1, 0xf1");
form!(xmm vfmadd231ps, "vfmadd231ps xmm0, xmm1, xmm1");
form!(xmm vfmadd231sd, "vfmadd231sd xmm0, xmm1, xmm1");
form!(xmm vcvtph2ps, "vcvtph2ps xmm0, xmm1");
form!(xmm vcvtps2ph0, "vcvtps2ph xmm0, xmm1, 0");
form!(xmm vcvtps2ph4, "vcvtps2ph xmm0, xmm1, 4");
form!(xmm vcvtneps2bf16, "{{vex}} vcvtneps2bf16 xmm0, xmm1");
form!(mem vcvtneeph2ps, "vcvtneeph2ps xmm0, xmmword ptr [{b}]");
form!(mem vcvtneoph2ps, "vcvtneoph2ps xmm0, xmmword ptr [{b}]");
form!(mem vbcstnesh2ps, "vbcstnesh2ps xmm0, word ptr [{b}]");
form!(mem vcvtneebf162ps, "vcvtneebf162ps xmm0, xmmword ptr [{b}]");
form!(mem vbcstnebf162ps, "vbcstnebf162ps xmm0, word ptr [{b}]");

#[rustfmt::skip]
const F32: [u32; 30] = [
    0x0000_0000, 0x8000_0000, 0x3f80_0000, 0xbf80_0000, 0x4040_0000, 0x3dcc_cccd, 0x3f00_0000,
    0x3fc0_0000, 0x4020_0000, 0x7f7f_ffff, 0xff7f_ffff, 0x0080_0000, 0x0000_0001, 0x007f_ffff,
    0x8040_0000, 0x7f80_0000, 0xff80_0000, 0x7fc0_0000, 0x7fa0_0000, 0x4f00_0000, 0xcf00_0000,
    0x4eff_ffff, 0x1e3c_e508, 0x5f00_0000, 0x4780_0000, 0x477f_e000, 0x3380_0000, 0x0d80_0000,
    0x1f80_0000, 0x2000_0001,
];
#[rustfmt::skip]
const F64: [u64; 24] = [
    0, 1 << 63, 0x3ff0_0000_0000_0000, 0xbff0_0000_0000_0000, 0x4008_0000_0000_0000,
    0x3fb9_9999_9999_999a, 0x3ff8_0000_0000_0000, 0x7fef_ffff_ffff_ffff, 0x0010_0000_0000_0000,
    0x0000_0000_0000_0001, 0x000f_ffff_ffff_ffff, 0x7ff0_0000_0000_0000, 0xfff0_0000_0000_0000,
    0x7ff8_0000_0000_0000, 0x7ff4_0000_0000_0000, 0x41e0_0000_0000_0000, 0xc1e0_0000_0000_0000,
    0x47f0_0000_0000_0000, 0x3800_0000_0000_0000, 0x36a0_0000_0000_0000, 0x3690_0000_0000_0001,
    0x3810_0000_0000_0000, 0x1000_0000_0000_0000, 0x2000_0000_0000_0001,
];
#[rustfmt::skip]
const I64: [u64; 14] = [
    0, 1, u64::MAX, 3, (1 << 24) + 1, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff_8000_0000,
    (1 << 53) + 1, i64::MAX as u64, 1 << 63, 0x1234_5678_9abc_def1, 65_535, 0x0001_0000_0000_0001,
];
#[rustfmt::skip]
const F16: [u16; 16] = [
    0x0000, 0x8000, 0x3c00, 0xbc00, 0x0001, 0x03ff, 0x8200, 0x0400, 0x7bff, 0x7c00, 0xfc00,
    0x7e00, 0x7c01, 0x7d00, 0x3555, 0x4248,
];
#[rustfmt::skip]
const BF16: [u16; 14] = [
    0x0000, 0x8000, 0x3f80, 0xbf80, 0x0001, 0x007f, 0x0080, 0x7f7f, 0x7f80, 0xff80, 0x7fc0,
    0x7f81, 0x3eab, 0x4049,
];

/// Operand data of a form.
#[derive(Clone, Copy)]
enum Data {
    /// Every ordered pair of F32 values.
    F32Pairs,
    F64Pairs,
    /// I64 values as 32-bit lanes (truncated) or 64-bit sources.
    Ints,
    F16,
    Bf16,
}

fn blocks(data: Data) -> Vec<(Block, Block)> {
    let mut out = Vec::new();
    let put = |v: &mut Block, k: usize, bytes: &[u8]| v[k..k + bytes.len()].copy_from_slice(bytes);
    match data {
        // One pair per block: lanes (x, y), (y, x), (x, y), (y, x), so a
        // scalar form sees every ordered pair in lane 0 and a horizontal
        // form adds x and y.
        Data::F32Pairs => {
            for &x in &F32 {
                for &y in &F32 {
                    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
                    for k in 0..4 {
                        let (p, q) = if k % 2 == 0 { (x, y) } else { (y, x) };
                        put(&mut a, 4 * k, &p.to_le_bytes());
                        put(&mut b, 4 * k, &q.to_le_bytes());
                    }
                    out.push((a, b));
                }
            }
        }
        Data::F64Pairs => {
            for &x in &F64 {
                for &y in &F64 {
                    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
                    put(&mut a, 0, &x.to_le_bytes());
                    put(&mut a, 8, &y.to_le_bytes());
                    put(&mut b, 0, &y.to_le_bytes());
                    put(&mut b, 8, &x.to_le_bytes());
                    out.push((a, b));
                }
            }
        }
        Data::Ints => {
            for &x in &I64 {
                for &y in &I64 {
                    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
                    put(&mut a, 0, &0x3ff0_0000_0000_0000u64.to_le_bytes());
                    put(&mut b, 0, &x.to_le_bytes());
                    put(&mut b, 8, &y.to_le_bytes());
                    put(&mut b, 16, &(x as u32).to_le_bytes());
                    put(&mut b, 20, &(y as u32).to_le_bytes());
                    out.push((a, b));
                }
            }
        }
        Data::F16 | Data::Bf16 => {
            let v: &[u16] = if matches!(data, Data::F16) {
                &F16
            } else {
                &BF16
            };
            for &x in v {
                for &y in v {
                    let (a, mut b) = ([0u8; 32], [0u8; 32]);
                    for k in 0..8 {
                        let z = if k % 2 == 0 { x } else { y };
                        put(&mut b, 2 * k, &z.to_le_bytes());
                        put(&mut b, 16 + 2 * k, &y.to_le_bytes());
                    }
                    out.push((a, b));
                }
            }
        }
    }
    out
}

fn flag_text(bits: u32) -> String {
    let n: Vec<&str> = (0..6)
        .filter(|k| bits & (1 << k) != 0)
        .map(|k| NAMES[k])
        .collect();
    if n.is_empty() {
        "-".into()
    } else {
        n.join("|")
    }
}

/// Runs a form on its data and prints the observation.
fn measure(name: &str, run: Run, data: Data) {
    let (mut flags, mut rc, mut daz, mut ftz) = (0u32, false, false, false);
    for (a, b) in blocks(data) {
        // Every RC with DAZ and FTZ clear or set.
        let mut base = Vec::new();
        for mode in 0..4u32 {
            for extra in [0, DAZ, FTZ, DAZ | FTZ] {
                let (r, m) = run(&a, &b, MASKED | mode << 13 | extra);
                assert_eq!(
                    m & !0x3f,
                    MASKED | mode << 13 | extra,
                    "{name}: control changed"
                );
                flags |= m & 0x3f;
                base.push(((mode, extra), r, m & 0x3f));
            }
        }
        let get = |mode: u32, extra: u32| {
            base.iter()
                .find(|(k, ..)| *k == (mode, extra))
                .map(|(_, r, m)| (*r, *m))
                .unwrap()
        };
        for extra in [0, DAZ, FTZ, DAZ | FTZ] {
            rc |= (1..4).any(|mode| get(mode, extra).0 != get(0, extra).0);
        }
        for mode in 0..4 {
            daz |= get(mode, DAZ) != get(mode, 0) || get(mode, DAZ | FTZ) != get(mode, FTZ);
            ftz |= get(mode, FTZ) != get(mode, 0) || get(mode, DAZ | FTZ) != get(mode, DAZ);
        }
    }
    let yes = |b: bool| if b { "yes" } else { "no" };
    println!(
        "{name:<16} exceptions {:<16} rc {:<3} daz {:<3} ftz {}",
        flag_text(flags),
        yes(rc),
        yes(daz),
        yes(ftz)
    );
}

fn main() {
    let id = __cpuid(1);
    let l7 = __cpuid_count(7, 0);
    let l71 = if l7.eax >= 1 {
        __cpuid_count(7, 1)
    } else {
        __cpuid_count(0, 0)
    };
    eprintln!(
        "CPUID.1 EAX={:08x} ECX={:08x} EDX={:08x}, CPUID.7.1 EDX={:08x}, hypervisor={}",
        id.eax,
        id.ecx,
        id.edx,
        l71.edx,
        id.ecx >> 31
    );
    if __cpuid(0).eax >= 0x1a && l7.edx & (1 << 15) != 0 {
        eprintln!("CPUID.1A EAX={:08x}", __cpuid_count(0x1a, 0).eax);
    }
    // SSE and SSE2 are part of x86-64. OSXSAVE and XCR0 gate the VEX groups.
    let sse3 = id.ecx & 1 != 0;
    let sse41 = id.ecx & (1 << 19) != 0;
    let avx = std::arch::is_x86_feature_detected!("avx");
    let fma = avx && id.ecx & (1 << 12) != 0;
    let f16c = avx && id.ecx & (1 << 29) != 0;
    let ne_convert = avx && l71.edx & (1 << 5) != 0;
    let groups: [Group; 6] = [
        (
            "SSE and SSE2",
            true,
            &[
                ("addps", addps, Data::F32Pairs),
                ("mulps", mulps, Data::F32Pairs),
                ("divps", divps, Data::F32Pairs),
                ("sqrtps", sqrtps, Data::F32Pairs),
                ("minps", minps, Data::F32Pairs),
                ("cmpps lt", cmpltps, Data::F32Pairs),
                ("comiss", comiss, Data::F32Pairs),
                ("ucomiss", ucomiss, Data::F32Pairs),
                ("rcpps", rcpps, Data::F32Pairs),
                ("rsqrtps", rsqrtps, Data::F32Pairs),
                ("cvtps2dq", cvtps2dq, Data::F32Pairs),
                ("cvttps2dq", cvttps2dq, Data::F32Pairs),
                ("cvtps2pd", cvtps2pd, Data::F32Pairs),
                ("cvtdq2ps", cvtdq2ps, Data::Ints),
                ("cvtsi2ss r32", cvtsi2ss32, Data::Ints),
                ("cvtsi2ss r64", cvtsi2ss64, Data::Ints),
                ("cvtpi2ps", cvtpi2ps, Data::Ints),
                ("addpd", addpd, Data::F64Pairs),
                ("divsd", divsd, Data::F64Pairs),
                ("sqrtsd", sqrtsd, Data::F64Pairs),
                ("maxsd", maxsd, Data::F64Pairs),
                ("comisd", comisd, Data::F64Pairs),
                ("cvtpd2ps", cvtpd2ps, Data::F64Pairs),
                ("cvtsd2ss", cvtsd2ss, Data::F64Pairs),
                ("cvtss2sd", cvtss2sd, Data::F32Pairs),
                ("cvtpd2dq", cvtpd2dq, Data::F64Pairs),
                ("cvttpd2dq", cvttpd2dq, Data::F64Pairs),
                ("cvtdq2pd", cvtdq2pd, Data::Ints),
                ("cvtsi2sd r32", cvtsi2sd32, Data::Ints),
                ("cvtsi2sd r64", cvtsi2sd64, Data::Ints),
                ("cvtpi2pd", cvtpi2pd, Data::Ints),
            ],
        ),
        (
            "SSE3",
            sse3,
            &[
                ("haddps", haddps, Data::F32Pairs),
                ("addsubpd", addsubpd, Data::F64Pairs),
            ],
        ),
        (
            "SSE4.1",
            sse41,
            &[
                ("roundps 4", roundps4, Data::F32Pairs),
                ("roundps 1", roundps1, Data::F32Pairs),
                ("roundps 12", roundps12, Data::F32Pairs),
                ("roundsd 4", roundsd4, Data::F64Pairs),
                ("dpps f1", dpps, Data::F32Pairs),
            ],
        ),
        (
            "FMA",
            fma,
            &[
                ("vfmadd231ps", vfmadd231ps, Data::F32Pairs),
                ("vfmadd231sd", vfmadd231sd, Data::F64Pairs),
            ],
        ),
        (
            "F16C",
            f16c,
            &[
                ("vcvtph2ps", vcvtph2ps, Data::F16),
                ("vcvtps2ph 0", vcvtps2ph0, Data::F32Pairs),
                ("vcvtps2ph 4", vcvtps2ph4, Data::F32Pairs),
            ],
        ),
        (
            "AVX-NE-CONVERT",
            ne_convert,
            &[
                ("vcvtneps2bf16", vcvtneps2bf16, Data::F32Pairs),
                ("vcvtneeph2ps", vcvtneeph2ps, Data::F16),
                ("vcvtneoph2ps", vcvtneoph2ps, Data::F16),
                ("vbcstnesh2ps", vbcstnesh2ps, Data::F16),
                ("vcvtneebf162ps", vcvtneebf162ps, Data::Bf16),
                ("vbcstnebf162ps", vbcstnebf162ps, Data::Bf16),
            ],
        ),
    ];
    for (group, supported, forms) in groups {
        if !supported {
            println!("{group}: not supported, skipped");
            continue;
        }
        for &(name, run, data) in forms {
            measure(name, run, data);
        }
    }
}
