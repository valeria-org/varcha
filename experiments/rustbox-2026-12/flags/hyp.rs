use std::arch::asm;
const PF: u8 = 4; const AF: u8 = 16; const ZF: u8 = 64; const SF: u8 = 128;
const U: u8 = PF | AF | ZF | SF;
const SAMPLES: [u64; 22] = [0,1,2,3,0x7f,0x80,0xff,0x100,0x7fff,0x8000,0xffff,0x10000,0x7fff_ffff,0x8000_0000,0xffff_ffff,0x1_0000_0000,i64::MAX as u64,1<<63,u64::MAX,u64::MAX-1,0xaaaa_aaaa_aaaa_aaaa,0x5555_5555_5555_5555];
fn pred(result: u64, width: u8, zf: u8) -> u8 {
    let mut p = if result & (1 << (width - 1)) != 0 { SF } else { 0 };
    if (result as u8).count_ones() % 2 == 0 { p |= PF; }
    let lowmask = if width == 64 { u64::MAX } else { (1u64 << width) - 1 };
    match zf { 1 => if (result as u8) == 0 { p |= ZF }, 2 => if result & lowmask == 0 { p |= ZF }, _ => {} }
    p
}
fn main() {
    let mut miss = [[0u64; 3]; 4]; let mut n = [0u64; 4];
    for prior in (0u8..=255).filter(|v| v & !U == 0) {
        let start = u16::from(prior) << 8;
        for a in 0..=255u8 { for b in 0..=255u8 {
            let out: u16;
            unsafe { asm!("sahf", "mul dl", "lahf", inout("ax") start | u16::from(a) => out, in("dl") b, options(nomem, nostack)); }
            let r = u64::from(a) * u64::from(b); n[0] += 1;
            for h in 0..3 { miss[0][h] += u64::from((out >> 8) as u8 & U != pred(r, 8, h as u8)); }
        }}
        for a in SAMPLES { for b in SAMPLES {
            let (r16, r32, r64): (u16, u16, u16);
            unsafe {
                asm!("sahf", "imul cx, dx", "lahf", inout("ax") start => r16, inout("rcx") a => _, in("rdx") b, options(nomem, nostack));
                asm!("sahf", "imul ecx, edx", "lahf", inout("ax") start => r32, inout("rcx") a => _, in("rdx") b, options(nomem, nostack));
                asm!("sahf", "imul rcx, rdx", "lahf", inout("ax") start => r64, inout("rcx") a => _, in("rdx") b, options(nomem, nostack));
            }
            let p = a.wrapping_mul(b);
            for (i, (r, w)) in [(r16, 16u8), (r32, 32), (r64, 64)].into_iter().enumerate() {
                n[i + 1] += 1;
                for h in 0..3 { miss[i + 1][h] += u64::from((r >> 8) as u8 & U != pred(p, w, h as u8)); }
            }
        }}
    }
    let names = ["mul dl", "imul cx/dx", "imul ecx/edx", "imul rcx/rdx"];
    for i in 0..4 { println!("{:14} trials {:8}  ZF-clear {:6}  ZF=low-byte-zero {:6}  ZF=dest-zero {:6}", names[i], n[i], miss[i][0], miss[i][1], miss[i][2]); }
}
