//! Deterministic, cross-engine-filtered instruction streams for Arm A32/T32,
//! MIPS, Power, and RISC-V.
use crate::capstone::{
    CS_ARCH_ARM, CS_ARCH_MIPS, CS_ARCH_PPC, CS_ARCH_RISCV, CS_MODE_64, CS_MODE_ARM,
    CS_MODE_BIG_ENDIAN, CS_MODE_LITTLE_ENDIAN, CS_MODE_MICRO32R6, CS_MODE_MIPS16,
    CS_MODE_MIPS32, CS_MODE_MIPS32R2, CS_MODE_MIPS64R6, CS_MODE_PWR9, CS_MODE_PWR10,
    CS_MODE_RISCV_A, CS_MODE_RISCV_C, CS_MODE_RISCV_FD, CS_MODE_RISCV_ZBA, CS_MODE_RISCV_ZBB,
    CS_MODE_RISCV_ZBC, CS_MODE_RISCV_ZBS, CS_MODE_RISCV32, CS_MODE_RISCV64, CS_MODE_THUMB,
    CS_MODE_V8, Capstone, CapstoneLib,
};
use crate::llvm::{LlvmDisasm, LlvmLib};
use raki::Decode as _;
use std::fs;
use std::path::{Path, PathBuf};
use varcha_core::{Profile, State};
use yaxpeax_arch::{Decoder as _, LengthedInstruction as _, U8Reader};
use yaxpeax_arch2::{Decoder as _, U8Reader as U8Reader2};

pub const BASE_IP: u64 = 0x0010_0000;
pub const MIN_PASS_INSNS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IsaKind {
    Arm,
    Mips,
    Power,
    Riscv,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArmRefMode {
    A32,
    Thumb,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerRefMode {
    None,
    Ppc64Le,
    Ppc64BeV30,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RiscvRefMode {
    Gc,
    Imac,
    Word32,
}

pub struct StreamSpec {
    pub name: &'static str,
    pub isa: IsaKind,
    pub profile: Profile,
    pub cs_arch: u32,
    pub cs_mode: u32,
    pub llvm_triple: &'static str,
    pub llvm_cpu: &'static str,
    pub llvm_features: &'static str,
    pub use_llvm: bool,
    pub arm_ref: Option<ArmRefMode>,
    pub mips_yaxpeax: bool,
    pub power_ref: PowerRefMode,
    pub rv_ref: Option<RiscvRefMode>,
    pub rv_raki_isa: Option<raki::Isa>,
    pub align_64_prefixed: bool,
    pub note: &'static str,
}

pub struct Stream {
    pub spec: StreamSpec,
    pub bytes: Vec<u8>,
    pub insns: usize,
    pub pool_total: usize,
    pub pool_kept: usize,
    pub dropped: Vec<(&'static str, usize)>,
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn idx(&mut self, len: usize) -> usize {
        (self.next() as usize) % len
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("benchmarks/isa sits two levels under repo root")
        .to_path_buf()
}

fn parse_hex_bytes(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.is_empty() || !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let pair = std::str::from_utf8(&b[i..i + 2]).ok()?;
        out.push(u8::from_str_radix(pair, 16).ok()?);
        i += 2;
    }
    Some(out)
}

fn load_arm_forms(mode_filter: &str, profile_filter: &str) -> Vec<Vec<u8>> {
    let path = repo_root().join("backends/arm/FORMS32.psv");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let mut parts = line.split('|');
        let (Some(mode), Some(prof), Some(_form), Some(word_hex), Some(mnem)) =
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if mode != mode_filter || prof != profile_filter {
            continue;
        }
        // Skip IT/VPT state-mutating instructions so stateless and stateful decoders stay aligned.
        if mode == "16" && (mnem == "it" || mnem == "vpt" || mnem == "vpst") {
            continue;
        }
        let Ok(word) = u32::from_str_radix(word_hex, 16) else {
            continue;
        };
        if mode == "16" {
            // Pure 16-bit Thumb witness words live in 0x0000..=0xffff; skip 32-bit T32 forms.
            if word <= 0xffff && !matches!(word >> 11, 0b11101 | 0b11110 | 0b11111) {
                out.push((word as u16).to_le_bytes().to_vec());
            }
        } else {
            out.push(word.to_le_bytes().to_vec());
        }
    }
    out
}

fn load_mips_forms(domain_filter: &[&str]) -> Vec<Vec<u8>> {
    let path = repo_root().join("backends/mips/FORMS.psv");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let mut parts = line.split('|');
        let (Some(domain), Some(_code), Some(mnem), Some(hex)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if !domain_filter.contains(&domain) {
            continue;
        }
        // Skip standalone MIPS16 EXTEND prefix (requires a following 16-bit halfword).
        if domain.starts_with("mips16") && mnem == "extend" {
            continue;
        }
        if let Some(bytes) = parse_hex_bytes(hex) {
            out.push(bytes);
        }
    }
    out
}

fn load_riscv_forms(xlen_filter: &str, only_len: Option<usize>) -> Vec<Vec<u8>> {
    let path = repo_root().join("backends/riscv/FORMS.psv");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let mut parts = line.split('|');
        let (Some(xlen), Some(_form), Some(hex), Some(_mnem)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if xlen != xlen_filter {
            continue;
        }
        if let Some(bytes) = parse_hex_bytes(hex) {
            if only_len.is_none_or(|len| bytes.len() == len) {
                out.push(bytes);
            }
        }
    }
    out
}

fn a32_mixed_candidates() -> Vec<Vec<u8>> {
    let words: &[u32] = &[
        // Data processing (reg & imm)
        0xe081_0002, // add r0, r1, r2
        0xe043_2004, // sub r2, r3, r4
        0xe005_4006, // and r4, r5, r6
        0xe187_6008, // orr r6, r7, r8
        0xe029_800a, // eor r8, r9, r10
        0xe1c1_0003, // bic r0, r1, r3
        0xe28d_3010, // add r3, sp, #16
        0xe24d_d020, // sub sp, sp, #32
        0xe28d_d020, // add sp, sp, #32
        0xe3a0_0000, // mov r0, #0
        0xe3a0_1001, // mov r1, #1
        0xe3a0_202a, // mov r2, #42
        0xe350_0000, // cmp r0, #0
        0xe151_0002, // cmp r1, r2
        0xe1a0_0001, // mov r0, r1
        0xe1a0_3102, // lsl r3, r2, #2
        0xe1a0_4123, // lsr r4, r3, #2
        0xe1a0_5144, // asr r5, r4, #2
        0xe1a0_6006, // mov r6, r6
        0xe090_0001, // adds r0, r0, r1
        0xe052_2003, // subs r2, r2, r3
        0xe1e0_7008, // mvn r7, r8
        0xe301_0234, // movw r0, #0x1234
        0xe345_0678, // movt r0, #0x5678
        // Multiply / bitfield / misc
        0xe001_0392, // mul r1, r2, r3
        0xe021_4392, // mla r1, r2, r3, r4
        0xe082_1493, // umull r1, r2, r3, r4
        0xe16f_0f11, // clz r0, r1
        0xe6bf_0f31, // rev r0, r1
        0xe6ff_0f31, // rbit r0, r1
        0xe7e7_0151, // ubfx r0, r1, #2, #8
        0xe7c7_0111, // bfi r0, r1, #2, #6
        0xe6ef_0071, // uxtb r0, r1
        0xe6ff_0071, // uxth r0, r1
        0xe6af_0071, // sxtb r0, r1
        0xe6bf_0071, // sxth r0, r1
        // Loads / stores
        0xe591_0004, // ldr r0, [r1, #4]
        0xe581_0004, // str r0, [r1, #4]
        0xe5d2_3001, // ldrb r3, [r2, #1]
        0xe5c2_3001, // strb r3, [r2, #1]
        0xe1d3_40b2, // ldrh r4, [r3, #2]
        0xe1c3_40b2, // strh r4, [r3, #2]
        0xe791_0102, // ldr r0, [r1, r2, lsl #2]
        0xe781_0102, // str r0, [r1, r2, lsl #2]
        0xe59d_5008, // ldr r5, [sp, #8]
        0xe58d_5008, // str r5, [sp, #8]
        0xe1c4_00d0, // ldrd r0, r1, [r4]
        0xe1c4_00f0, // strd r0, r1, [r4]
        0xe92d_4070, // push {r4, r5, r6, lr}
        0xe8bd_4070, // pop {r4, r5, r6, lr}
        0xe891_000f, // ldm r1, {r0-r3}
        0xe882_000f, // stm r2, {r0-r3}
        // Branches
        0xea00_0002, // b +16
        0x0a00_0001, // beq +12
        0x1a00_0001, // bne +12
        0xeb00_0004, // bl +24
        0xe12f_ff1e, // bx lr
        // Barriers / hints
        0xe320_f000, // nop
        0xf57f_f05b, // dmb ish
        0xf57f_f04f, // dsb sy
        0xf57f_f06f, // isb sy
        // VFP / FP
        0xee30_0a01, // vadd.f32 s0, s0, s1
        0xee32_2a43, // vsub.f32 s4, s4, s6
        0xee20_1a02, // vmul.f32 s2, s0, s2
        0xee00_0a01, // vmla.f32 s0, s0, s1
        0xee30_0b01, // vadd.f64 d0, d0, d1
        0xee32_2b43, // vsub.f64 d2, d2, d3
        0xee20_1b02, // vmul.f64 d1, d0, d2
        0xed91_0a02, // vldr s0, [r1, #8]
        0xed81_0a02, // vstr s0, [r1, #8]
        0xed91_0b02, // vldr d0, [r1, #8]
        0xed81_0b02, // vstr d0, [r1, #8]
        0xeeb4_0a41, // vcmp.f32 s0, s2
        0xeef1_fa10, // vmrs apsr_nzcv, fpscr
        0xee00_0a10, // vmov s0, r0
        0xee10_0a10, // vmov r0, s0
    ];
    words.iter().map(|w| w.to_le_bytes().to_vec()).collect()
}

fn t32_mixed_candidates() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    // 16-bit Thumb instructions (common integer, memory, stack, branch).
    let t16: &[u16] = &[
        0x0008, // movs r0, r1 (lsls r0, r1, #0)
        0x0089, // lsls r1, r1, #2
        0x0892, // lsrs r2, r2, #2
        0x109b, // asrs r3, r3, #2
        0x1888, // adds r0, r1, r2
        0x1a99, // subs r1, r3, r2
        0x1c40, // adds r0, r0, #1
        0x1e49, // subs r1, r1, #1
        0x2000, // movs r0, #0
        0x2101, // movs r1, #1
        0x222a, // movs r2, #42
        0x2800, // cmp r0, #0
        0x2901, // cmp r1, #1
        0x3004, // adds r0, #4
        0x3804, // subs r0, #4
        0x4008, // ands r0, r1
        0x4048, // eors r0, r1
        0x4308, // orrs r0, r1
        0x4348, // muls r0, r1, r0
        0x43c8, // mvns r0, r1
        0x4288, // cmp r0, r1
        0x4408, // add r0, r1
        0x4608, // mov r0, r1
        0x4668, // mov r0, sp
        0x4770, // bx lr
        0x5888, // ldr r0, [r1, r2]
        0x5088, // str r0, [r1, r2]
        0x6808, // ldr r0, [r1]
        0x6848, // ldr r0, [r1, #4]
        0x6008, // str r0, [r1]
        0x6048, // str r0, [r1, #4]
        0x7808, // ldrb r0, [r1]
        0x7008, // strb r0, [r1]
        0x8808, // ldrh r0, [r1]
        0x8008, // strh r0, [r1]
        0x9801, // ldr r0, [sp, #4]
        0x9001, // str r0, [sp, #4]
        0xb084, // sub sp, #16
        0xb004, // add sp, #16
        0xb240, // sxtb r0, r0
        0xb2c0, // uxtb r0, r0
        0xb570, // push {r4, r5, r6, lr}
        0xbd70, // pop {r4, r5, r6, pc}
        0xbf00, // nop
        0xc90f, // ldm r1!, {r0-r3}
        0xc10f, // stm r1!, {r0-r3}
        0xd002, // beq +8
        0xd102, // bne +8
        0xe002, // b +8
        0xb110, // cbz r0, +8
        0xb910, // cbnz r0, +8
    ];
    for &h in t16 {
        out.push(h.to_le_bytes().to_vec());
    }
    // 32-bit Thumb-2 instructions: stored as two LE halfwords (hw1, hw2).
    let t32: &[(u16, u16)] = &[
        (0xeb01, 0x0002), // add.w r0, r1, r2
        (0xeba3, 0x0204), // sub.w r2, r3, r4
        (0xea05, 0x0406), // and.w r4, r5, r6
        (0xea47, 0x0608), // orr.w r6, r7, r8
        (0xea89, 0x080a), // eor.w r8, r9, r10
        (0xea21, 0x0003), // bic.w r0, r1, r3
        (0xf101, 0x0020), // add.w r0, r1, #32
        (0xf1a1, 0x0020), // sub.w r0, r1, #32
        (0xf04f, 0x0000), // mov.w r0, #0
        (0xf241, 0x2034), // movw r0, #0x1234
        (0xf2c5, 0x6078), // movt r0, #0x5678
        (0xfb02, 0xf103), // mul r1, r2, r3
        (0xfb02, 0x4103), // mla r1, r2, r3, r4
        (0xfba3, 0x1204), // umull r1, r2, r3, r4
        (0xfab1, 0xf081), // clz r0, r1
        (0xfa91, 0xf0a1), // rbit r0, r1
        (0xf3c1, 0x0087), // ubfx r0, r1, #2, #8
        (0xf361, 0x0087), // bfi r0, r1, #2, #6
        (0xf8d1, 0x0010), // ldr.w r0, [r1, #16]
        (0xf8c1, 0x0010), // str.w r0, [r1, #16]
        (0xf892, 0x3008), // ldrb.w r3, [r2, #8]
        (0xf882, 0x3008), // strb.w r3, [r2, #8]
        (0xf8b3, 0x4004), // ldrh.w r4, [r3, #4]
        (0xf8a3, 0x4004), // strh.w r4, [r3, #4]
        (0xf851, 0x0022), // ldr.w r0, [r1, r2, lsl #2]
        (0xf841, 0x0022), // str.w r0, [r1, r2, lsl #2]
        (0xe9d4, 0x0102), // ldrd r0, r1, [r4, #8]
        (0xe9c4, 0x0102), // strd r0, r1, [r4, #8]
        (0xe92d, 0x4ff0), // push.w {r4-r11, lr}
        (0xe8bd, 0x4ff0), // pop.w {r4-r11, lr}
        (0xf000, 0xb804), // b.w +12
        (0xf000, 0xf804), // bl +12
        (0xf3bf, 0x8f5b), // dmb ish
        (0xf3bf, 0x8f4f), // dsb sy
        (0xf3bf, 0x8f6f), // isb sy
        (0xee30, 0x0a01), // vadd.f32 s0, s0, s1
        (0xee20, 0x1a02), // vmul.f32 s2, s0, s2
        (0xed91, 0x0a02), // vldr s0, [r1, #8]
        (0xed81, 0x0a02), // vstr s0, [r1, #8]
    ];
    for &(h1, h2) in t32 {
        let mut b = Vec::with_capacity(4);
        b.extend_from_slice(&h1.to_le_bytes());
        b.extend_from_slice(&h2.to_le_bytes());
        out.push(b);
    }
    out
}

fn ppc64_scalar_words() -> Vec<u32> {
    vec![
        0x3864_0010, // addi r3, r4, 16
        0x3c85_0001, // addis r4, r5, 1
        0x3800_0000, // li r0, 0
        0x3860_002a, // li r3, 42
        0x6000_0000, // nop
        0x6083_00ff, // ori r3, r4, 255
        0x6483_0001, // oris r3, r4, 1
        0x6883_00aa, // xori r3, r4, 0xaa
        0x7083_000f, // andi. r3, r4, 15
        0x7c64_2a14, // add r3, r4, r5
        0x7c64_2a15, // add. r3, r4, r5
        0x7c64_2850, // subf r3, r4, r5
        0x7c64_29d6, // mullw r3, r4, r5
        0x7c64_29d2, // mulld r3, r4, r5
        0x7c64_2b92, // divd r3, r4, r5
        0x7c64_2b96, // divw r3, r4, r5
        0x7c83_2838, // and r3, r4, r5
        0x7c83_2b78, // or r3, r4, r5
        0x7c83_2a78, // xor r3, r4, r5
        0x7c83_28f8, // nor r3, r4, r5
        0x7c83_2830, // slw r3, r4, r5
        0x7c83_2836, // sld r3, r4, r5
        0x7c83_2c36, // srd r3, r4, r5
        0x7c83_2e34, // srad r3, r4, r5
        0x7c83_0774, // extsw r3, r4
        0x7c83_0734, // extsh r3, r4
        0x7c83_0770, // extsb r3, r4
        0x7c83_0074, // cntlzd r3, r4
        0x7c83_0034, // cntlzw r3, r4
        0x7883_0020, // clrldi r3, r4, 0
        0x7883_07c6, // rldicr r3, r4, 0, 63
        0x5483_063e, // clrlwi r3, r4, 24
        0x2c03_0000, // cmpwi r3, 0
        0x2c23_0000, // cmpdi r3, 0
        0x7c03_2000, // cmpw r3, r4
        0x7c23_2000, // cmpd r3, r4
        0xe864_0010, // ld r3, 16(r4)
        0xf864_0010, // std r3, 16(r4)
        0x8064_0008, // lwz r3, 8(r4)
        0x9064_0008, // stw r3, 8(r4)
        0x8864_0001, // lbz r3, 1(r4)
        0x9864_0001, // stb r3, 1(r4)
        0xa064_0002, // lhz r3, 2(r4)
        0xb064_0002, // sth r3, 2(r4)
        0x7c64_282a, // ldx r3, r4, r5
        0x7c64_292a, // stdx r3, r4, r5
        0x7c64_282e, // lwzx r3, r4, r5
        0x7c64_292e, // stwx r3, r4, r5
        0xf821_ff81, // stdu r1, -128(r1)
        0x4800_0008, // b +8
        0x4800_0009, // bl +8
        0x4182_0008, // beq +8
        0x4082_0008, // bne +8
        0x4e80_0020, // blr
        0x7c68_02a6, // mflr r3
        0x7c68_03a6, // mtlr r3
        0x7c69_02a6, // mfctr r3
        0x7c69_03a6, // mtctr r3
        0x7c00_04ac, // sync
        // Floating-point scalar
        0xfc22_182a, // fadd f1, f2, f3
        0xfc22_1828, // fsub f1, f2, f3
        0xfc22_00f2, // fmul f1, f2, f3
        0xfc22_1824, // fdiv f1, f2, f3
        0xfc22_193a, // fmadd f1, f2, f4, f3
        0xfc01_1000, // fcmpu cr0, f1, f2
        0xc824_0010, // lfd f1, 16(r4)
        0xd824_0010, // stfd f1, 16(r4)
        0xc024_0008, // lfs f1, 8(r4)
        0xd024_0008, // stfs f1, 8(r4)
        0xfc20_1090, // fmr f1, f2
        0xfc20_1028, // fabs f1, f2
    ]
}

fn ppc64_vsx_words() -> Vec<u32> {
    let mut words = ppc64_scalar_words();
    words.extend_from_slice(&[
        // VMX / AltiVec
        0x1022_1800, // vaddubm v1, v2, v3
        0x1022_1840, // vadduhm v1, v2, v3
        0x1022_1880, // vadduwm v1, v2, v3
        0x1022_1900, // vaddudm v1, v2, v3 (P8)
        0x1022_1c00, // vsububm v1, v2, v3
        0x1022_1c80, // vsubuwm v1, v2, v3
        0x1022_1c04, // vand v1, v2, v3
        0x1022_1c84, // vor v1, v2, v3
        0x1022_1cc4, // vxor v1, v2, v3
        0x1022_1d04, // vnor v1, v2, v3
        0x1022_192b, // vperm v1, v2, v3, v4
        0x1020_038c, // vspltisw v1, 0
        0x1021_030c, // vspltisb v1, 1
        0x7c22_18ce, // lvx v1, r2, r3
        0x7c22_19ce, // stvx v1, r2, r3
        // VSX
        0xf022_1c90, // xxlor vs1, vs2, vs3
        0xf022_1cd0, // xxlxor vs1, vs2, vs3
        0xf022_1c10, // xxland vs1, vs2, vs3
        0xf022_1850, // xxpermdi vs1, vs2, vs3, 0
        0xf022_1b06, // xvadddp vs1, vs2, vs3
        0xf022_1a06, // xvaddsp vs1, vs2, vs3
        0xf022_1b86, // xvsubdp vs1, vs2, vs3
        0xf022_1a86, // xvsubsp vs1, vs2, vs3
        0xf022_1b07, // xvmuldp vs1, vs2, vs3
        0xf022_1a07, // xvmulsp vs1, vs2, vs3
        0xf022_1b0f, // xvmaddadp vs1, vs2, vs3
        0x7c22_1e18, // lxvd2x vs1, r2, r3
        0x7c22_1f18, // stxvd2x vs1, r2, r3
        0x7c22_1a18, // lxvw4x vs1, r2, r3
        0x7c22_1b18, // stxvw4x vs1, r2, r3
        // POWER9 vector/VSX DQ-form and X-form
        0xf422_0010, // lxv vs1, 16(r2)
        0xf422_0014, // stxv vs1, 16(r2)
        0x7c22_1a19, // lxvx vs1, r2, r3
        0x7c22_1b19, // stxvx vs1, r2, r3
        0x7c64_04b4, // extswsli r3, r4, 0
        0x7c64_2b94, // modud r3, r4, r5 (Wait: check via preflight filter!)
        0x7c64_29f2, // maddld r3, r4, r5, r0
    ]);
    words
}

fn power10_prefixed_candidates() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    // 4-byte LE scalar/vector instructions
    for w in ppc64_scalar_words() {
        out.push(w.to_le_bytes().to_vec());
    }
    for w in [
        0x7c64_04b4u32, // extswsli
        0xf022_1c90,    // xxlor
        0xf022_1cd0,    // xxlxor
        0xf022_1b06,    // xvadddp
        0x1022_1880,    // vadduwm
        0x1022_1cc4,    // vxor
        0x0700_0000,    // pnop prefix test excluded; valid 4-byte pnop handled below
    ] {
        if w != 0x0700_0000 {
            out.push(w.to_le_bytes().to_vec());
        }
    }
    // 8-byte LE POWER10 prefixed instructions: (prefix_word, suffix_word) stored
    // as LE prefix followed by LE suffix (Power ISA 3.1 LE layout).
    let prefixed: &[(u32, u32)] = &[
        (0x0600_0001, 0x3864_0020), // paddi r3, r4, 0x10020
        (0x0600_0002, 0x3860_0034), // pli r3, 0x20034
        (0x0610_0000, 0x3860_1000), // paddi r3, 0, 0x1000, 1 (PC-rel)
        (0x0400_0001, 0xe464_0010), // pld r3, 0x10010(r4)
        (0x0410_0000, 0xe460_0100), // pld r3, 0x100(0), 1
        (0x0400_0001, 0xf464_0010), // pstd r3, 0x10010(r4)
        (0x0410_0000, 0xf460_0100), // pstd r3, 0x100(0), 1
        (0x0600_0001, 0x8064_0008), // plwz r3, 0x10008(r4)
        (0x0600_0001, 0x9064_0008), // pstw r3, 0x10008(r4)
        (0x0600_0001, 0x8864_0004), // plbz r3, 0x10004(r4)
        (0x0600_0001, 0x9864_0004), // pstb r3, 0x10004(r4)
        (0x0600_0001, 0xa064_0004), // plhz r3, 0x10004(r4)
        (0x0600_0001, 0xb064_0004), // psth r3, 0x10004(r4)
        (0x0600_0001, 0xc824_0010), // plfd f1, 0x10010(r4)
        (0x0600_0001, 0xd824_0010), // pstfd f1, 0x10010(r4)
        (0x0600_0001, 0xc024_0008), // plfs f1, 0x10008(r4)
        (0x0600_0001, 0xd024_0008), // pstfs f1, 0x10008(r4)
        (0x0400_0001, 0xcc24_0010), // plxsd vs33, 0x10010(r4)
        (0x0400_0001, 0xdc24_0010), // pstxsd vs33, 0x10010(r4)
        (0x0400_0001, 0xc424_0010), // plxv vs1, 0x10010(r4)
        (0x0400_0001, 0xd424_0010), // pstxv vs1, 0x10010(r4)
        (0x0700_0000, 0x0000_0000), // pnop
    ];
    for &(p, s) in prefixed {
        let mut b = Vec::with_capacity(8);
        b.extend_from_slice(&p.to_le_bytes());
        b.extend_from_slice(&s.to_le_bytes());
        out.push(b);
    }
    out
}

fn yaxpeax_mips_safe(word: u32) -> bool {
    // `yaxpeax-mips 0.1.0` uses `mem::transmute::<u8, Opcode>` with gaps in
    // its enum (e.g. SPECIAL 0x01 MOVCI, 0x2b SLTU, primary 0x2f CACHE),
    // which causes UB/SIGILL during `Display::fmt`. Accept only defined tags.
    let opc = word >> 26;
    match opc {
        0 => matches!(
            word & 0x3f,
            0x00 | 0x02..=0x04
                | 0x06..=0x0d
                | 0x0f..=0x14
                | 0x16..=0x27
                | 0x2a
                | 0x2c..=0x34
                | 0x36
                | 0x38
                | 0x3a..=0x3f
        ),
        1 => matches!(
            (word >> 16) & 0x1f,
            0x00..=0x03 | 0x08..=0x0c | 0x0e | 0x10..=0x13
        ),
        _ => matches!(opc, 0x02..=0x1b | 0x20..=0x2e | 0x30..=0x3a | 0x3c..=0x3f),
    }
}

fn check_candidate(
    spec: &StreamSpec,
    bytes: &[u8],
    ip: u64,
    cs: &mut Capstone,
    llvm: Option<&LlvmDisasm>,
    llvm_buf: &mut [u8],
    dropped: &mut [usize],
) -> bool {
    let want = bytes.len();
    // Slot 0: Varcha
    let v_ok = match spec.isa {
        IsaKind::Arm => varcha_arm::CompactDecoder::new(spec.profile)
            .ok()
            .is_some_and(|d| {
                d.read(bytes, ip, State::default(), true)
                    .ok()
                    .is_some_and(|(v, next)| v.len() == want && next == State::default())
            }),
        IsaKind::Mips => varcha_mips::CompactDecoder::new(spec.profile)
            .ok()
            .is_some_and(|d| {
                d.read(bytes, ip, State::default(), true)
                    .ok()
                    .is_some_and(|(v, _)| v.len() == want)
            }),
        IsaKind::Power => varcha_power::CompactDecoder::new(spec.profile)
            .ok()
            .is_some_and(|d| {
                d.read(bytes, ip, State::default(), true)
                    .ok()
                    .is_some_and(|(v, next)| v.len() == want && next == State::default())
            }),
        IsaKind::Riscv => varcha_riscv::CompactDecoder::new(spec.profile)
            .ok()
            .is_some_and(|d| {
                d.read(bytes, ip, State::default(), true)
                    .ok()
                    .is_some_and(|(v, next)| v.len() == want && next == State::default())
            }),
    };
    if !v_ok {
        dropped[0] += 1;
    }
    // Slot 1: Capstone 6
    let (cs_len, cs_illegal) = cs.next_checked(bytes, ip);
    let cs_ok = cs_len == want && !cs_illegal;
    if !cs_ok {
        dropped[1] += 1;
    }
    let mut ok = v_ok && cs_ok;
    // Slot 2: LLVM-C 21 (if enabled on this stream)
    if let Some(llvm) = llvm {
        let ll_ok = llvm.disassemble(bytes, ip, llvm_buf) == want;
        if !ll_ok {
            dropped[2] += 1;
        }
        ok &= ll_ok;
    }

    // Optional slot 3: Rust reference crate
    if let Some(arm_mode) = spec.arm_ref {
        let dec = match arm_mode {
            ArmRefMode::A32 => yaxpeax_arm::armv7::InstDecoder::armv7(),
            ArmRefMode::Thumb => yaxpeax_arm::armv7::InstDecoder::armv7_thumb(),
        };
        let mut r = U8Reader::new(bytes);
        let y_ok = dec.decode(&mut r).is_ok_and(|i| {
            i.len().to_const() as usize == want
                && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| format!("{i}")))
                    .is_ok_and(|s| !s.is_empty())
        });
        if !y_ok {
            dropped[3] += 1;
        }
        ok &= y_ok;
    } else if spec.mips_yaxpeax {
        let y_ok = want == 4
            && yaxpeax_mips_safe(u32::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3],
            ]))
            && {
                let dec = yaxpeax_mips::MipsDecoder::default();
                let mut r = U8Reader2::new(bytes);
                let mut inst = yaxpeax_mips::Instruction::default();
                dec.decode_into(&mut inst, &mut r).is_ok() && !format!("{inst}").is_empty()
            };
        if !y_ok {
            dropped[3] += 1;
        }
        ok &= y_ok;
    } else if spec.power_ref != PowerRefMode::None {
        let dec = match spec.power_ref {
            PowerRefMode::Ppc64Le => {
                yaxpeax_power::InstDecoder::for_cpu(yaxpeax_power::IsaVersion::V2_07).with_be(false)
            }
            PowerRefMode::Ppc64BeV30 => {
                yaxpeax_power::InstDecoder::for_cpu(yaxpeax_power::IsaVersion::V3_0).with_be(true)
            }
            PowerRefMode::None => unreachable!(),
        };
        let mut r = U8Reader::new(bytes);
        let y_ok = dec.decode(&mut r).is_ok_and(|i| {
            i.len().to_const() as usize == want
                && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| format!("{i}")))
                    .is_ok_and(|s| !s.is_empty())
        });
        if !y_ok {
            dropped[3] += 1;
        }
        ok &= y_ok;
    } else if let Some(isa) = spec.rv_raki_isa {
        let res = if want == 2 {
            u16::from_le_bytes([bytes[0], bytes[1]]).decode(isa)
        } else {
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]).decode(isa)
        };
        let r_ok = res.is_ok_and(|inst| {
            // `raki 1.3.2` unwraps `rd`/`rs1`/`rs2` unconditionally in `Display::fmt`
            // for `RFormat`/`MFormat` even when `decode` left a field as `None`.
            if matches!(
                inst.inst_format,
                raki::InstFormat::RFormat | raki::InstFormat::MFormat
            ) && (inst.rd.is_none() || inst.rs1.is_none() || inst.rs2.is_none())
            {
                return false;
            }
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| format!("{inst}")))
                .is_ok_and(|s| !s.is_empty())
        });
        if !r_ok {
            dropped[3] += 1;
        }
        ok &= r_ok;
    }
    // Optional slot 4: riscv-decode (only on pure 32-bit RV64 stream)
    if spec.rv_ref == Some(RiscvRefMode::Word32) {
        let rd_ok = want == 4
            && riscv_decode::decode(u32::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3],
            ]))
            .is_ok();
        if !rd_ok {
            dropped[4] += 1;
        }
        ok &= rd_ok;
    }
    ok
}

fn is_mips_delayed(profile: Profile, bytes: &[u8]) -> bool {
    let Ok((inst, next)) = varcha_mips::decode(profile, bytes, BASE_IP, State::default(), true)
    else {
        return true;
    };
    next != State::default()
        || (inst.modifiers & (varcha_mips::DELAYED | varcha_mips::FORBIDDEN_NEXT)) != 0
}

fn mips_safe_nop(profile: Profile) -> Vec<u8> {
    if profile.options & varcha_mips::MIPS16 != 0 {
        0x6500u16.to_le_bytes().to_vec() // MIPS16 nop
    } else if profile.options & varcha_mips::MICROMIPS != 0 {
        0x0000_0000u32.to_le_bytes().to_vec() // microMIPS 32-bit sll $0,$0,0 (nop)
    } else {
        0x0000_0000u32.to_le_bytes().to_vec() // standard MIPS nop
    }
}

fn build_stream(
    spec: StreamSpec,
    candidates: Vec<Vec<u8>>,
    cs_lib: &CapstoneLib,
    llvm_lib: &LlvmLib,
) -> Result<Stream, String> {
    let mut cs = cs_lib.open(spec.cs_arch, spec.cs_mode, false)?;
    let llvm = if spec.use_llvm {
        Some(llvm_lib.open(spec.llvm_triple, spec.llvm_cpu, spec.llvm_features)?)
    } else {
        None
    };
    let mut llvm_buf = [0u8; 256];

    let mut dropped_names: Vec<(usize, &'static str)> = vec![(0, "varcha"), (1, "capstone")];
    if spec.use_llvm {
        dropped_names.push((2, "llvm"));
    }
    if spec.arm_ref.is_some() {
        dropped_names.push((3, "yaxpeax-arm"));
    } else if spec.mips_yaxpeax {
        dropped_names.push((3, "yaxpeax-mips"));
    } else if spec.power_ref != PowerRefMode::None {
        dropped_names.push((3, "yaxpeax-power"));
    } else if spec.rv_raki_isa.is_some() {
        dropped_names.push((3, "raki"));
    }
    if spec.rv_ref == Some(RiscvRefMode::Word32) {
        dropped_names.push((4, "riscv-decode"));
    }
    let mut dropped_counts = [0usize; 5];

    let pool_total = candidates.len();
    let mut kept = Vec::new();
    let mut mips_delayed_flag = Vec::new();
    for cand in candidates {
        // Test candidate at a 64-byte-aligned address so prefixed Power forms are valid.
        let ok = check_candidate(
            &spec,
            &cand,
            BASE_IP,
            &mut cs,
            llvm.as_ref(),
            &mut llvm_buf,
            &mut dropped_counts,
        );
        if ok {
            if spec.isa == IsaKind::Mips {
                mips_delayed_flag.push(is_mips_delayed(spec.profile, &cand));
            }
            kept.push(cand);
        }
    }
    if kept.is_empty() {
        return Err(format!("stream {} kept 0/{pool_total} candidates", spec.name));
    }
    let pool_kept = kept.len();

    // For MIPS, verify a safe nop filler for any delayed or forbidden-next branch.
    let mips_nop = if spec.isa == IsaKind::Mips {
        let nop = mips_safe_nop(spec.profile);
        if check_candidate(
            &spec,
            &nop,
            BASE_IP,
            &mut cs,
            llvm.as_ref(),
            &mut llvm_buf,
            &mut [0; 5],
        ) {
            Some(nop)
        } else {
            // Fall back to the first non-delayed kept candidate.
            mips_delayed_flag
                .iter()
                .position(|&d| !d)
                .map(|idx| kept[idx].clone())
        }
    } else {
        None
    };

    // For Power10 prefixed streams, pad boundary crossings at offset & 63 == 60 with LE nop.
    let ppc_nop = 0x6000_0000u32.to_le_bytes();

    let mut bytes = Vec::with_capacity(MIN_PASS_INSNS * 4 + 256);
    let mut insns = 0usize;
    let mut rng = Rng(0x5641_5243_4841_0001 ^ spec.name.len() as u64);
    let mut cursor = 0usize;
    while insns < MIN_PASS_INSNS {
        let idx = if cursor < kept.len() {
            let c = cursor;
            cursor += 1;
            c
        } else {
            rng.idx(kept.len())
        };
        let c = &kept[idx];
        // On Power10, an 8-byte prefixed instruction cannot start at byte 60 of a 64-byte block.
        if spec.align_64_prefixed && c.len() == 8 && (bytes.len() & 63) == 60 {
            bytes.extend_from_slice(&ppc_nop);
            insns += 1;
        }
        // On MIPS, keep delayed/forbidden-next branches followed by a non-branch filler.
        if spec.isa == IsaKind::Mips && mips_delayed_flag[idx] {
            if let Some(ref filler) = mips_nop {
                bytes.extend_from_slice(c);
                insns += 1;
                bytes.extend_from_slice(filler);
                insns += 1;
                continue;
            }
            continue;
        }
        bytes.extend_from_slice(c);
        insns += 1;
    }
    if spec.align_64_prefixed {
        while !bytes.len().is_multiple_of(64) {
            bytes.extend_from_slice(&ppc_nop);
            insns += 1;
        }
    }

    let dropped = dropped_names
        .into_iter()
        .map(|(slot, name)| (name, dropped_counts[slot]))
        .collect();

    Ok(Stream {
        spec,
        bytes,
        insns,
        pool_total,
        pool_kept,
        dropped,
    })
}

pub fn all_specs() -> Vec<StreamSpec> {
    use varcha_riscv::ext;
    let rv64_gc_z = ext::GC | ext::ZBA | ext::ZBB | ext::ZBC | ext::ZBS;
    let rv_imac = ext::M | ext::A | ext::C | ext::ZICSR | ext::ZIFENCEI;
    let rv_ima = ext::M | ext::A | ext::ZICSR | ext::ZIFENCEI;

    vec![
        // Arm A32 & T32
        StreamSpec {
            name: "a32-mixed",
            isa: IsaKind::Arm,
            profile: varcha_arm::A32,
            cs_arch: CS_ARCH_ARM,
            cs_mode: CS_MODE_ARM | CS_MODE_V8 | CS_MODE_LITTLE_ENDIAN,
            llvm_triple: "armv8a-unknown-linux-gnu",
            llvm_cpu: "",
            llvm_features: "",
            use_llvm: true,
            arm_ref: Some(ArmRefMode::A32),
            mips_yaxpeax: false,
            power_ref: PowerRefMode::None,
            rv_ref: None,
            rv_raki_isa: None,
            align_64_prefixed: false,
            note: "32-bit ARMv8-A int/mem/branch/VFP mix",
        },
        StreamSpec {
            name: "a32-forms",
            isa: IsaKind::Arm,
            profile: varcha_arm::A32,
            cs_arch: CS_ARCH_ARM,
            cs_mode: CS_MODE_ARM | CS_MODE_V8 | CS_MODE_LITTLE_ENDIAN,
            llvm_triple: "armv8a-unknown-linux-gnu",
            llvm_cpu: "",
            llvm_features: "",
            use_llvm: true,
            arm_ref: None,
            mips_yaxpeax: false,
            power_ref: PowerRefMode::None,
            rv_ref: None,
            rv_raki_isa: None,
            align_64_prefixed: false,
            note: "Broad A32 witness corpus from FORMS32.psv (yaxpeax-arm omitted; rejects 1245/1503)",
        },
        StreamSpec {
            name: "t32-mixed",
            isa: IsaKind::Arm,
            profile: varcha_arm::THUMB,
            cs_arch: CS_ARCH_ARM,
            cs_mode: CS_MODE_THUMB | CS_MODE_V8 | CS_MODE_LITTLE_ENDIAN,
            llvm_triple: "thumbv8a-unknown-linux-gnu",
            llvm_cpu: "",
            llvm_features: "",
            use_llvm: true,
            arm_ref: Some(ArmRefMode::Thumb),
            mips_yaxpeax: false,
            power_ref: PowerRefMode::None,
            rv_ref: None,
            rv_raki_isa: None,
            align_64_prefixed: false,
            note: "Variable 2/4-byte Thumb-16 + Thumb-2 mix (non-IT)",
        },
        StreamSpec {
            name: "t32-thumb16",
            isa: IsaKind::Arm,
            profile: varcha_arm::THUMB,
            cs_arch: CS_ARCH_ARM,
            cs_mode: CS_MODE_THUMB | CS_MODE_V8 | CS_MODE_LITTLE_ENDIAN,
            llvm_triple: "thumbv8a-unknown-linux-gnu",
            llvm_cpu: "",
            llvm_features: "",
            use_llvm: true,
            arm_ref: Some(ArmRefMode::Thumb),
            mips_yaxpeax: false,
            power_ref: PowerRefMode::None,
            rv_ref: None,
            rv_raki_isa: None,
            align_64_prefixed: false,
            note: "Dense 16-bit Thumb witness corpus from FORMS32.psv (non-IT)",
        },
        // MIPS
        StreamSpec {
            name: "mips32r2-le",
            isa: IsaKind::Mips,
            profile: varcha_mips::MIPS32,
            cs_arch: CS_ARCH_MIPS,
            cs_mode: CS_MODE_MIPS32R2 | CS_MODE_LITTLE_ENDIAN,
            llvm_triple: "mipsel-unknown-linux-gnu",
            llvm_cpu: "mips32r2",
            llvm_features: "",
            use_llvm: true,
            arm_ref: None,
            mips_yaxpeax: true,
            power_ref: PowerRefMode::None,
            rv_ref: None,
            rv_raki_isa: None,
            align_64_prefixed: false,
            note: "MIPS32r2 LE corpus from FORMS.psv (filtered across yaxpeax-mips)",
        },
        StreamSpec {
            name: "mips64r6-le",
            isa: IsaKind::Mips,
            profile: varcha_mips::MIPS64.with_options(varcha_mips::R6),
            cs_arch: CS_ARCH_MIPS,
            cs_mode: CS_MODE_MIPS64R6 | CS_MODE_LITTLE_ENDIAN,
            llvm_triple: "mips64el-unknown-linux-gnu",
            llvm_cpu: "mips64r6",
            llvm_features: "",
            use_llvm: true,
            arm_ref: None,
            mips_yaxpeax: false,
            power_ref: PowerRefMode::None,
            rv_ref: None,
            rv_raki_isa: None,
            align_64_prefixed: false,
            note: "MIPS64r6 LE corpus from FORMS.psv",
        },
        StreamSpec {
            name: "micromips32r6-le",
            isa: IsaKind::Mips,
            profile: varcha_mips::MIPS32.with_options(varcha_mips::MICROMIPS | varcha_mips::R6),
            cs_arch: CS_ARCH_MIPS,
            cs_mode: CS_MODE_MICRO32R6 | CS_MODE_LITTLE_ENDIAN,
            llvm_triple: "mipsel-unknown-linux-gnu",
            llvm_cpu: "",
            llvm_features: "+micromips,+mips32r6",
            use_llvm: true,
            arm_ref: None,
            mips_yaxpeax: false,
            power_ref: PowerRefMode::None,
            rv_ref: None,
            rv_raki_isa: None,
            align_64_prefixed: false,
            note: "Variable 16/32-bit microMIPS32r6 LE corpus from FORMS.psv",
        },
        StreamSpec {
            name: "mips16e2-le",
            isa: IsaKind::Mips,
            profile: varcha_mips::MIPS32E2,
            cs_arch: CS_ARCH_MIPS,
            cs_mode: CS_MODE_MIPS16 | CS_MODE_MIPS32 | CS_MODE_LITTLE_ENDIAN,
            llvm_triple: "mipsel-unknown-linux-gnu",
            llvm_cpu: "",
            llvm_features: "+mips16",
            use_llvm: false,
            arm_ref: None,
            mips_yaxpeax: false,
            power_ref: PowerRefMode::None,
            rv_ref: None,
            rv_raki_isa: None,
            align_64_prefixed: false,
            note: "Variable 16/32-bit MIPS16e/e2 LE corpus from FORMS.psv (LLVM 21 lacks MIPS16 disasm)",
        },
        // Power
        StreamSpec {
            name: "ppc64le-scalar",
            isa: IsaKind::Power,
            profile: varcha_power::PPC64.with_options(varcha_power::LITTLE_ENDIAN),
            cs_arch: CS_ARCH_PPC,
            cs_mode: CS_MODE_64 | CS_MODE_LITTLE_ENDIAN,
            llvm_triple: "powerpc64le-unknown-linux-gnu",
            llvm_cpu: "",
            llvm_features: "",
            use_llvm: true,
            arm_ref: None,
            mips_yaxpeax: false,
            power_ref: PowerRefMode::Ppc64Le,
            rv_ref: None,
            rv_raki_isa: None,
            align_64_prefixed: false,
            note: "64-bit LE scalar int/mem/branch/FP mix",
        },
        StreamSpec {
            name: "ppc64be-vsx",
            isa: IsaKind::Power,
            profile: varcha_power::PPC64.with_options(varcha_power::POWER9),
            cs_arch: CS_ARCH_PPC,
            cs_mode: CS_MODE_64 | CS_MODE_BIG_ENDIAN | CS_MODE_PWR9,
            llvm_triple: "powerpc64-unknown-linux-gnu",
            llvm_cpu: "pwr9",
            llvm_features: "",
            use_llvm: true,
            arm_ref: None,
            mips_yaxpeax: false,
            power_ref: PowerRefMode::Ppc64BeV30,
            rv_ref: None,
            rv_raki_isa: None,
            align_64_prefixed: false,
            note: "64-bit BE POWER9 scalar + VMX/VSX mix",
        },
        StreamSpec {
            name: "power10-prefixed",
            isa: IsaKind::Power,
            profile: varcha_power::PPC64.with_options(
                varcha_power::LITTLE_ENDIAN | varcha_power::POWER9 | varcha_power::POWER10,
            ),
            cs_arch: CS_ARCH_PPC,
            cs_mode: CS_MODE_64 | CS_MODE_LITTLE_ENDIAN | CS_MODE_PWR10,
            llvm_triple: "powerpc64le-unknown-linux-gnu",
            llvm_cpu: "pwr10",
            llvm_features: "",
            use_llvm: true,
            arm_ref: None,
            mips_yaxpeax: false,
            power_ref: PowerRefMode::None,
            rv_ref: None,
            rv_raki_isa: None,
            align_64_prefixed: true,
            note: "Mixed 4/8-byte POWER10 prefixed LE (64 B boundary aligned)",
        },
        // RISC-V
        StreamSpec {
            name: "rv64gc-mixed",
            isa: IsaKind::Riscv,
            profile: varcha_riscv::RV64
                .with_extensions(rv64_gc_z)
                .with_options(varcha_riscv::opt::STRICT),
            cs_arch: CS_ARCH_RISCV,
            cs_mode: CS_MODE_RISCV64
                | CS_MODE_RISCV_C
                | CS_MODE_RISCV_FD
                | CS_MODE_RISCV_A
                | CS_MODE_RISCV_ZBA
                | CS_MODE_RISCV_ZBB
                | CS_MODE_RISCV_ZBC
                | CS_MODE_RISCV_ZBS,
            llvm_triple: "riscv64-unknown-linux-gnu",
            llvm_cpu: "",
            llvm_features: "+m,+a,+f,+d,+c,+zba,+zbb,+zbc,+zbs",
            use_llvm: true,
            arm_ref: None,
            mips_yaxpeax: false,
            power_ref: PowerRefMode::None,
            rv_ref: Some(RiscvRefMode::Gc),
            rv_raki_isa: None,
            align_64_prefixed: false,
            note: "Mixed 16/32-bit RV64GC + Zba/b/c/s (raki lacks F/D/bitmanip)",
        },
        StreamSpec {
            name: "rv64imac-mixed",
            isa: IsaKind::Riscv,
            profile: varcha_riscv::RV64
                .with_extensions(rv_imac)
                .with_options(varcha_riscv::opt::STRICT),
            cs_arch: CS_ARCH_RISCV,
            cs_mode: CS_MODE_RISCV64 | CS_MODE_RISCV_C | CS_MODE_RISCV_A,
            llvm_triple: "riscv64-unknown-linux-gnu",
            llvm_cpu: "",
            llvm_features: "+m,+a,+c",
            use_llvm: true,
            arm_ref: None,
            mips_yaxpeax: false,
            power_ref: PowerRefMode::None,
            rv_ref: Some(RiscvRefMode::Imac),
            rv_raki_isa: Some(raki::Isa::Rv64),
            align_64_prefixed: false,
            note: "Mixed 16/32-bit RV64IMAC + Zicsr/Zifencei (includes raki)",
        },
        StreamSpec {
            name: "rv64-32bit",
            isa: IsaKind::Riscv,
            profile: varcha_riscv::RV64
                .with_extensions(rv_ima)
                .with_options(varcha_riscv::opt::STRICT),
            cs_arch: CS_ARCH_RISCV,
            cs_mode: CS_MODE_RISCV64 | CS_MODE_RISCV_A,
            llvm_triple: "riscv64-unknown-linux-gnu",
            llvm_cpu: "",
            llvm_features: "+m,+a",
            use_llvm: true,
            arm_ref: None,
            mips_yaxpeax: false,
            power_ref: PowerRefMode::None,
            rv_ref: Some(RiscvRefMode::Word32),
            rv_raki_isa: Some(raki::Isa::Rv64),
            align_64_prefixed: false,
            note: "Pure 32-bit RV64IMA + Zicsr/Zifencei (all 5 engines)",
        },
        StreamSpec {
            name: "rv32gc-mixed",
            isa: IsaKind::Riscv,
            profile: varcha_riscv::RV32.with_options(varcha_riscv::opt::STRICT),
            cs_arch: CS_ARCH_RISCV,
            cs_mode: CS_MODE_RISCV32 | CS_MODE_RISCV_C | CS_MODE_RISCV_FD | CS_MODE_RISCV_A,
            llvm_triple: "riscv32-unknown-linux-gnu",
            llvm_cpu: "",
            llvm_features: "+m,+a,+f,+d,+c",
            use_llvm: true,
            arm_ref: None,
            mips_yaxpeax: false,
            power_ref: PowerRefMode::None,
            rv_ref: Some(RiscvRefMode::Gc),
            rv_raki_isa: None,
            align_64_prefixed: false,
            note: "Mixed 16/32-bit RV32GC (raki lacks F/D)",
        },
        StreamSpec {
            name: "rv32imac-mixed",
            isa: IsaKind::Riscv,
            profile: varcha_riscv::RV32
                .with_extensions(rv_imac)
                .with_options(varcha_riscv::opt::STRICT),
            cs_arch: CS_ARCH_RISCV,
            cs_mode: CS_MODE_RISCV32 | CS_MODE_RISCV_C | CS_MODE_RISCV_A,
            llvm_triple: "riscv32-unknown-linux-gnu",
            llvm_cpu: "",
            llvm_features: "+m,+a,+c",
            use_llvm: true,
            arm_ref: None,
            mips_yaxpeax: false,
            power_ref: PowerRefMode::None,
            rv_ref: Some(RiscvRefMode::Imac),
            rv_raki_isa: Some(raki::Isa::Rv32),
            align_64_prefixed: false,
            note: "Mixed 16/32-bit RV32IMAC + Zicsr/Zifencei (includes raki)",
        },
    ]
}

pub fn load_stream(
    spec: StreamSpec,
    cs_lib: &CapstoneLib,
    llvm_lib: &LlvmLib,
) -> Result<Stream, String> {
    let candidates = match spec.name {
        "a32-mixed" => a32_mixed_candidates(),
        "a32-forms" => load_arm_forms("32", "a"),
        "t32-mixed" => t32_mixed_candidates(),
        "t32-thumb16" => load_arm_forms("16", "a"),
        "mips32r2-le" => load_mips_forms(&["mips32"]),
        "mips64r6-le" => load_mips_forms(&["mips64r6"]),
        "micromips32r6-le" => load_mips_forms(&["micro32r6"]),
        "mips16e2-le" => load_mips_forms(&["mips16e", "mips16e2"]),
        "ppc64le-scalar" => ppc64_scalar_words()
            .into_iter()
            .map(|w| w.to_le_bytes().to_vec())
            .collect(),
        "ppc64be-vsx" => ppc64_vsx_words()
            .into_iter()
            .map(|w| w.to_be_bytes().to_vec())
            .collect(),
        "power10-prefixed" => power10_prefixed_candidates(),
        "rv64gc-mixed" => load_riscv_forms("64", None),
        "rv64imac-mixed" => load_riscv_forms("64", None),
        "rv64-32bit" => load_riscv_forms("64", Some(4)),
        "rv32gc-mixed" => load_riscv_forms("32", None),
        "rv32imac-mixed" => load_riscv_forms("32", None),
        other => return Err(format!("unknown stream {other}")),
    };
    build_stream(spec, candidates, cs_lib, llvm_lib)
}
