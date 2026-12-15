//! ISA-set feature columns, independent of how the caller selects a
//! processor profile. These tests are created only on explicit query.
use super::*;
use crate::vector as simd;
use Requirements as Req;
use forms::Form;

const AVX_BIT: CpuidTest = bit(1, 0, Ecx, 28);
const GFNI_BIT: CpuidTest = bit(7, 0, Ecx, 8);
const VAES_BIT: CpuidTest = bit(7, 0, Ecx, 9);
const AES_BIT: CpuidTest = bit(1, 0, Ecx, 25);
const PCLMUL_BIT: CpuidTest = bit(1, 0, Ecx, 1);
const VPCLMUL_BIT: CpuidTest = bit(7, 0, Ecx, 10);
const ACE_BIT: CpuidTest = bit(7, 1, Ecx, 11);
const ACE_V1: CpuidTest = CpuidTest {
    leaf: 0x1d,
    subleaf: 2,
    register: Eax,
    ..AVX10_V1
};
const AMX_BIT: CpuidTest = bit(7, 0, Edx, 24);
const VL: CpuidTest = bit(7, 0, Ebx, 31);
const FOUNDATION: CpuidTest = bit(7, 0, Ebx, 16);

pub(super) fn requirements(f: Form, i: &Instruction<'_>) -> Option<Req> {
    let evex = i.modifiers & EVEX != 0;
    if let Some(kind) = ace::lookup(f.op, f.g) {
        return Some(ace_gates(f, kind));
    }
    if amx::contains(f.op) && !evex {
        let kind = AmxOp::lookup(f.op, f.g, f.subop)?;
        return amx_gates(f, kind);
    }
    if evex {
        if let Some(version) = avx10::version(f.op, f.g) {
            return additions(f, version);
        }
        if !f.is_evex_vector() {
            return None;
        }
        return avx512(forms::requires(f, i.modifiers, i.operands()));
    }
    if matches!(f.op, 0x541..=0x54b | 0x590..=0x593 | 0x598 | 0x599) {
        return avx512(apx::requires(f));
    }
    if f.op >= 0x300 && simd0f::applies(f) {
        return Some(Req::single(&[if simd0f::needs_avx2(f) {
            bit(7, 0, Ebx, 5)
        } else {
            AVX_BIT
        }]));
    }
    if !simd::vex(f.op) {
        return None;
    }
    if (0x700..0x800).contains(&f.op) {
        match map38::extension(f) {
            AVX_VNNI => return Some(Req::single(&[bit(7, 1, Eax, 4)])),
            AVX_VNNI_INT8 => return Some(Req::single(&[bit(7, 1, Edx, 4)])),
            AVX_VNNI_INT16 => return Some(Req::single(&[bit(7, 1, Edx, 10)])),
            AVX_NE_CONVERT => return Some(Req::single(&[bit(7, 1, Edx, 5)])),
            AVX_IFMA => return Some(Req::single(&[bit(7, 1, Eax, 23)])),
            SHA512 => return Some(Req::single(&[bit(7, 1, Eax, 0), AVX_BIT])),
            SM4 => return Some(Req::single(&[bit(7, 1, Eax, 2), AVX_BIT])),
            _ => {}
        }
    }
    let bits = forms::requires(f, i.modifiers, i.operands());
    if bits & AVX512F != 0 {
        return avx512(bits);
    }
    Some(match bits & !AVX {
        0 if bits == AVX => Req::single(&[AVX_BIT]),
        AVX2 => Req::single(&[bit(7, 0, Ebx, 5)]),
        F16C => Req::single(&[bit(1, 0, Ecx, 29)]),
        GFNI => Req::single(&[GFNI_BIT, AVX_BIT]),
        AES => Req::single(&[AES_BIT, AVX_BIT]),
        VAES => Req::single(&[VAES_BIT]),
        PCLMULQDQ => Req::single(&[PCLMUL_BIT, AVX_BIT]),
        VPCLMULQDQ => Req::single(&[VPCLMUL_BIT]),
        FMA => Req::single(&[bit(1, 0, Ecx, 12), AVX_BIT]),
        SM3 => Req::single(&[bit(7, 1, Eax, 1), AVX_BIT]),
        _ => return None,
    })
}

fn avx512(bits: u64) -> Option<Req> {
    let vl = bits & AVX512VL != 0;
    let (main, alternative) = match bits & !(AVX512F | AVX512VL) {
        0 if bits & AVX512F != 0 => (FOUNDATION, true),
        AVX512DQ => (bit(7, 0, Ebx, 17), true),
        AVX512IFMA => (bit(7, 0, Ebx, 21), true),
        AVX512PF => (bit(7, 0, Ebx, 26), false),
        AVX512ER => (bit(7, 0, Ebx, 27), false),
        AVX512CD => (bit(7, 0, Ebx, 28), true),
        AVX512BW => (bit(7, 0, Ebx, 30), true),
        AVX512VBMI => (bit(7, 0, Ecx, 1), true),
        AVX512VBMI2 => (bit(7, 0, Ecx, 6), true),
        AVX512VNNI => (bit(7, 0, Ecx, 11), true),
        AVX512BITALG => (bit(7, 0, Ecx, 12), true),
        AVX512VPOPCNTDQ => (bit(7, 0, Ecx, 14), true),
        AVX5124VNNIW => (bit(7, 0, Edx, 2), false),
        AVX5124FMAPS => (bit(7, 0, Edx, 3), false),
        AVX512VP2INTERSECT => (bit(7, 0, Edx, 8), false),
        AVX512FP16 => (bit(7, 0, Edx, 23), true),
        AVX512BF16 => (bit(7, 1, Eax, 5), true),
        GFNI | VAES | VPCLMULQDQ => {
            // The SDM lists VL for EVEX.128/256 and F for EVEX.512.
            // These extensions retain their own bit on the AVX10 path.
            let feature = if bits & VAES != 0 {
                VAES_BIT
            } else if bits & GFNI != 0 {
                GFNI_BIT
            } else {
                VPCLMUL_BIT
            };
            return Some(Req::either(
                &[feature, if vl { VL } else { FOUNDATION }],
                &[feature, AVX10_ENABLED, AVX10_V1],
            ));
        }
        _ => return None,
    };
    let legacy = [main, VL];
    let version = [AVX10_ENABLED, AVX10_V1];
    Some(Req::either(
        &legacy[..1 + usize::from(vl)],
        if alternative { &version } else { &[] },
    ))
}

fn additions(f: Form, version: u8) -> Option<Req> {
    if version == 1 {
        let feature = match avx10::matrix::extension(f.op, f.g) {
            AVX10_BMM => bit(0x24, 1, Ecx, 1),
            AVX10_BFLY => bit(0x24, 1, Ecx, 7),
            _ if f.op == 0xe6f => bit(7, 1, Eax, 31),
            _ if f.op == 0x7da => bit(7, 1, Eax, 2),
            _ => return None,
        };
        return Some(Req::single(&[AVX10_ENABLED, feature]));
    }
    let path = [
        AVX10_ENABLED,
        CpuidTest {
            value: u32::from(version),
            ..AVX10_V1
        },
    ];
    Some(if avx10::auxiliary1(f.op, f.g) {
        Req::either(&path, &[bit(0x24, 1, Ecx, 2)])
    } else if avx10_aux::contains(f.op, f.g) {
        Req::either(&path, &[bit(0x24, 1, Ecx, 3)])
    } else {
        Req::single(&path)
    })
}

fn ace_gates(f: Form, kind: AceOp) -> Req {
    let extra = match kind.extensions_2() {
        ACE_OP_FP16 => bit(0x1d, 2, Eax, 16),
        ACE_OP_FP32 => bit(0x1d, 2, Eax, 17),
        ACE_OP_FP64 => bit(0x1d, 2, Eax, 18),
        ACE_2 => CpuidTest { value: 2, ..ACE_V1 },
        _ => ACE_V1,
    };
    let ace = [ACE_BIT, extra];
    if ace::shared_row(f) {
        Req::either(&[bit(0x1e, 1, Eax, 7)], &ace)
    } else {
        Req::single(&ace)
    }
}

/// LDTILECFG and STTILECFG promoted to EVEX keep the two paths of their
/// VEX forms, AMX-TILE or ACE, each with APX_F. XED adds the ACE path to
/// APX_F_AMX_BASE in datafiles/ace-1/cpuid.xed.txt, as to AMX_TILE_BASE.
pub(super) fn promoted_tile_config() -> Req {
    Req::either(&[APX_F, AMX_BIT], &[APX_F, ACE_BIT, ACE_V1])
}

fn amx_gates(f: Form, kind: AmxOp) -> Option<Req> {
    let mirror = |n| bit(0x1e, 1, Eax, n);
    Some(match kind.extensions() & !AMX_TILE {
        0 if f.op == 0xc49 => Req::either(&[AMX_BIT], &[ACE_BIT, ACE_V1]),
        0 => Req::single(&[AMX_BIT]),
        AMX_BF16 => Req::either(&[AMX_BIT, bit(7, 0, Edx, 22)], &[mirror(1)]),
        AMX_INT8 => Req::either(&[AMX_BIT, bit(7, 0, Edx, 25)], &[mirror(0)]),
        AMX_COMPLEX => Req::either(&[bit(7, 1, Edx, 8)], &[mirror(2)]),
        AMX_FP16 => Req::either(&[AMX_BIT, bit(7, 1, Eax, 21)], &[mirror(3)]),
        AMX_FP8 => Req::single(&[mirror(4)]),
        AMX_MOVRS => Req::single(&[mirror(8)]),
        _ => return None,
    })
}
