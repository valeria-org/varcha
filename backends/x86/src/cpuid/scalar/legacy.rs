//! Legacy SIMD, AMD XOP/FMA4, and vendor crypto CPUID columns.
//! Called only after scalar cases (including MOVNTI, TBM and LWP).
use super::*;
use crate::vector as simd;

const MMX_BIT: CpuidTest = bit(1, 0, Edx, 23);
const SSE_BIT: CpuidTest = bit(1, 0, Edx, 25);
const SSE2_BIT: CpuidTest = bit(1, 0, Edx, 26);
const SSSE3_BIT: CpuidTest = bit(1, 0, Ecx, 9);
const XOP_BIT: CpuidTest = bit(EXT, 0, Ecx, 11);

// AMD 22466, Table 2. Also covers SFENCE and the four cache hints.
pub(super) fn mmx_ext() -> Requirements {
    Requirements::either(&[SSE_BIT], &[bit(EXT, 0, Edx, 22)])
}

pub(super) fn requirements(i: &Instruction<'_>, f: forms::Form) -> Option<Requirements> {
    if padlock::opcode(f.op) {
        return padlock_bits(padlock_info(i)?.op);
    }
    if let Some(op) = keylocker::operation(f.op, f.g, f.subop) {
        let bits = op.extensions();
        let tests = [
            bit(7, 0, Ecx, 23),
            bit(0x19, 0, Ebx, 0),
            bit(0x19, 0, Ebx, 2),
        ];
        let n = 1 + usize::from(bits & AESKLE != 0) + usize::from(bits & WIDE_KL != 0);
        return Some(Requirements::single(&tests[..n]));
    }
    if mmx::contains(f.op, f.g, f.size) || f.op == map3a::MMX_ALIGN && f.g == 0 {
        return Some(mmx_bits(f));
    }
    let test = match f.op {
        op if xop::contains(op) => XOP_BIT,
        0x200..=0x2ff if f.size != 2 && (simd0f::applies(f) || simd::is_vector(f.op)) => {
            sse_bits(f)
        }
        0x600..=0x6ff | 0xa00..=0xbff => match forms::requires(f, i.modifiers, i.operands()) {
            SSSE3 => SSSE3_BIT,
            SSE41 => bit(1, 0, Ecx, 19),
            SSE42 => bit(1, 0, Ecx, 20),
            AES => bit(1, 0, Ecx, 25),
            SHA => bit(7, 0, Ebx, 29),
            GFNI => bit(7, 0, Ecx, 8),
            PCLMULQDQ => bit(1, 0, Ecx, 1),
            bits if bits == AVX | FMA4 => bit(EXT, 0, Ecx, 16),
            bits if bits == AVX | XOP => XOP_BIT, // VPERMIL2PS/PD
            _ => return None,
        },
        _ => return None,
    };
    Some(Requirements::single(&[test]))
}

fn mmx_bits(f: forms::Form) -> Requirements {
    let test = match f.op {
        0x22a | 0x22c | 0x22d if f.g == 0 => SSE_BIT,
        0x22a | 0x22c | 0x22d | 0x2d6 => SSE2_BIT,
        0x270 | 0x2c4 | 0x2c5 | 0x2d7 | 0x2da | 0x2de | 0x2e0 | 0x2e3 | 0x2e4 | 0x2e7 | 0x2ea
        | 0x2ee | 0x2f6 | 0x2f7 => return mmx_ext(),
        0x2d4 | 0x2f4 | 0x2fb => return Requirements::single(&[SSE2_BIT, MMX_BIT]),
        op if mmx::map38(op) || op == map3a::MMX_ALIGN => {
            return Requirements::single(&[SSSE3_BIT, MMX_BIT]);
        }
        _ => MMX_BIT,
    };
    Requirements::single(&[test])
}

fn sse_bits(f: forms::Form) -> CpuidTest {
    // The low two group bits hold the mandatory prefix. REX.W does
    // not distinguish the feature, even on GP/vector conversions.
    match (f.op, f.g & 3) {
        (0x278 | 0x279, _) | (0x22b, 2 | 3) => bit(EXT, 0, Ecx, 6), // SSE4a
        (0x212 | 0x216, 2 | 3) | (0x27c | 0x27d | 0x2d0 | 0x2f0, _) => bit(1, 0, Ecx, 0),
        (0x25a | 0x25b, _) => SSE2_BIT, // conversions including CVTPS2PD
        (0x210..=0x25f | 0x2ae | 0x2c2 | 0x2c6, 0 | 2) => SSE_BIT,
        _ => SSE2_BIT,
    }
}

fn padlock_bits(op: PadLockOp) -> Option<Requirements> {
    use PadLockOp::*;
    let n = match op {
        Xstore => 2,
        Xcryptecb | Xcryptcbc | Xcryptcfb | Xcryptofb => 6,
        Xsha1 | Xsha256 => 10,
        Montmul => 12,
        // The extra selectors use Zhaoxin's leaf layout.
        Sm2 => 0,
        Sm3 | Sm4 => 4,
        Xrng2 => 22,
        Xsha384 | Xsha512 => 25,
        Montmul2 | Xmodexp => 27,
        // VIA and Zhaoxin assign different bits to the same instruction.
        Xcryptctr => return None,
    };
    Some(Requirements::single(&[
        bit(0xc000_0001, 0, Edx, n),
        bit(0xc000_0001, 0, Edx, n + 1),
    ]))
}
