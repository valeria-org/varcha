//! Processor generations before CPUID. See GENERATIONS.md.
//!
//! Every form has the generation that introduced it. A profile can name
//! an earlier processor in `Profile::extensions_2`. Later forms are then
//! decoded structurally, reported as unavailable, rejected by strict
//! decoding and refused by the encoder. The rules below are written from
//! the Intel manuals cited in GENERATIONS.md and checked against iced.
use super::*;
use forms::Form;

/// The processor generation that introduced a form, oldest first.
///
/// The first five values are processors without CPUID. `Cpuid` is the
/// step at which later 80486 steppings added the CPUID instruction. Forms
/// introduced afterwards are `Feature`: their availability follows the
/// CPUID feature flags, which the other profile words model.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Generation {
    /// 8086 and 8088, with the 8087 coprocessor.
    I8086,
    /// Additions of the 80186 and 80188.
    I80186,
    /// Additions of the 80286 and 80287, including the protected-mode
    /// system forms.
    I80286,
    /// Additions of the 80386 and 80387, including 32-bit operand and
    /// address sizes and the FS and GS segment registers.
    I80386,
    /// Additions of the 80486.
    I80486,
    /// The CPUID instruction of later 80486 steppings.
    Cpuid,
    /// Every later form. CPUID reports its feature.
    Feature,
}

use Generation::*;

impl Generation {
    /// Every generation, oldest first.
    pub const ALL: [Self; 7] = [I8086, I80186, I80286, I80386, I80486, Cpuid, Feature];

    /// Short name of the generation, such as `80386`, `cpuid` or `feature`.
    pub const fn name(self) -> &'static str {
        match self {
            I8086 => "8086",
            I80186 => "80186",
            I80286 => "80286",
            I80386 => "80386",
            I80486 => "80486",
            Cpuid => "cpuid",
            Feature => "feature",
        }
    }

    /// The `Profile::extensions_2` bit that excludes this generation's
    /// additions. The 8086 has none.
    pub const fn excluded_by(self) -> u64 {
        match self {
            I8086 => 0,
            I80186 => NO_80186,
            I80286 => NO_80286,
            I80386 => NO_80386,
            I80486 => NO_80486,
            Cpuid => NO_CPUID,
            Feature => NO_CPUID_FEATURES,
        }
    }

    /// The `Profile::extensions_2` bits of a processor of this generation:
    /// every later generation is excluded. `Feature` selects no bits.
    pub const fn profile_bits(self) -> u64 {
        match self {
            I8086 => NO_80186 | NO_80286 | NO_80386 | NO_80486 | NO_CPUID | NO_CPUID_FEATURES,
            I80186 => NO_80286 | NO_80386 | NO_80486 | NO_CPUID | NO_CPUID_FEATURES,
            I80286 => NO_80386 | NO_80486 | NO_CPUID | NO_CPUID_FEATURES,
            I80386 => NO_80486 | NO_CPUID | NO_CPUID_FEATURES,
            I80486 => NO_CPUID | NO_CPUID_FEATURES,
            Cpuid => NO_CPUID_FEATURES,
            Feature => 0,
        }
    }
}

/// The newest generation a profile admits. `Feature` without any of the
/// generation bits, which is the default for every existing profile.
pub const fn profile_generation(p: Profile) -> Generation {
    let bits = p.extensions_2;
    if bits & NO_80186 != 0 {
        I8086
    } else if bits & NO_80286 != 0 {
        I80186
    } else if bits & NO_80386 != 0 {
        I80286
    } else if bits & NO_80486 != 0 {
        I80386
    } else if bits & NO_CPUID != 0 {
        I80486
    } else if bits & NO_CPUID_FEATURES != 0 {
        Cpuid
    } else {
        Feature
    }
}

/// Profile combinations that `check_profile` rejects. The generation bits
/// form a ceiling: excluding one generation excludes every later one. No
/// generation bit is valid in long mode, and 32-bit mode needs an 80386.
/// The early 8086 decoding rules belong to the 8086 model only.
#[inline]
pub(super) const fn invalid(p: Profile) -> bool {
    let bits = p.extensions_2 & GENERATIONS;
    if bits == 0 {
        return false;
    }
    // Every bit from the lowest one set up to NO_CPUID_FEATURES.
    let low = bits.trailing_zeros();
    bits != GENERATIONS >> low << low
        || p.mode == 64
        || bits & NO_80386 != 0 && p.mode != 16
        || p.extensions_2 & EARLY_16 != 0 && bits & NO_80186 == 0
}

/// Whether the profile admits the generation of a decoded or constructed
/// form. Every profile without generation bits admits every form.
#[inline]
pub(super) fn allows(f: Form, i: &Instruction<'_>) -> bool {
    i.profile.extensions_2 & GENERATIONS == 0 || of(f, i) <= profile_generation(i.profile)
}

/// The generation of a decoded or constructed instruction: its form, the
/// effective address size of count-register branches, and in 16-bit code
/// any 80386 prefix, segment override or segment register. Long-mode
/// instructions are `Feature`, since CPUID reports long mode. Returns
/// `None` for an instruction that names no form.
pub fn generation(i: &Instruction<'_>) -> Option<Generation> {
    if i.profile.target != Target::X86 || !matches!(i.profile.mode, 16 | 32 | 64) {
        return None;
    }
    let f = resolve(i.profile, i.code, i.modifiers)?;
    Some(of(f, i))
}

/// The generation of a form ID under a profile's mode, without prefixes
/// beyond those the ID implies. Count-register branches use the native
/// address size. `Feature` in long mode.
pub fn form_generation(p: Profile, code: u32) -> Result<Generation> {
    check(p)?;
    let mods = form_modifiers(code);
    let f = resolve(p, code, mods).ok_or(Error::Unsupported)?;
    Ok(if p.mode == 64 {
        Feature
    } else {
        form_level(f, p, mods)
    })
}

// The APX selectors that are part of a form ID. None of them occurs in
// 16- or 32-bit code, so the legacy rules below never depend on them.
const fn form_modifiers(code: u32) -> u64 {
    ((code >> 18) & 15) as u64
}

// A few recipes, such as PadLock's, exist at one address size only. The
// form ID is the same at both, as in `op_info`.
fn resolve(p: Profile, code: u32, mods: u64) -> Option<Form> {
    let native = address_bits(p, mods);
    let alternate = if native == 32 { 16 } else { 32 };
    [native, alternate].into_iter().find_map(|addr| {
        let f = forms::form(
            forms::key(code),
            ((code >> 10) & 15) as u8,
            forms::from_size_tag(((code >> 14) & 15) as u8),
            addr,
            mods,
            ((code >> 27) & 7) as u8,
        )
        .ok()?;
        (f.id(mods) == code).then_some(f)
    })
}

fn of(f: Form, i: &Instruction<'_>) -> Generation {
    let p = i.profile;
    if p.mode == 64 {
        return Feature;
    }
    let mut g = form_level(f, p, i.modifiers);
    if g < I80386 && uses_80386_state(i) {
        g = I80386;
    }
    // CR4 is undefined before the Pentium, which reports its extensions
    // through CPUID. An 80486 raises #UD for a move to or from it.
    if matches!(f.op, 0x120 | 0x122) && i.operands().iter().any(cr4) {
        g = Feature;
    }
    g
}

fn cr4(o: &Operand<'_>) -> bool {
    matches!(o, Operand::Reg(id) if Register::from_id(*id).is_ok_and(|r| r.is_cr() && r.index() == 4))
}

// 64h, 65h, 66h and 67h are prefixes from the 80386 on. The 8086 reads
// them as conditional jumps and the 80186 and 80286 raise #UD. In 32-bit
// code the mode itself already requires an 80386.
fn uses_80386_state(i: &Instruction<'_>) -> bool {
    let segment = (i.modifiers & SEGMENT_MASK) >> 8;
    let prefixes = i.bytes.get(..i.opcode_offset).unwrap_or_default();
    i.profile.mode == 16
        && (i.modifiers & (ADDR_OVERRIDE | REL_IP_OVERRIDE) != 0
            || prefixes.iter().any(|&b| matches!(b, 0x64..=0x67)))
        || matches!(segment, 0x64 | 0x65)
        || i.operands().iter().any(
            |o| matches!(o, Operand::Reg(r) if *r == Register::FS.id() || *r == Register::GS.id()),
        )
}

/// The generation of a form under the profile's mode with the given
/// modifiers, which select the address size and the short-branch width.
fn form_level(f: Form, p: Profile, mods: u64) -> Generation {
    let g = operation(f);
    if g >= I80386 {
        return g;
    }
    // A 32-bit operand size needs the 80386. x87 sizes are memory widths.
    let operand_size =
        f.op < 0x200 && !x87::is_opcode(f.op) || matches!(f.op, forms::XCHG_ACC | forms::ARPL);
    // JECXZ, the ECX forms of LOOP and short branches that update EIP
    // are 80386 instructions.
    let ecx = matches!(f.op, 0xe0..=0xe3) && address_bits(p, mods) == 32;
    let eip = forms::short_relative(f.op) && branch_bits(p, 1, mods) == 32;
    if operand_size && f.size == 4 || ecx || eip {
        I80386
    } else {
        g
    }
}

fn operation(f: Form) -> Generation {
    match f.op {
        0xd8..=0xdf => x87(f),
        0x00..=0xff => primary(f),
        historical::KEY => historical(f),
        0x100..=0x1ff => map0f(f),
        forms::XCHG_ACC => I8086,
        forms::ARPL if f.name == "arpl" => I80286,
        _ => Feature,
    }
}

// Intel's 80186/80188 additions: PUSHA, POPA, BOUND, PUSH immediate, IMUL
// immediate, INS, OUTS, shifts by an immediate count, ENTER and LEAVE.
fn primary(f: Form) -> Generation {
    match (f.op, f.g) {
        (0x60..=0x62 | 0x68..=0x6f | 0xc0 | 0xc1 | 0xc8 | 0xc9, _) => I80186,
        (0x63, _) => I80286,
        // INT1 (ICEBP). On the 8086, F1 is a LOCK alias.
        (0xf1, _) => I80386,
        // XABORT and XBEGIN need RTM.
        (0xc6 | 0xc7, 7) => Feature,
        _ => I8086,
    }
}

// The 8087 set, then 80287 and 80387 additions. The P6 conditional moves
// and comparisons need CMOV, FISTTP needs SSE3.
fn x87(f: Form) -> Generation {
    match f.name {
        "fcmovb" | "fcmove" | "fcmovbe" | "fcmovu" | "fcmovnb" | "fcmovne" | "fcmovnbe"
        | "fcmovnu" | "fcomi" | "fucomi" | "fcomip" | "fucomip" | "fisttp" => Feature,
        "fucom" | "fucomp" | "fucompp" | "fprem1" | "fsin" | "fcos" | "fsincos" => I80386,
        // The 80387SL device and signature words.
        "fnstdw" | "fnstsg" => I80386,
        // 32-bit environment and state layouts.
        "fldenv" | "fnstenv" | "frstor" | "fnsave" if matches!(f.size, 28 | 108) => I80386,
        // FSETPM, and the 80287XL FRSTPM.
        "fnsetpm" | "frstpm" => I80286,
        // FNSTSW AX. The 8087 stores the status word to memory only.
        "fnstsw" if f.g >= 8 => I80286,
        _ => I8086,
    }
}

// Opt-in historical encodings, each in the generation that had it. The
// withdrawn and vendor instructions are later than CPUID.
fn historical(f: Form) -> Generation {
    match f.name {
        "storeall" => I80286,
        "loadall" if f.g == 1 => I80286,
        "loadall" | "umov" | "xbts" | "ibts" => I80386,
        "cmpxchg" => I80486,
        _ => Feature,
    }
}

fn map0f(f: Form) -> Generation {
    // Groups 6 and 7 share their keys with later fixed register forms.
    if matches!(f.op, 0x100 | 0x101) {
        return match f.name {
            "sldt" | "str" | "lldt" | "ltr" | "verr" | "verw" | "sgdt" | "sidt" | "lgdt"
            | "lidt" | "smsw" | "lmsw" => I80286,
            "invlpg" => I80486,
            _ => Feature,
        };
    }
    match (f.op, f.g) {
        // LAR, LSL and CLTS.
        (0x102 | 0x103 | 0x106, _) => I80286,
        // UD2, UD1 and UD0 raise #UD from the 80286 on, as any undefined
        // 0F opcode does. iced assigns all three to the 80286.
        (0x10b | 0x1b9 | 0x1ff, _) => I80286,
        // INVD, WBINVD, CMPXCHG, XADD and BSWAP.
        (0x108 | 0x1b0 | 0x1b1 | 0x1c0 | 0x1c1 | 0x1c8, _) => I80486,
        (0x109, _) if f.name == "wbinvd" => I80486,
        // The AMD alternate CR8 encoding needs CPUID.80000001H:ECX[4].
        (0x120 | 0x122, 1) => Feature,
        // MOV to and from CR, DR and TR, long Jcc, SETcc, PUSH and POP of
        // FS and GS, BT, BTS, BTR, BTC, SHLD, SHRD, IMUL r, r/m, LSS, LFS,
        // LGS, MOVZX, MOVSX, BSF and BSR. RSM came with the 386SL.
        (
            0x120..=0x124
            | 0x126
            | 0x180..=0x1a1
            | 0x1a3..=0x1a5
            | 0x1a8..=0x1ad
            | 0x1af
            | 0x1b2..=0x1b7
            | 0x1ba..=0x1bf,
            _,
        ) => I80386,
        (0x1a2, _) => Cpuid,
        _ => Feature,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ceilings_are_suffixes() {
        let bits = [
            NO_80186,
            NO_80286,
            NO_80386,
            NO_80486,
            NO_CPUID,
            NO_CPUID_FEATURES,
        ];
        assert_eq!(bits.iter().fold(0, |a, b| a | b), GENERATIONS);
        for (n, g) in Generation::ALL.into_iter().enumerate() {
            let mask = g.profile_bits();
            assert_eq!(mask, bits[n.min(6)..].iter().fold(0, |a, b| a | b));
            let p = Profile::new(Target::X86, 16).with_extensions_2(mask);
            assert_eq!(profile_generation(p), g);
            assert!(!invalid(p), "{g:?}");
            if n > 0 {
                assert_eq!(g.excluded_by(), bits[n - 1]);
            }
        }
        for mask in 1..64u64 {
            let bits = mask << 11;
            let p = Profile::new(Target::X86, 16).with_extensions_2(bits);
            let suffix = Generation::ALL.iter().any(|g| g.profile_bits() == bits);
            assert_eq!(invalid(p), !suffix, "{bits:#x}");
        }
    }
}
