//! Extended A64 system operations and checked construction. Register
//! selectors describe the encoding independently of actual register access.
use super::*;
use Operand::Index;
const WFET: u32 = 0xd503_1000;
const WFIT: u32 = 0xd503_1020;
const SB: u32 = 0xd503_30ff;
pub(crate) const DSB_NXS: u32 = 0xd503_323f;
const MSRR: u32 = 0xd550_0000;
const MRRS: u32 = 0xd570_0000;
pub(super) const SYSP: u32 = 0xd548_0000;
const UAO: u32 = 0xd500_407f;
const PAN: u32 = 0xd500_409f;
const SSBS: u32 = 0xd503_403f;
const DIT: u32 = 0xd503_405f;
const TCO: u32 = 0xd503_409f;
const ALLINT: u32 = 0xd501_401f;
const PM: u32 = 0xd501_421f;
const TENTER: u32 = 0xd4e0_0000;
const TEXIT: u32 = 0xd6ff_03e0;
const TCHANGEF_REG: u32 = 0xd580_0000;
const TCHANGEB_REG: u32 = 0xd584_0000;
const TCHANGEF_IMM: u32 = 0xd590_0000;
const TCHANGEB_IMM: u32 = 0xd594_0000;
/// Form ID of an [MSR (immediate)](https://www.scs.stanford.edu/~zyedidia/arm64/msr_imm.html)
/// word whose op1, op2 and CRm select no PSTATE field. The ID is the fixed
/// `MSR_SI_pstate` bits with Rt clear, so it never equals a decodable word.
///
/// Arm's `<pstatefield>` grammar has no spelling for these selectors and the
/// operation pseudocode ends in UNDEFINED. The decoder keeps the word for
/// inspection and replay with `available = false` and [Flow::Trap]. The
/// operands are op1, CRm, op2 and the fixed XZR source, printed with the
/// generic `s0_<op1>_c4_c<CRm>_<op2>` spelling also used by LLVM. No profile
/// enables the form. Checked encoding and assembly return [Error::Invalid].
pub const UNALLOCATED_PSTATE: u32 = 0xd500_4000;
/// Fixed bits of every MSR (immediate) word: op0 = 0, L = 0, CRn = 4, Rt = 31.
const PSTATE_MASK: u32 = 0xfff8_f01f;
const PSTATE_BITS: u32 = 0xd500_401f;
const TINDEX: [u32; 6] = [
    TENTER,
    TEXIT,
    TCHANGEF_REG,
    TCHANGEB_REG,
    TCHANGEF_IMM,
    TCHANGEB_IMM,
];

const FIELDS: [(u32, &str); 10] = [
    (SPSEL, "spsel"),
    (DAIFSET, "daifset"),
    (DAIFCLR, "daifclr"),
    (UAO, "uao"),
    (PAN, "pan"),
    (SSBS, "ssbs"),
    (DIT, "dit"),
    (TCO, "tco"),
    (ALLINT, "allint"),
    (PM, "pm"),
];

/// A64 system form. Hints, streaming-state changes and flags have their
/// own catalogs. Only explicit transfers have register operand masks.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub struct Form(u32);

const BASE: [u32; 20] = [
    MRS,
    MSR,
    SYS,
    SYSL,
    CLREX,
    DSB,
    DMB,
    ISB,
    ERET,
    DRPS,
    0xd4a0_0001,
    0xd4a0_0002,
    0xd4a0_0003,
    WFET,
    WFIT,
    SB,
    DSB_NXS,
    MSRR,
    MRRS,
    SYSP,
];
/// Enumerate the base forms, the MSR (immediate) PSTATE fields and the FEAT_TEV
/// forms. Catalog positions are local to the build; use [`Form::code`] for identity.
pub fn forms() -> impl Iterator<Item = Form> {
    BASE.into_iter()
        .map(Form)
        .chain(FIELDS.into_iter().map(|(key, _)| Form(key)))
        .chain(TINDEX.into_iter().map(Form))
}

impl Form {
    /// Resolve an exact form ID returned by [`Form::code`], or None.
    pub fn from_code(code: u32) -> Option<Self> {
        if !matches!(code >> 24, 0xd4..=0xd6) {
            return Option::None;
        }
        forms().find(|f| f.0 == code)
    }
    /// The form of a decoded or constructed A64 instruction, or None for other targets, modes
    /// and forms.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return Option::None;
        }
        Self::from_code(i.code)
    }
    /// The form ID: the fixed encoding bits with operand fields clear.
    pub const fn code(self) -> u32 {
        self.0
    }
    /// Lowercase mnemonic, for example `"mrs"` or `"tchangef"`.
    pub const fn mnemonic(self) -> &'static str {
        match self.0 {
            MRS => "mrs",
            SYS => "sys",
            SYSL => "sysl",
            CLREX => "clrex",
            DSB | DSB_NXS => "dsb",
            DMB => "dmb",
            ISB => "isb",
            ERET => "eret",
            DRPS => "drps",
            0xd4a0_0001 => "dcps1",
            0xd4a0_0002 => "dcps2",
            0xd4a0_0003 => "dcps3",
            WFET => "wfet",
            WFIT => "wfit",
            SB => "sb",
            MSRR => "msrr",
            MRRS => "mrrs",
            SYSP => "sysp",
            TENTER => "tenter",
            TEXIT => "texit",
            TCHANGEF_REG | TCHANGEF_IMM => "tchangef",
            TCHANGEB_REG | TCHANGEB_IMM => "tchangeb",
            _ => "msr",
        }
    }
    /// Slots occupied by general-purpose registers, including possible XZR
    /// operands. Excludes the encoded system register in MRS/MSR and MRRS/MSRR.
    pub(crate) const fn gpr_slots(self) -> Option<u8> {
        Some(match self.0 {
            MRS | SYSL | WFET | WFIT | TCHANGEF_IMM | TCHANGEB_IMM => 1,
            MSR => 2,
            MRRS | TCHANGEF_REG | TCHANGEB_REG => 3,
            MSRR => 6,
            SYS => 16,
            SYSP => 24,
            _ => return None,
        })
    }

    /// For an immediate MSR, operand zero is this field number.
    pub fn field(self) -> Option<u8> {
        FIELDS
            .iter()
            .position(|&(k, _)| k == self.0)
            .map(|p| p as u8)
    }
    /// The PSTATE field name of an MSR (immediate) form, for example `"daifset"`.
    pub fn field_name(self) -> Option<&'static str> {
        self.field().map(|id| FIELDS[usize::from(id)].1)
    }
    /// Required bit in Profile.options. MTE2 includes MTE.
    pub const fn options(self) -> u64 {
        if self.0 == TCO { MTE } else { 0 }
    }
    /// Required bit in Profile.extensions.
    pub const fn extensions(self) -> u64 {
        match self.0 {
            WFET | WFIT => ext::WFXT,
            SB => ext::SB,
            DSB_NXS => ext::XS,
            MSRR | MRRS => ext::SYSREG128,
            SYSP => ext::SYSINSTR128,
            UAO => ext::UAO,
            PAN => ext::PAN,
            SSBS => ext::SSBS,
            DIT => ext::DIT,
            ALLINT => ext::NMI,
            PM => ext::EBEP,
            TENTER | TEXIT => ext::TEV,
            TCHANGEF_REG | TCHANGEF_IMM | TCHANGEB_REG | TCHANGEB_IMM => ext::S1POE2,
            _ => 0,
        }
    }
    pub(super) fn enabled(self, p: Profile) -> bool {
        self.extensions() & !p.extensions == 0 && (self.0 != TCO || p.options & (MTE | MTE2) != 0)
    }
    /// Operand containing the NB hint (Imm(0) if omitted, Imm(1) if present).
    pub const fn nb_index(self) -> Option<usize> {
        match self.0 {
            TEXIT => Some(0),
            TENTER => Some(1),
            TCHANGEF_REG | TCHANGEF_IMM | TCHANGEB_REG | TCHANGEB_IMM => Some(2),
            _ => Option::None,
        }
    }
    /// Assemble explicit operands at `ip`, checked by encoding and decoding again.
    /// Errors include the [`check_profile`](crate::check_profile) errors, `Error::Alignment` for
    /// an IP that is not a multiple of 4, `Error::Profile` outside A64 or when the form's
    /// extension is disabled, and `Error::Operand` for more than five operands, a `None`
    /// slot or operands that do not round-trip, besides the encoder's field errors.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if p.mode != 64 || !self.enabled(p) {
            return Err(Error::Profile);
        }
        if args.len() > 5 || args.contains(&Operand::None) {
            return Err(Error::Operand);
        }
        let mut i = Instruction::new(p, ip, &[], self.0, self.mnemonic());
        i.operands[..args.len()].copy_from_slice(args);
        let w = encode64(&i)?;
        let mut out = Instruction::new(p, ip, &[], 0, "");
        a64::decode(&mut out, w)?;
        if out.code != self.0 || out.operands != i.operands {
            return Err(Error::Operand);
        }
        out.advance = 4;
        Ok(out)
    }
    /// Build a canonical representative with the required feature enabled.
    #[cfg(feature = "asm")]
    pub fn example(self) -> Result<Instruction<'static>> {
        let p = A64
            .with_options(self.options())
            .with_extensions(self.extensions());
        let w = self.0
            | match self.0 {
                MRS | MSR | MSRR | MRRS => 0x82000,
                SYSP | SYS | SYSL => 0x20420,
                DMB | DSB | ISB | CLREX => 0xf00,
                TCHANGEF_REG | TCHANGEB_REG => 1 << 5,
                TCHANGEF_IMM | TCHANGEB_IMM | TENTER => 3 << 5,
                _ => 0,
            };
        let mut i = Instruction::new(p, 0, &[], 0, "");
        a64::decode(&mut i, w)?;
        i.advance = 4;
        Ok(i)
    }
}

// The form key of a word, or None for an unallocated MSR (immediate).
fn select(w: u32) -> Option<Option<u32>> {
    Some(Some(match w {
        _ if w & !0x3_ffe0 == TENTER => TENTER,
        _ if w & !0x400 == TEXIT => TEXIT,
        _ if matches!(w & !0x2_03ff, TCHANGEF_REG | TCHANGEB_REG) => w & !0x2_03ff,
        _ if matches!(w & !0x3_ffff, TCHANGEF_IMM | TCHANGEB_IMM) => w & !0x3_ffff,
        _ if matches!(w & !31, WFET | WFIT) => w & !31,
        _ if w & !0xf00 == SB => SB,
        _ if w & !0xc00 == DSB_NXS => DSB_NXS,
        _ if matches!(w & 0xfff0_0000, MSRR | MRRS) => w & 0xfff0_0000,
        _ if w & 0xfff8_0000 == SYSP => SYSP,
        _ if matches!(
            w & !0xf00,
            UAO | PAN | SSBS | DIT | TCO | SPSEL | DAIFSET | DAIFCLR
        ) =>
        {
            w & !0xf00
        }
        _ if matches!(w & !0x100, ALLINT | PM) => w & !0x100,
        // Every named PSTATE field, flag operation and SVCR form has been
        // tried by now. The remaining MSR (immediate) selectors are holes.
        _ if w & PSTATE_MASK == PSTATE_BITS => return Some(Option::None),
        _ => return Option::None,
    }))
}

fn should_be_zero(key: u32, w: u32) -> bool {
    key == SB && w & 0xf00 != 0
        || matches!(key, TENTER | TCHANGEF_IMM | TCHANGEB_IMM) && w & 0x1_f000 != 0
}

/// The form ID, modifiers, flow and availability of [decode], without
/// operands.
pub(crate) fn brief(p: &Profile, w: u32) -> Option<Result<a64::base::Head>> {
    use a64::base::Head;
    let Some(key) = select(w)? else {
        return Some(Ok(
            Head::extended(UNALLOCATED_PSTATE, 0, false).with_flow(Flow::Trap)
        ));
    };
    let t = w & 31;
    if matches!(key, MSRR | MRRS | SYSP) && t & 1 != 0 && !(key == SYSP && t == 31) {
        return Some(Err(Error::Invalid));
    }
    let head = if should_be_zero(key, w) {
        Head::extended(key, SYSTEM_SBZ, false)
    } else {
        Head::extended(key, 0, Form(key).enabled(*p))
    };
    Some(Ok(head.with_flow(match key {
        TENTER => Flow::Trap,
        TEXIT => Flow::Return,
        _ => Flow::Next,
    })))
}

pub(crate) fn decode(i: &mut Instruction<'_>, w: u32) -> Option<Result<()>> {
    let Some(key) = select(w)? else {
        return Some(unallocated(i, w));
    };
    let form = Form(key);
    i.available = form.enabled(i.profile);
    let name = form.mnemonic();
    let t = (w & 31) as u16;
    let rt = Reg(32 + t);
    let nb = Imm((w >> 17 & 1).into());
    let index = Imm((w >> 5 & 127).into());
    if should_be_zero(key, w) {
        i.available = false;
        i.modifiers |= SYSTEM_SBZ;
    }
    match key {
        TENTER => {
            set(i, key, name, &[index, nb], 0, 0);
            i.flow = Flow::Trap;
        }
        TEXIT => {
            set(i, key, name, &[Imm((w >> 10 & 1).into())], 0, 0);
            i.flow = Flow::Return;
        }
        TCHANGEF_REG | TCHANGEB_REG => {
            let n = (w >> 5 & 31) as u16;
            set(
                i,
                key,
                name,
                &[rt, Reg(32 + n), nb],
                u8::from(n != 31) << 1,
                u8::from(t != 31),
            );
        }
        TCHANGEF_IMM | TCHANGEB_IMM => {
            set(i, key, name, &[rt, index, nb], 0, u8::from(t != 31));
        }
        WFET | WFIT => set(i, key, name, &[rt], u8::from(t != 31), 0),
        SB => set(i, key, name, &[], 0, 0),
        DSB_NXS => set(i, key, name, &[Imm((w >> 8 & 15).into())], 0, 0),
        MSRR | MRRS | SYSP => {
            if t & 1 != 0 && !(key == SYSP && t == 31) {
                return Some(Err(Error::Invalid));
            }
            let rt2 = Reg((33 + t).min(XZR));
            let sys = Reg((w >> 5) as u16);
            match key {
                MRRS => set(
                    i,
                    key,
                    name,
                    &[rt, rt2, sys],
                    4,
                    if t == 30 { 1 } else { 3 },
                ),
                MSRR => set(
                    i,
                    key,
                    name,
                    &[sys, rt, rt2],
                    if t == 30 { 2 } else { 6 },
                    1,
                ),
                _ => {
                    let args = [
                        Imm((w >> 16 & 7).into()),
                        Index(w >> 8 & 255),
                        Imm((w >> 5 & 7).into()),
                        rt,
                        rt2,
                    ];
                    set(
                        i,
                        key,
                        name,
                        &args,
                        match t {
                            31 => 0,
                            30 => 8,
                            _ => 24,
                        },
                        0,
                    );
                }
            }
        }
        _ => {
            let field = form.field()?;
            let imm = if matches!(key, ALLINT | PM) {
                w >> 8 & 1
            } else {
                w >> 8 & 15
            };
            set(i, key, name, &[Imm(field.into()), Imm(imm.into())], 0, 0);
        }
    }
    Some(Ok(()))
}

/// Keep an MSR (immediate) word with an unallocated op1:op2:CRm selector.
/// The caller has checked the fixed `MSR_SI_pstate` bits.
pub(crate) fn unallocated(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    debug_assert_eq!(w & PSTATE_MASK, PSTATE_BITS);
    let field = |shift: u32, bits: u32| Imm(u64::from(w >> shift & ((1 << bits) - 1)));
    set(
        i,
        UNALLOCATED_PSTATE,
        "msr",
        &[field(16, 3), field(8, 4), field(5, 3), Reg(XZR)],
        0,
        0,
    );
    i.available = false;
    i.flow = Flow::Trap;
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn bits(i: &Instruction<'_>) -> Result<u32> {
    let [a, b, c, d, ..] = i.operands;
    let small = |op, bound| match imm(op)? {
        n if n <= bound => Ok(n),
        _ => Err(Error::Range),
    };
    match i.code {
        TENTER => Ok(small(a, 127)? << 5 | small(b, 1)? << 17),
        TEXIT => Ok(small(a, 1)? << 10),
        TCHANGEF_REG | TCHANGEB_REG => Ok(r(a)? | r(b)? << 5 | small(c, 1)? << 17),
        TCHANGEF_IMM | TCHANGEB_IMM => Ok(r(a)? | small(b, 127)? << 5 | small(c, 1)? << 17),
        WFET | WFIT => r(a),
        SB => Ok(0),
        DSB_NXS => match imm(a)? {
            n @ (2 | 6 | 10 | 14) => Ok(n << 8),
            _ => Err(Error::Range),
        },
        SYSP => {
            let Index(pair @ 0..=255) = b else {
                return Err(Error::Operand);
            };
            Ok(small(a, 7)? << 16 | pair << 8 | small(c, 7)? << 5 | r(d)?)
        }
        MSRR | MRRS => {
            let (gpr, sys) = if i.code == MSRR { (b, a) } else { (a, c) };
            let Reg(selector @ 0x8000..=0xffff) = sys else {
                return Err(Error::Operand);
            };
            Ok(u32::from(selector) << 5 | r(gpr)?)
        }
        ALLINT | PM => Ok(small(b, 1)? << 8),
        UAO | PAN | SSBS | DIT | TCO | DAIFSET | DAIFCLR | SPSEL => Ok(small(b, 15)? << 8),
        UNALLOCATED_PSTATE => Err(Error::Invalid),
        _ => Err(Error::Unsupported),
    }
}
