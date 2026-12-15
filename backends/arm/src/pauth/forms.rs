//! The selector consists of all fixed encoding bits, with each operand
//! field set to zero. Retain the distinct pre-indexed load keys.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Shape {
    Pointer,
    Unary,
    Generic,
    SignPc,
    Triple,
    AuthReg,
    AuthLabel,
    BranchZero,
    Branch,
    Return,
    ReturnReg,
    ReturnLabel,
    Exception,
    Load,
}
use Shape::*;

impl Shape {
    const fn variable(self) -> u32 {
        match self {
            Pointer | Branch => 0x3ff,
            Unary | ReturnReg => 31,
            Generic => 0x1f_03ff,
            AuthReg | BranchZero => 31 << 5,
            AuthLabel | ReturnLabel => 0xffff << 5,
            Load => (1 << 22) | (511 << 12) | 0x3ff,
            SignPc | Triple | Return | Exception => 0,
        }
    }
}

/// A dedicated A64 pointer authentication encoding. The fourteen
/// compatible HINT aliases remain in [system::Hint].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Form {
    pub(super) code: u32,
    pub(super) name: &'static str,
    pub(super) shape: Shape,
}

const fn form(code: u32, name: &'static str, shape: Shape) -> Form {
    Form { code, name, shape }
}

const ONE: &[Form] = &[
    form(0xdac1_0000, "pacia", Pointer),
    form(0xdac1_0400, "pacib", Pointer),
    form(0xdac1_0800, "pacda", Pointer),
    form(0xdac1_0c00, "pacdb", Pointer),
    form(0xdac1_1000, "autia", Pointer),
    form(0xdac1_1400, "autib", Pointer),
    form(0xdac1_1800, "autda", Pointer),
    form(0xdac1_1c00, "autdb", Pointer),
    form(0xdac1_23e0, "paciza", Unary),
    form(0xdac1_27e0, "pacizb", Unary),
    form(0xdac1_2be0, "pacdza", Unary),
    form(0xdac1_2fe0, "pacdzb", Unary),
    form(0xdac1_33e0, "autiza", Unary),
    form(0xdac1_37e0, "autizb", Unary),
    form(0xdac1_3be0, "autdza", Unary),
    form(0xdac1_3fe0, "autdzb", Unary),
    form(0xdac1_43e0, "xpaci", Unary),
    form(0xdac1_47e0, "xpacd", Unary),
    form(0xdac1_83fe, "pacnbiasppc", SignPc),
    form(0xdac1_87fe, "pacnbibsppc", SignPc),
    form(0xdac1_8bfe, "pacia171615", Triple),
    form(0xdac1_8ffe, "pacib171615", Triple),
    form(0xdac1_901e, "autiasppcr", AuthReg),
    form(0xdac1_941e, "autibsppcr", AuthReg),
    form(0xdac1_a3fe, "paciasppc", SignPc),
    form(0xdac1_a7fe, "pacibsppc", SignPc),
    form(0xdac1_bbfe, "autia171615", Triple),
    form(0xdac1_bffe, "autib171615", Triple),
];
const TWO: &[Form] = &[form(0x9ac0_3000, "pacga", Generic)];
const CONTROL: &[Form] = &[
    form(0xd61f_081f, "braaz", BranchZero),
    form(0xd61f_0c1f, "brabz", BranchZero),
    form(0xd63f_081f, "blraaz", BranchZero),
    form(0xd63f_0c1f, "blrabz", BranchZero),
    form(0xd71f_0800, "braa", Branch),
    form(0xd71f_0c00, "brab", Branch),
    form(0xd73f_0800, "blraa", Branch),
    form(0xd73f_0c00, "blrab", Branch),
    form(0xd65f_0bff, "retaa", Return),
    form(0xd65f_0fff, "retab", Return),
    form(0xd65f_0be0, "retaasppcr", ReturnReg),
    form(0xd65f_0fe0, "retabsppcr", ReturnReg),
    form(0xd69f_0bff, "eretaa", Exception),
    form(0xd69f_0fff, "eretab", Exception),
];
const LABEL: &[Form] = &[
    form(0xf380_001f, "autiasppc", AuthLabel),
    form(0xf3a0_001f, "autibsppc", AuthLabel),
    form(0x5500_001f, "retaasppc", ReturnLabel),
    form(0x5520_001f, "retabsppc", ReturnLabel),
];
const LOAD: &[Form] = &[
    form(0xf820_0400, "ldraa", Load),
    form(0xf820_0c00, "ldraa", Load),
    form(0xf8a0_0400, "ldrab", Load),
    form(0xf8a0_0c00, "ldrab", Load),
];

/// All 51 dedicated encodings, irrespective of active features.
pub fn forms() -> impl Iterator<Item = Form> {
    [ONE, TWO, CONTROL, LABEL, LOAD]
        .into_iter()
        .flatten()
        .copied()
}

/// The backward-compatible HINT aliases use their existing selector
/// operand and the ordinary HINT assembly and formatting paths.
pub fn hints() -> impl Iterator<Item = system::Hint> {
    [7, 8, 10, 12, 14, 24, 25, 26, 27, 28, 29, 30, 31, 39]
        .into_iter()
        .filter_map(system::Hint::from_immediate)
}

pub(super) fn identify(w: u32) -> Option<Form> {
    let group = match w >> 24 {
        0xda if w >> 16 == 0xdac1 => ONE,
        0x9a if w & 0xffe0_fc00 == 0x9ac0_3000 => TWO,
        0xd6 | 0xd7 if w & 0x001f_f800 == 0x001f_0800 => CONTROL,
        0x55 | 0xf3 if w & 31 == 31 => LABEL,
        0xf8 if w & 0x0020_0400 == 0x0020_0400 => LOAD,
        _ => return None,
    };
    group.iter().copied().find(|f| {
        // Rm=31 in this group selects the older, operand-free return.
        w & !f.shape.variable() == f.code && !(f.shape == ReturnReg && w & 31 == 31)
    })
}

impl Form {
    /// The form ID: the fixed encoding bits with operand fields cleared.
    pub const fn code(self) -> u32 {
        self.code
    }
    /// Lowercase mnemonic, for example `"autiasppc"` or `"ldraa"`.
    pub const fn mnemonic(self) -> &'static str {
        self.name
    }
    /// Required bit in `Profile::options`: [`crate::PAUTH_LR`] for the FEAT_PAuth_LR forms,
    /// otherwise [`crate::PAUTH`].
    pub const fn options(self) -> u64 {
        match self.shape {
            SignPc | Triple | AuthReg | AuthLabel | ReturnReg | ReturnLabel => PAUTH_LR,
            _ => PAUTH,
        }
    }
    /// Whether the form is LDRAA or LDRAB.
    pub const fn is_load(self) -> bool {
        matches!(self.shape, Load)
    }
    /// Whether the form is the pre-indexed writeback variant of LDRAA or LDRAB.
    pub const fn writeback(self) -> bool {
        self.is_load() && self.code & 0x800 != 0
    }
    /// An encoded reference to a modifier address, never the branch destination.
    pub const fn has_label(self) -> bool {
        matches!(self.shape, AuthLabel | ReturnLabel)
    }
    /// Number of explicit operands.
    pub const fn arity(self) -> usize {
        match self.shape {
            SignPc | Triple | Return | Exception => 0,
            Unary | AuthReg | AuthLabel | BranchZero | ReturnReg | ReturnLabel => 1,
            Pointer | Branch | Load => 2,
            Generic => 3,
        }
    }
    /// Resolve an exact form ID returned by [`Form::code`], or None.
    pub fn from_code(code: u32) -> Option<Self> {
        identify(code).filter(|f| f.code == code)
    }
    /// The form of a decoded or constructed A64 instruction, or None for other targets, modes
    /// and words.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return None;
        }
        Self::from_code(i.code)
    }
    /// Select by mnemonic. Only the loads accept writeback.
    pub fn named(name: &str, writeback: bool) -> Option<Self> {
        forms().find(|f| f.name.eq_ignore_ascii_case(name) && f.writeback() == writeback)
    }
}
