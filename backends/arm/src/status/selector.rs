//! A-profile and M-profile status and banked register selectors.
use super::*;

/// Direction and source class of the transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Read a status/special register (`MRS`).
    Read,
    /// Write a status/special register (`MSR`).
    Write,
    /// A32 MSR with an expanded immediate value.
    Immediate,
}

/// A status register or an explicitly named register in a different bank.
/// [Register::Banked] takes the six-bit R:M:M1 field, including the SPSR
/// selector in bit 5. [Register::Mainline] takes the M-profile SYSm number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Register {
    /// Current Program Status Register (`CPSR`/`APSR`).
    Current,
    /// Saved Program Status Register (`SPSR`).
    Saved,
    /// Banked register selector.
    Banked(u8),
    /// Armv8-M Mainline `SYSm` special register selector.
    Mainline(u8),
}

const SAVED: u16 = 752;
const BANK: u16 = 768;
const M: u16 = 832;
const M_WRITE: u16 = 864;
pub(crate) const FIRST: u16 = 736;
const SPECIAL: u16 = 876;
pub(crate) const LAST: u16 = SPECIAL + SPECIAL_REGS.len() as u16 - 1;

// DDI0553B.v C2.4.125 and C2.4.126. Keep the sparse SYSm value
// separate from the public register ID and the twelve masked xPSR views.
const SPECIAL_REGS: [(u8, &str); 25] = [
    (32, "pac_key_p_0"),
    (33, "pac_key_p_1"),
    (34, "pac_key_p_2"),
    (35, "pac_key_p_3"),
    (36, "pac_key_u_0"),
    (37, "pac_key_u_1"),
    (38, "pac_key_u_2"),
    (39, "pac_key_u_3"),
    (136, "msp_ns"),
    (137, "psp_ns"),
    (138, "msplim_ns"),
    (139, "psplim_ns"),
    (144, "primask_ns"),
    (145, "basepri_ns"),
    (147, "faultmask_ns"),
    (148, "control_ns"),
    (152, "sp_ns"),
    (160, "pac_key_p_0_ns"),
    (161, "pac_key_p_1_ns"),
    (162, "pac_key_p_2_ns"),
    (163, "pac_key_p_3_ns"),
    (164, "pac_key_u_0_ns"),
    (165, "pac_key_u_1_ns"),
    (166, "pac_key_u_2_ns"),
    (167, "pac_key_u_3_ns"),
];
fn special(sys: u8) -> Option<u16> {
    SPECIAL_REGS
        .iter()
        .position(|&(k, _)| k == sys)
        .map(|pos| SPECIAL + pos as u16)
}

// Each selector is a register view. A masked destination has its own ID
// so a write to CPSR_c cannot be confused with a write to CPSR_f.
const PSR: [&str; 32] = [
    "cpsr",
    "cpsr_c",
    "cpsr_x",
    "cpsr_xc",
    "cpsr_s",
    "cpsr_sc",
    "cpsr_sx",
    "cpsr_sxc",
    "cpsr_f",
    "cpsr_fc",
    "cpsr_fx",
    "cpsr_fxc",
    "cpsr_fs",
    "cpsr_fsc",
    "cpsr_fsx",
    "cpsr_fsxc",
    "spsr",
    "spsr_c",
    "spsr_x",
    "spsr_xc",
    "spsr_s",
    "spsr_sc",
    "spsr_sx",
    "spsr_sxc",
    "spsr_f",
    "spsr_fc",
    "spsr_fx",
    "spsr_fxc",
    "spsr_fs",
    "spsr_fsc",
    "spsr_fsx",
    "spsr_fsxc",
];
const MAINLINE: [&str; 21] = [
    "apsr",
    "iapsr",
    "eapsr",
    "xpsr",
    "",
    "ipsr",
    "epsr",
    "iepsr",
    "msp",
    "psp",
    "msplim",
    "psplim",
    "",
    "",
    "",
    "",
    "primask",
    "basepri",
    "basepri_max",
    "faultmask",
    "control",
];
const XPSR: [&str; 12] = [
    "apsr_g",
    "iapsr_g",
    "eapsr_g",
    "xpsr_g",
    "apsr_nzcvq",
    "iapsr_nzcvq",
    "eapsr_nzcvq",
    "xpsr_nzcvq",
    "apsr_nzcvqg",
    "iapsr_nzcvqg",
    "eapsr_nzcvqg",
    "xpsr_nzcvqg",
];

fn banked(sys: u8) -> Option<&'static str> {
    Some(match sys {
        0..=6 => [
            "r8_usr", "r9_usr", "r10_usr", "r11_usr", "r12_usr", "sp_usr", "lr_usr",
        ][sys as usize],
        8..=14 => [
            "r8_fiq", "r9_fiq", "r10_fiq", "r11_fiq", "r12_fiq", "sp_fiq", "lr_fiq",
        ][(sys - 8) as usize],
        16..=23 => [
            "lr_irq", "sp_irq", "lr_svc", "sp_svc", "lr_abt", "sp_abt", "lr_und", "sp_und",
        ][(sys - 16) as usize],
        28 => "lr_mon",
        29 => "sp_mon",
        30 => "elr_hyp",
        31 => "sp_hyp",
        46 => "spsr_fiq",
        48 => "spsr_irq",
        50 => "spsr_svc",
        52 => "spsr_abt",
        54 => "spsr_und",
        60 => "spsr_mon",
        62 => "spsr_hyp",
        _ => return None,
    })
}

/// Resolve a status register operand. With aliases, current PSR reads and
/// flag-only writes use the architectural APSR spellings.
pub fn register_name(id: u16, aliases: bool) -> Option<&'static str> {
    match id {
        FIRST..BANK => Some(match (aliases, id - FIRST) {
            (true, 0) => "apsr",
            (true, 4) => "apsr_g",
            (true, 8) => "apsr_nzcvq",
            (true, 12) => "apsr_nzcvqg",
            (_, n) => PSR[usize::from(n)],
        }),
        BANK..M => banked((id - BANK) as u8),
        M..M_WRITE => MAINLINE
            .get(usize::from(id - M))
            .copied()
            .filter(|s| !s.is_empty()),
        M_WRITE..SPECIAL => Some(XPSR[usize::from(id - M_WRITE)]),
        SPECIAL..=LAST => Some(SPECIAL_REGS[usize::from(id - SPECIAL)].1),
        _ => None,
    }
}

/// A valid combination of transfer direction, register and byte mask.
/// The register view is also an explicit operand in the instruction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Op {
    pub(super) action: Action,
    pub(super) register: Register,
    pub(super) mask: u8,
}

impl Op {
    /// Reads and banked transfers take mask zero. A-profile PSR writes
    /// take a nonzero fsxc byte mask. Mainline writes take mask 2, or
    /// 1 for GE and 3 for both GE and NZCVQ when SYSm is 0 through 3.
    pub fn new(action: Action, register: Register, mask: u8) -> Result<Self> {
        use Action::*;
        let valid = match register {
            Register::Current | Register::Saved => {
                if action == Read {
                    mask == 0
                } else {
                    (1..=15).contains(&mask)
                }
            }
            Register::Banked(n) => action != Immediate && mask == 0 && banked(n).is_some(),
            Register::Mainline(n) => {
                (matches!(n, 0..=3 | 5..=11 | 16..=20) || special(n).is_some())
                    && match action {
                        Read => mask == 0,
                        Write => mask == 2 || n <= 3 && matches!(mask, 1 | 3),
                        Immediate => false,
                    }
            }
        };
        valid
            .then_some(Self {
                action,
                register,
                mask,
            })
            .ok_or(Error::Operand)
    }

    /// Transfer direction (`MRS` or `MSR`).
    pub const fn action(self) -> Action {
        self.action
    }
    /// Target status or special register.
    pub const fn register(self) -> Register {
        self.register
    }
    /// Field write mask for `MSR`.
    pub const fn mask(self) -> u8 {
        self.mask
    }
    /// Base mnemonic (`mrs` or `msr`).
    pub const fn mnemonic(self) -> &'static str {
        match self.action {
            Action::Read => "mrs",
            _ => "msr",
        }
    }
    /// Encoded register selector value.
    pub fn id(self) -> u16 {
        match self.register {
            Register::Current => FIRST + u16::from(self.mask),
            Register::Saved => SAVED + u16::from(self.mask),
            Register::Banked(n) => BANK + u16::from(n),
            Register::Mainline(n) if n < 4 && self.action == Action::Write => {
                M_WRITE + u16::from((self.mask - 1) * 4 + n)
            }
            Register::Mainline(n) => special(n).unwrap_or(M + u16::from(n)),
        }
    }
    /// Architectural register spelling.
    pub fn name(self) -> &'static str {
        register_name(self.id(), true).unwrap_or("")
    }
    /// Whether [`DSP`] (or [`MVE`]) is required.
    pub fn requires_dsp(self) -> bool {
        matches!(self.register, Register::Mainline(_)) && self.mask & 1 != 0
    }

    /// Whether M-profile Security Extension is required.
    pub fn requires_security(self) -> bool {
        matches!(self.register, Register::Mainline(128..))
    }
    /// Whether M-profile PACBTI Extension is required.
    pub fn requires_pacbti(self) -> bool {
        matches!(self.register, Register::Mainline(32..=39 | 160..=167))
    }
    /// Decode-time requirements only. Privilege and current security state
    /// control the effect of an access at execution.
    pub fn available(self, p: Profile) -> bool {
        self.code(p).is_some()
            // DDI0568A.b pp. 270, 272. No Monitor mode or EL3.
            // ELR_hyp is accessible in Hyp. SP_hyp and SPSR_hyp
            // require Monitor mode even though EL2 exists.
            && !(p.extensions_1 & R_PROFILE != 0
                && matches!(self.register, Register::Banked(28 | 29 | 31 | 60 | 62)))
            && (!thumb16::baseline(p)
                || match self.register {
                    // MSPLIM and PSPLIM exist only as Secure banks without
                    // the Main Extension. BASEPRI and FAULTMASK are absent.
                    Register::Mainline(10 | 11) => p.extensions_1 & SECURITY != 0,
                    Register::Mainline(17..=19 | 138 | 139 | 145 | 147) => false,
                    _ => true,
                })
            && (!self.requires_dsp() || dsp(p))
            && (!self.requires_security() || p.extensions_1 & SECURITY != 0)
            && (!self.requires_pacbti() || p.extensions_1 & PACBTI != 0)
    }

    /// The form key excludes ordinary GPR numbers, immediate payloads and
    /// A32 condition codes. Mainline and A-profile meanings depend on p.
    pub fn code(self, p: Profile) -> Option<u32> {
        use Action::*;
        let t = p.mode == 16;
        if p.target != Target::Arm
            || !matches!(p.mode, 16 | 32)
            || (p.options & M_PROFILE != 0) != matches!(self.register, Register::Mainline(_))
            || t && self.action == Immediate
        {
            return None;
        }
        let m = u32::from(self.mask);
        Some(match self.register {
            Register::Mainline(n) if t => {
                let key = if self.action == Read {
                    0xf3ef_8000
                } else {
                    0xf380_8000 | m << 10
                };
                key | u32::from(n)
            }
            Register::Mainline(_) => return None,
            Register::Current | Register::Saved => {
                let saved = u32::from(self.register == Register::Saved);
                match (t, self.action) {
                    (true, Read) => 0xf3ef_8000 | saved << 20,
                    (true, Write) => 0xf380_8000 | saved << 20 | m << 8,
                    (false, Read) => 0x010f_0000 | saved << 22,
                    (false, Write) => 0x0120_f000 | saved << 22 | m << 16,
                    (_, Immediate) => 0x0320_f000 | saved << 22 | m << 16,
                }
            }
            Register::Banked(n) => {
                let n = u32::from(n);
                let top = n >> 5;
                let reg = n & 15;
                if t {
                    let key = if self.action == Read {
                        0xf3e0_8020 | reg << 16
                    } else {
                        0xf380_8020 | reg << 8
                    };
                    key | top << 20 | (n & 16)
                } else {
                    let key = if self.action == Read {
                        0x0100_0200
                    } else {
                        0x0120_f200
                    };
                    key | top << 22 | reg << 16 | (n & 16) << 4
                }
            }
        })
    }

    /// Resolve a checked form key, excluding raw instruction payloads.
    pub fn from_code(p: Profile, code: u32) -> Option<Self> {
        let op = identify(p, code)?.ok()?;
        (op.code(p) == Some(code)).then_some(op)
    }
    /// Recover the status transfer form of `i`.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Self::from_code(i.profile, i.code)
    }

    /// Case-insensitive lookup, accepting both APSR and CPSR spellings.
    pub fn named(p: Profile, action: Action, name: &str) -> Option<Self> {
        forms(p).find(|op| {
            op.action == action
                && (op.name().eq_ignore_ascii_case(name)
                    || register_name(op.id(), false).is_some_and(|s| s.eq_ignore_ascii_case(name)))
        })
    }
}

/// Iterate the valid status forms for this execution state, including
/// operations that require Mainline DSP, Security or PACBTI.
pub fn forms(p: Profile) -> impl Iterator<Item = Op> {
    use Action::*;
    use Register::*;
    let psr = [Current, Saved].into_iter().flat_map(|reg| {
        (0..=15).flat_map(move |mask| [Read, Write, Immediate].map(|kind| (kind, reg, mask)))
    });
    let banks = (0..64).flat_map(|n| [Read, Write].map(|kind| (kind, Banked(n), 0)));
    let special = (0..=20).chain(SPECIAL_REGS.map(|(n, _)| n)).flat_map(|n| {
        (0..4).flat_map(move |mask| [Read, Write].map(|kind| (kind, Mainline(n), mask)))
    });
    psr.chain(banks)
        .chain(special)
        .filter_map(move |(action, reg, mask)| {
            let op = Op::new(action, reg, mask).ok()?;
            op.code(p).map(|_| op)
        })
}
