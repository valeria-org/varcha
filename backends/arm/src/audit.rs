//! Per-form coverage of A64 instruction effects.
//!
//! [audit()] states for each effect [Category] of a decoded or assembled A64
//! instruction whether its form has no such effect, which public query
//! describes it, or why it remains unknown. The answer depends only on the
//! form ID, never on operand values or availability. The values themselves
//! come from the named query. See the Arm guide's EFFECTS.md for the ledger
//! of every form ID and the independent comparisons.
//!
//! The query is on demand and allocation-free. It does not run on the
//! decode path.
use super::*;

/// One group of architectural effects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    /// General-purpose, SIMD&FP, SVE vector and system register operands,
    /// including implicit registers such as the link register.
    Registers,
    /// Data and allocation-tag memory accesses, their direction and size.
    Memory,
    /// PSTATE.NZCV reads and writes.
    Flags,
    /// FPCR and FPMR controls, FPSR cumulative exceptions and FPSR.QC.
    FpStatus,
    /// SVE predicate registers, predicate-as-counter registers and FFR.
    Predicates,
    /// SME ZA and ZT0 storage, PSTATE.SM and PSTATE.ZA, and the
    /// streaming-mode requirements of SVE and SME forms.
    Matrix,
}

impl Category {
    /// Every category, in declaration order.
    pub const ALL: [Self; 6] = [
        Self::Registers,
        Self::Memory,
        Self::Flags,
        Self::FpStatus,
        Self::Predicates,
        Self::Matrix,
    ];
}

/// The public query that reports a category for a form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Operand roles in `Instruction::effects.reads` and `writes`, the NZCV
    /// fields of `Instruction::effects`, and fixed system register or PSTATE
    /// field operands such as FPCR, FPSR, FPMR, NZCV and SVCR.
    Operands,
    /// [scalar64::info].
    Scalar64,
    /// [simd::effects].
    Simd,
    /// [simd::fp_controls].
    FpControls,
    /// [simd::saturation]: FPSR.QC.
    Saturation,
    /// [simd::streaming]: Streaming SVE mode legality.
    Streaming,
    /// [load::effects], which also covers atomic, ordered, LSUI and RCW
    /// transfers and floating-point atomics.
    Load,
    /// [fpatomic::info].
    FpAtomic,
    /// [mops::info].
    Mops,
    /// [mte::info].
    Mte,
    /// [pauth::info].
    Pauth,
    /// [sve::info].
    Sve,
    /// [sme::info], including [sme::Info::transition] for SMSTART and SMSTOP.
    Sme,
    /// [sve::fp_controls].
    SveFp,
    /// [sme::fp_controls].
    SmeFp,
    /// [apple::operation] and [apple::AmxOp::effects].
    Apple,
}

impl Source {
    /// Short ledger name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Operands => "operands",
            Self::Scalar64 => "scalar64",
            Self::Simd => "simd",
            Self::FpControls => "fp_controls",
            Self::Saturation => "saturation",
            Self::Streaming => "streaming",
            Self::Load => "load",
            Self::FpAtomic => "fpatomic",
            Self::Mops => "mops",
            Self::Mte => "mte",
            Self::Pauth => "pauth",
            Self::Sve => "sve",
            Self::Sme => "sme",
            Self::SveFp => "sve_fp_controls",
            Self::SmeFp => "sme_fp_controls",
            Self::Apple => "apple",
        }
    }
}

/// Why a category stays unknown for a form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gap {
    /// Exception entry or return. [Flow::Trap] or [Flow::Return] marks the
    /// transfer. ELR, SPSR and ESR of the target Exception level and the
    /// restored PSTATE fields other than NZCV are not modeled.
    Exception,
    /// Cache maintenance, TLB, address translation, branch record, trace and
    /// Guarded Control Stack side effects of SYS, SYSL and SYSP operations.
    SystemOperation,
    /// The generic HINT form includes extension hints with implicit effects,
    /// such as CHKFEAT on X16 and ESB on DISR_EL1. [pauth::info] resolves
    /// only the pointer authentication selectors of this form.
    Hint,
    /// Retained for 0.1 API and C ABI v6 stability. All SVE floating-point
    /// forms in the current A64 form ledger are classified by
    /// [sve::fp_controls].
    SveFpStatus,
    /// Retained for 0.1 API and C ABI v6 stability. All SME floating-point
    /// forms in the current A64 form ledger are classified by
    /// [sme::fp_controls].
    SmeFpStatus,
    /// Streaming SVE mode legality for the 36 single-width scalar Advanced
    /// SIMD integer/FP conversions (SCVTF, UCVTF, FCVTZS, FCVTZU, FCVTAS,
    /// FCVTAU, FCVTMS, FCVTMU, FCVTNS, FCVTNU, FCVTPS and FCVTPU) whose Arm
    /// 2025-12 and 2026-03 ASL gates execution on FEAT_SME_FA64 or
    /// FEAT_FPRCVT; the frozen 0.1 [simd::Streaming] enum lacks that variant.
    /// See [simd::streaming].
    StreamingLegality,
    /// Floating-point controls and exceptions of Apple AMX operations.
    Vendor,
}

impl Gap {
    /// Short ledger name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Exception => "exception",
            Self::SystemOperation => "system-operation",
            Self::Hint => "hint",
            Self::SveFpStatus => "sve-fp",
            Self::SmeFpStatus => "sme-fp",
            Self::StreamingLegality => "streaming",
            Self::Vendor => "vendor",
        }
    }
}

/// Coverage of one category for one form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coverage {
    /// The form has no effect in this category.
    None,
    /// The query reports the category. Its value can still be empty for a
    /// particular instruction, for example MSR to a register other than NZCV.
    Known(Source),
    /// The form has or may have effects in this category that no query models.
    Unknown(Gap),
}

/// Coverage of each effect category for one A64 form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Audit {
    /// Coverage of [`Category::Registers`].
    pub registers: Coverage,
    /// Coverage of [`Category::Memory`].
    pub memory: Coverage,
    /// Coverage of [`Category::Flags`].
    pub flags: Coverage,
    /// Coverage of [`Category::FpStatus`].
    pub fp_status: Coverage,
    /// Coverage of [`Category::Predicates`].
    pub predicates: Coverage,
    /// Coverage of [`Category::Matrix`].
    pub matrix: Coverage,
}

impl Audit {
    /// The coverage of one category.
    pub const fn get(&self, category: Category) -> Coverage {
        match category {
            Category::Registers => self.registers,
            Category::Memory => self.memory,
            Category::Flags => self.flags,
            Category::FpStatus => self.fp_status,
            Category::Predicates => self.predicates,
            Category::Matrix => self.matrix,
        }
    }

    /// No category is [Coverage::Unknown].
    pub fn complete(&self) -> bool {
        Category::ALL
            .iter()
            .all(|&c| !matches!(self.get(c), Coverage::Unknown(_)))
    }
}

const NONE: Audit = Audit {
    registers: Coverage::None,
    memory: Coverage::None,
    flags: Coverage::None,
    fp_status: Coverage::None,
    predicates: Coverage::None,
    matrix: Coverage::None,
};

const ERET: u32 = 0xd69f_03e0;
const DRPS: u32 = 0xd6bf_03e0;
const TEXIT: u32 = 0xd6ff_03e0;
const MRS: u32 = 0xd530_0000;
const MSR: u32 = 0xd510_0000;
const SYS: u32 = 0xd508_0000;
const SYSL: u32 = 0xd528_0000;
const SYSP: u32 = 0xd548_0000;
const HINT_ID: u32 = 0xd503_201e;
/// RMIF writes the flags selected by its mask operand, possibly none.
const RMIF: u32 = 0xba00_0400;

/// Exception generation, debug state entry and exception return. RET and
/// its authenticated forms are ordinary procedure returns.
fn exception(i: &Instruction<'_>) -> bool {
    i.flow == Flow::Trap || matches!(i.code, ERET | DRPS | TEXIT)
}

fn has_memory(i: &Instruction<'_>) -> bool {
    i.operands().iter().any(|o| matches!(o, Mem(_)))
}

fn has_registers(i: &Instruction<'_>) -> bool {
    i.operands().iter().any(|o| matches!(o, Reg(_)))
}

/// Whether the form can read or write NZCV. MRS and MSR depend on the
/// system register selector and RMIF on its mask. A condition field can be
/// AL or NV, which reads no flags, yet the form consults NZCV for others.
fn flag_coverage(i: &Instruction<'_>) -> Coverage {
    let e = i.effects;
    if e.read | e.written | e.cleared | e.set | e.undefined != 0
        || matches!(i.code, MRS | MSR | RMIF)
        || condition(i).is_some()
    {
        Coverage::Known(Source::Operands)
    } else {
        Coverage::None
    }
}

/// Scalable floating-point forms, identified by their canonical mnemonic.
/// FP conversions from integers use SCVTF and UCVTF.
fn floating(name: &str) -> bool {
    name != "firstp" && name.starts_with('f')
        || name.starts_with("bf")
        || matches!(name, "scvtf" | "ucvtf" | "scvtflt" | "ucvtflt")
}

/// Report the coverage of each effect category for an A64 instruction.
/// Returns None for other targets and modes. The result depends on the
/// form ID alone. Unavailable instructions report their nominal form.
pub fn audit(i: &Instruction<'_>) -> Option<Audit> {
    use Coverage::{Known, None as Absent, Unknown};
    if i.profile.target != Target::Arm || i.profile.mode != 64 {
        return None;
    }
    let flags = flag_coverage(i);
    let memory = |source| if has_memory(i) { Known(source) } else { Absent };
    if i.code == system::UNALLOCATED_PSTATE {
        // UNDEFINED: the only effect is the exception entry.
        return Some(Audit {
            registers: Unknown(Gap::Exception),
            ..NONE
        });
    }
    if let Some(info) = sme::info(i) {
        let fp_status = if info.state_written != 0 {
            Known(Source::Sme)
        } else if sme::fp_controls(i).is_some() {
            Known(Source::SmeFp)
        } else if floating(i.mnemonic) {
            Unknown(Gap::SmeFpStatus)
        } else {
            Absent
        };
        return Some(Audit {
            registers: Known(Source::Sme),
            memory: memory(Source::Sme),
            flags,
            fp_status,
            predicates: if info.predicate_read | info.predicate_written != 0 {
                Known(Source::Sme)
            } else {
                Absent
            },
            matrix: Known(Source::Sme),
        });
    }
    if let Some(info) = sve::info(i) {
        return Some(Audit {
            registers: Known(Source::Sve),
            memory: memory(Source::Sve),
            flags,
            fp_status: if sve::fp_controls(i).is_some() {
                Known(Source::SveFp)
            } else if floating(i.mnemonic) {
                Unknown(Gap::SveFpStatus)
            } else {
                Absent
            },
            predicates: if info.predicate_read | info.predicate_written != 0
                || info.ffr_read
                || info.ffr_written
            {
                Known(Source::Sve)
            } else {
                Absent
            },
            matrix: Known(Source::Sve),
        });
    }
    if let Some(op) = apple::operation(i) {
        use apple::AmxOp::*;
        let fp = matches!(
            op,
            Fma64 | Fms64 | Fma32 | Fms32 | Fma16 | Fms16 | VecFp | MatFp
        );
        return Some(Audit {
            registers: Known(Source::Apple),
            memory: if op.effects().memory.is_some() {
                Known(Source::Apple)
            } else {
                Absent
            },
            fp_status: if fp { Unknown(Gap::Vendor) } else { Absent },
            ..NONE
        });
    }
    if mops::info(i).is_some() {
        return Some(Audit {
            registers: Known(Source::Mops),
            memory: Known(Source::Mops),
            flags,
            ..NONE
        });
    }
    if mte::info(i).is_some() {
        return Some(Audit {
            registers: Known(Source::Mte),
            memory: memory(Source::Mte),
            flags,
            ..NONE
        });
    }
    if i.code == HINT_ID {
        // [pauth::info] resolves the PAC hint selectors of this form, but the
        // other extension hints keep implicit effects.
        return Some(Audit {
            registers: Unknown(Gap::Hint),
            ..NONE
        });
    }
    if let Some(info) = pauth::info(i) {
        return Some(Audit {
            registers: if info.exception_return {
                Unknown(Gap::Exception)
            } else {
                Known(Source::Pauth)
            },
            memory: memory(Source::Pauth),
            flags,
            ..NONE
        });
    }
    if fpatomic::info(i).is_some() {
        return Some(Audit {
            registers: Known(Source::FpAtomic),
            memory: Known(Source::Load),
            flags,
            fp_status: Known(Source::FpAtomic),
            matrix: match simd::streaming(i) {
                Some(simd::Streaming::Legal) => Absent,
                Some(_) => Known(Source::Streaming),
                None => Unknown(Gap::StreamingLegality),
            },
            ..NONE
        });
    }
    // SIMD&FP register effects, including FP and SIMD transfers.
    if simd::effects(i).is_some() {
        let fp_status = if simd::fp_controls(i).is_some() {
            Known(Source::FpControls)
        } else if simd::saturation(i).is_some() {
            Known(Source::Saturation)
        } else {
            Absent
        };
        return Some(Audit {
            registers: Known(Source::Simd),
            memory: memory(Source::Load),
            flags,
            fp_status,
            // SMOV and UMOV are legal from lane 0 only, so the query
            // reports their legality even for a legal lane.
            matrix: match simd::streaming(i) {
                Some(simd::Streaming::Legal) if !matches!(i.mnemonic, "smov" | "umov") => Absent,
                Some(_) => Known(Source::Streaming),
                None => Unknown(Gap::StreamingLegality),
            },
            ..NONE
        });
    }
    if load::effects(i).is_some() {
        return Some(Audit {
            registers: Known(Source::Load),
            memory: Known(Source::Load),
            flags,
            ..NONE
        });
    }
    if scalar64::info(i).is_some() {
        let mut out = Audit {
            registers: Known(Source::Scalar64),
            flags,
            ..NONE
        };
        match i.code {
            SYS | SYSL | SYSP => out.memory = Unknown(Gap::SystemOperation),
            // The selector can name FPCR, FPSR, FPMR, NZCV or SVCR.
            MRS | MSR => {
                out.fp_status = Known(Source::Operands);
                out.matrix = Known(Source::Operands);
            }
            _ => {}
        }
        if exception(i) {
            out.registers = Unknown(Gap::Exception);
        }
        return Some(out);
    }
    // Remaining system, barrier, PSTATE and hint forms without GPR operands.
    let mut out = Audit { flags, ..NONE };
    if exception(i) {
        out.registers = Unknown(Gap::Exception);
    } else if has_registers(i) || system::Form::of(i).and_then(system::Form::field).is_some() {
        // MSR (immediate) names the PSTATE field it writes.
        out.registers = Known(Source::Operands);
    }
    Some(out)
}
