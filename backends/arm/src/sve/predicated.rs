//! Discovery of predicated SVE integer arithmetic and vector selection.
//! Pass all four operands to `Arithmetic::assemble`, including the tied
//! destination where the instruction spells it twice.
use super::*;

/// The last two operands are explicit. A wide shift reads a D element
/// for every 64-bit segment of the data vector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shape {
    /// Zd, Pg, Zd, Zm, with equal element widths.
    Tied,
    /// Zd, Pg/M, Zd, Zm.D, with B, H or S data.
    Wide,
    /// Zd, Pg/M, Zd, immediate shift amount.
    Immediate,
    /// MLA, MLS, MAD or MSB. All three vector registers are independent.
    Multiply,
    /// HISTCNT or SEL. The destination is write-only.
    Independent,
}

/// A checked fixed encoding. Instruction names, predicate policy and
/// register ties come from the same operand recipes used during decode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Arithmetic {
    op: Op,
    name: &'static str,
    element_bits: u16,
    shape: Shape,
    policy: Policy,
}

/// Enumerate the legal arrangements. Use [Arithmetic::code] for identity.
pub fn forms() -> impl Iterator<Item = Arithmetic> {
    use Shape::*;
    [Tied, Wide, Immediate, Multiply, Independent]
        .into_iter()
        .flat_map(|shape| (0..4).flat_map(move |size| variants(size, shape)))
}

// These ranges bound the search to the corresponding encoding classes.
// The decoder rejects unallocated opcodes and invalid size combinations.
fn variants(size: u32, shape: Shape) -> impl Iterator<Item = Arithmetic> {
    let ranges: &[(u32, u32)] = match shape {
        Shape::Tied => &[
            (0x0400_0000, 32),
            (0x0410_8000, 8),
            (0x0528_8000, 2),
            (0x4400_8000, 32),
            (0x4410_a000, 8),
        ],
        Shape::Wide => &[(0x0418_8000, 4)],
        Shape::Immediate => &[(0x0400_8000, 16)],
        Shape::Multiply => &[
            (0x0400_4000, 1),
            (0x0400_6000, 1),
            (0x0400_c000, 1),
            (0x0400_e000, 1),
        ],
        Shape::Independent => &[(0x0520_c000, 1), (0x4520_c000, 1)],
    };
    let width = if shape == Shape::Immediate {
        // The size marker is the highest set bit of tszh:tszl:imm3.
        [8 << 5, 16 << 5, 1 << 22, 2 << 22][size as usize]
    } else {
        size << 22
    };
    ranges.iter().flat_map(move |&(base, count)| {
        (0..count).filter_map(move |opcode| Arithmetic::from_code(base | width | (opcode << 16)))
    })
}

impl Arithmetic {
    /// Select by case-insensitive canonical mnemonic, lane width in bits
    /// and exact operand arrangement. The operation fixes the policy.
    pub fn select(name: &str, element_bits: u16, shape: Shape) -> Option<Self> {
        let size = match element_bits {
            8 => 0,
            16 => 1,
            32 => 2,
            64 => 3,
            _ => return None,
        };
        variants(size, shape).find(|f| f.name.eq_ignore_ascii_case(name))
    }

    /// The form ID has all writable register and immediate fields clear.
    pub fn from_code(code: u32) -> Option<Self> {
        if !matches!(code >> 24, 0x04 | 0x05 | 0x44 | 0x45) {
            return None;
        }
        let op = Op::from_code(code);
        let f = op.form()?;
        let [VecReg(d, 0), Pg(policy, 10, _), VecReg(n, at), last, End] = f.args else {
            return None;
        };
        // Destructive SPLICE has the same operand fields as CLASTA/B.
        // Its list and register variants belong to the permutation catalog.
        if d != n || f.name == "splice" {
            return None;
        }
        let shape = match (at, last) {
            (0, Shift(s, 5, _)) if s == d => Shape::Immediate,
            (0, VecReg(m, 5)) if m == d => Shape::Tied,
            (0, VecReg(3, 5)) if d < 3 => Shape::Wide,
            (5, VecReg(m, 16)) | (16, VecReg(m, 5)) if m == d && policy == Policy::Merge => {
                Shape::Multiply
            }
            (5, VecReg(m, 16)) if m == d && matches!(policy, Policy::Select | Policy::Zero) => {
                Shape::Independent
            }
            _ => return None,
        };
        Some(Self {
            op,
            name: f.name,
            element_bits: bits(d),
            shape,
            policy,
        })
    }

    /// Recover a decoded or assembled form, including an unavailable one.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Self::from_code(Op::of(i)?.code())
    }

    /// The form ID: the instruction word with every operand field clear.
    pub const fn code(self) -> u32 {
        self.op.code()
    }
    /// The general SVE identity of this form.
    pub const fn op(self) -> Op {
        self.op
    }
    /// Canonical lowercase mnemonic, for example `"asr"`.
    pub const fn mnemonic(self) -> &'static str {
        self.name
    }
    /// Element width of the destination in bits: 8, 16, 32 or 64.
    pub const fn element_bits(self) -> u16 {
        self.element_bits
    }
    /// The operand arrangement.
    pub const fn shape(self) -> Shape {
        self.shape
    }
    /// Inactive-lane policy of the governing predicate, fixed by the
    /// operation.
    pub const fn policy(self) -> Policy {
        self.policy
    }
    /// True if the destination must also appear in operand slot two.
    pub const fn tied(self) -> bool {
        matches!(self.shape, Shape::Tied | Shape::Wide | Shape::Immediate)
    }

    /// An editable zero-field template with the primary profile enabled.
    pub fn example(self) -> Result<Instruction<'static>> {
        self.op.example()
    }

    /// Use register operands from [super::z] and [super::p]. The final
    /// operand is a Z register or the actual unsigned shift amount.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        super::assemble(p, ip, self.op, args)
    }
}
