//! CPUID fields for specific instruction encodings. See the [APX
//! specification](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf)
//! revision 7, chapters 3 and 6–9, CPUID-SCALAR.md, CPUID-LEGACY.md and CPUID-VECTOR.md.
//! No CPU instructions are executed.
//!
//! The CPUID column is one part of availability. Privilege, prefix and
//! operand constraints, inherited execution rules, OS state, XCR0, and
//! firmware configuration are outside this query. Use the actual profile
//! and diagnostics separately.
use self::CpuidRegister::*;
use super::*;
mod scalar;
mod vector;

/// Output register of the specified CPUID leaf and subleaf.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CpuidRegister {
    /// EAX output.
    Eax,
    /// EBX output.
    Ebx,
    /// ECX output.
    Ecx,
    /// EDX output.
    Edx,
}

/// Compare the masked register value against `value`. The comparison
/// is equality unless `at_least` selects an unsigned lower bound.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CpuidTest {
    /// CPUID leaf, the input EAX.
    pub leaf: u32,
    /// CPUID subleaf, the input ECX.
    pub subleaf: u32,
    /// The output register to test.
    pub register: CpuidRegister,
    /// Bits of the output register that form the field.
    pub mask: u32,
    /// Required field value, compared after masking.
    pub value: u32,
    /// Compare as an unsigned lower bound instead of for equality.
    pub at_least: bool,
}

impl CpuidTest {
    /// Whether the raw output register value passes the test.
    pub const fn matches(self, raw: u32) -> bool {
        let field = raw & self.mask;
        if self.at_least {
            field >= self.value
        } else {
            field == self.value
        }
    }
}

const fn bit(leaf: u32, subleaf: u32, register: CpuidRegister, n: u8) -> CpuidTest {
    CpuidTest {
        leaf,
        subleaf,
        register,
        mask: 1 << n,
        value: 1 << n,
        at_least: false,
    }
}
const APX_F: CpuidTest = bit(7, 1, Edx, 21);
const NCI: CpuidTest = bit(0x29, 0, Ebx, 0);
const AVX10_ENABLED: CpuidTest = bit(7, 1, Edx, 19);
const AVX10_V1: CpuidTest = CpuidTest {
    leaf: 0x24,
    subleaf: 0,
    register: Ebx,
    mask: 255,
    value: 1,
    at_least: true,
};

/// At least one alternative must pass. Within each alternative, every
/// test must pass. Storage is owned and independent of the instruction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Requirements {
    tests: [CpuidTest; 5],
    first: u8,
    second: u8,
    len: u8,
}

impl Requirements {
    /// Each slice is one complete way to satisfy the requirement.
    pub fn alternatives(&self) -> impl Iterator<Item = &[CpuidTest]> {
        let (ab, c) = self.tests[..self.len as usize].split_at(self.second as usize);
        let (a, b) = ab.split_at(self.first as usize);
        [a, b, c].into_iter().filter(|group| !group.is_empty())
    }

    /// Evaluate known register values from a caller-owned snapshot.
    /// A missing value leaves the result unknown unless other tests
    /// already establish success or failure. A known absent feature
    /// should be supplied as a cleared bit.
    pub fn evaluate(
        &self,
        mut read: impl FnMut(u32, u32, CpuidRegister) -> Option<u32>,
    ) -> Option<bool> {
        let mut unknown = false;
        'group: for tests in self.alternatives() {
            let mut missing = false;
            for &test in tests {
                match read(test.leaf, test.subleaf, test.register) {
                    None => missing = true,
                    Some(raw) if !test.matches(raw) => continue 'group,
                    _ => {}
                }
            }
            if !missing {
                return Some(true);
            }
            unknown = true;
        }
        (!unknown).then_some(false)
    }

    fn single(tests: &[CpuidTest]) -> Self {
        Self::either(tests, &[])
    }
    fn either(left: &[CpuidTest], right: &[CpuidTest]) -> Self {
        Self::three(left, right, &[])
    }
    fn three(a: &[CpuidTest], b: &[CpuidTest], c: &[CpuidTest]) -> Self {
        let second = a.len() + b.len();
        let len = second + c.len();
        let mut out = Self {
            tests: [APX_F; 5],
            first: a.len() as u8,
            second: second as u8,
            len: len as u8,
        };
        out.tests[..a.len()].copy_from_slice(a);
        out.tests[a.len()..second].copy_from_slice(b);
        out.tests[second..len].copy_from_slice(c);
        out
    }
}

// Most POPCNT, BMI, ADX and count gates use exactly the same selector
// as availability. Keep the table-specific exceptions here.
fn supplementary(f: forms::Form) -> Option<CpuidTest> {
    Some(match apx::requires(f) {
        MOVBE => bit(1, 0, Ecx, 22),
        CET_SS => bit(7, 0, Ecx, 7),
        ADX => bit(7, 0, Ebx, 19),
        POPCNT => bit(1, 0, Ecx, 23),
        MOVRS => bit(7, 1, Eax, 31),
        VMX => bit(1, 0, Ecx, 5),
        INVPCID => bit(7, 0, Ebx, 10),
        BMI1 => bit(7, 0, Ebx, 3),
        BMI2 => bit(7, 0, Ebx, 8),
        LZCNT => bit(0x8000_0001, 0, Ecx, 5),
        MOVDIR64B => bit(7, 0, Ecx, 28),
        ENQCMD => bit(7, 0, Ecx, 29),
        MOVDIRI => bit(7, 0, Ecx, 27),
        CMPCCXADD => bit(7, 1, Eax, 7),
        _ if f.op == 0x4fc => bit(7, 1, Eax, 3),
        _ if f.op == msr::SYSTEM => bit(7, 1, Ecx, 5),
        _ if matches!(f.op, msr::REG | msr::USER) => bit(7, 1, Edx, 15),
        _ if f.op == 0xc4a => bit(0x1e, 1, Eax, 8),
        _ if amx::contains(f.op) => bit(7, 0, Edx, 24),
        // The promoted CRC32 tables in section 6.18 list APX_F alone.
        _ => return None,
    })
}

// REX2 is an additional requirement on existing legacy forms, even
// when none of the operands use an extended register. Prepend APX_F
// to *each* inherited alternative. The public format holds five tests.
// Leave a larger expression unknown instead of dropping a condition.
fn with_apx(inherited: Requirements) -> Option<Requirements> {
    let mut groups = inherited.alternatives();
    let a = groups.next()?;
    let b = groups.next().unwrap_or_default();
    if groups.next().is_some() {
        return None;
    }
    let first = 1 + a.len();
    let len = first + usize::from(!b.is_empty()) + b.len();
    let mut tests = [APX_F; 5];
    tests.get_mut(1..first)?.copy_from_slice(a);
    if !b.is_empty() {
        tests.get_mut(first + 1..len)?.copy_from_slice(b);
    }
    Some(Requirements {
        tests,
        first: first as u8,
        second: len as u8,
        len: len as u8,
    })
}

// Base long-mode instructions without a separate CPUID column. Match
// normalized keys after checking inherited requirements. In particular,
// XBEGIN/XABORT, WBNOINVD and LKGS must keep their own feature tests.
fn rex2_base(i: &Instruction<'_>, f: forms::Form) -> bool {
    match f.op {
        0x00..=0x3d => f.op & 7 <= 5,
        0x50
        | 0x58
        | 0x63
        | 0x68..=0x6f
        | 0x80
        | 0x81
        | 0x83..=0x90
        | 0x98
        | 0x99
        | 0x9c
        | 0x9d
        | 0xb0
        | 0xb8
        | 0xc0..=0xc3
        | 0xc6..=0xcd
        | 0xcf
        | 0xd0..=0xd3
        | 0xd7
        | 0xf1
        | 0xf4..=0xff
        | 0x102
        | 0x103
        | 0x106
        | 0x108
        | 0x109
        | 0x120..=0x123
        | 0x190..=0x1a5
        | 0x1a8
        | 0x1a9
        | 0x1ab..=0x1ad
        | 0x1af..=0x1b7
        | 0x1ba..=0x1c1
        | 0x1c8
        | forms::XCHG_ACC
        // XED's PAUSE ISA set has no CPUID test (cpuid.xed.txt).
        | forms::PAUSE
        | apx::JMPABS => true,
        0x100 | 0x101 => {
            descriptor::contains(f.op, f.g, f.subop) || fixed01_op(i) == Some(Fixed01::Swapgs)
        }
        _ => false,
    }
}

/// Direct CPUID requirements for APX, selected legacy and extended
/// scalar operations, AMD 3DNow!, VEX and EVEX vectors, masks and tiles.
/// Works on decoded and checked instructions even if unavailable on the
/// selected profile. REX2 adds APX_F to each known legacy alternative.
/// Returns `None` for unclassified forms and expressions exceeding five
/// tests. This does not infer extra requirements for EVEX memory operands.
pub fn requirements(i: &Instruction<'_>) -> Option<Requirements> {
    classify(i, None)
}

/// Apply vendor-specific enumeration rules to the decoded operation.
/// AMD accepts any of three bits for PREFETCH/PREFETCHW. The Intel
/// PREFETCHW column lists the dedicated bit. This does not reinterpret
/// the instruction. Decode with `AMD_PREFETCH` to select the AMD aliases.
/// For other forms this returns the ordinary ISA-set requirements.
pub fn requirements_for(i: &Instruction<'_>, vendor: Vendor) -> Option<Requirements> {
    classify(i, Some(vendor))
}

fn classify(i: &Instruction<'_>, vendor: Option<Vendor>) -> Option<Requirements> {
    if i.profile.target != Target::X86
        || !matches!(i.profile.mode, 16 | 32 | 64)
        || i.modifiers & (INVALID_ENCODING | INVALID_LOCK) != 0
    {
        return None;
    }
    let op = forms::key(i.code);
    let rex2 = i.modifiers & REX2 != 0;
    if rex2 && (i.profile.mode != 64 || i.modifiers & EVEX != 0 || apx::reserved_rex2(op)) {
        return None;
    }
    let f = forms::form(
        op,
        ((i.code >> 10) & 15) as u8,
        forms::from_size_tag(((i.code >> 14) & 15) as u8),
        address_bits(i.profile, i.modifiers),
        i.modifiers,
        ((i.code >> 27) & 7) as u8,
    )
    .ok()?;
    if f.id(i.modifiers) != i.code {
        return None;
    }
    if op == 0x10d
        && let Some(vendor) = vendor
    {
        // AMD64 APM vol. 3, instruction support table and PREFETCH(W).
        // A decoded PREFETCHWT1 or reserved NOP cannot be turned into
        // an AMD PREFETCH merely by changing the CPUID query.
        if vendor == Vendor::Amd {
            if rex2 {
                // Three two-test alternatives exceed the five-test limit.
                return None;
            }
            const EXT: u32 = 0x8000_0001;
            return match (f.g, f.subop) {
                (0 | 1, 0) | (2..=7, 1) => Some(Requirements::three(
                    &[bit(EXT, 0, Ecx, 8)],
                    &[bit(EXT, 0, Edx, 29)],
                    &[bit(EXT, 0, Edx, 31)],
                )),
                _ => None,
            };
        }
        if f.subop != 0 || !matches!(f.g, 1 | 2) {
            return None;
        }
    }
    if rex2 {
        return match scalar::requirements(i, f) {
            Some(inherited) => with_apx(inherited),
            None if rex2_base(i, f) => Some(Requirements::single(&[APX_F])),
            None => None,
        };
    }
    if let Some(req) = vector::requirements(f, i) {
        return Some(req);
    }
    if i.modifiers & EVEX == 0 {
        return scalar::requirements(i, f);
    }
    if i.profile.mode != 64 || !(op < 0x100 || apx::custom(op) || amx::contains(op)) {
        return None;
    }
    if matches!(op, 0x590..=0x593) {
        let feature = bit(
            7,
            0,
            Ebx,
            match f.size {
                1 => 17,
                2 => 16,
                4 | 8 => 30,
                _ => return None,
            },
        );
        return Some(Requirements::either(
            &[APX_F, feature],
            &[APX_F, AVX10_ENABLED, AVX10_V1],
        ));
    }
    if op == 0xc49 {
        return Some(vector::promoted_tile_config());
    }
    Some(match (apx::needs_nci(f, i.modifiers), supplementary(f)) {
        (true, Some(t)) => Requirements::single(&[APX_F, NCI, t]),
        (true, None) => Requirements::single(&[APX_F, NCI]),
        (false, Some(t)) => Requirements::single(&[APX_F, t]),
        (false, None) => Requirements::single(&[APX_F]),
    })
}
