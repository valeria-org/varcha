//! Discoverable AVX10, ACE and AMX-AVX512 form selectors. The same recipes
//! drive discovery, decoding and construction. No cached table is needed.
use super::*;

/// A concrete direction and vector length. Two forms can have the same
/// mnemonic and width, for example register loads and stores of VMOVW.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VectorForm {
    code: u32,
    name: &'static str,
    bits: u16,
    version: Option<u8>,
}

impl VectorForm {
    fn select(op: u16, g: u8, size: u8) -> Option<Self> {
        let version = avx10::version(op, g);
        if version.is_none() && ace::lookup(op, g).is_none() {
            return None;
        }
        let mods = if op == ace::INIT { 0 } else { EVEX };
        let f = forms::form(op, g, size, 64, mods, 0).ok()?;
        f.validate(DEFAULT, mods).ok()?;
        Some(Self {
            code: f.id(mods),
            name: f.name,
            bits: u16::from(f.size) * 8,
            version,
        })
    }

    /// Iterate over the AVX10 additions, ACE and shared AMX-AVX512 data
    /// operations. Profiles affect construction and availability, not discovery.
    pub fn all() -> impl Iterator<Item = Self> {
        [0x300u16, 0x700, 0xb00, 0xe00, 0xf00]
            .into_iter()
            .flat_map(|base| {
                (base..base + 256).flat_map(move |op| {
                    let groups = if base < 0xe00 {
                        if op == ace::INIT { 7..8 } else { 8..16 }
                    } else {
                        0..8
                    };
                    groups.flat_map(move |g| {
                        let recognized =
                            avx10::version(op, g).is_some() || ace::lookup(op, g).is_some();
                        let sizes: &[u8] = if !recognized {
                            &[]
                        } else if op == ace::INIT {
                            &[0]
                        } else {
                            &[16, 32, 64]
                        };
                        sizes.iter().filter_map(move |&s| Self::select(op, g, s))
                    })
                })
            })
    }

    /// Reject unassigned fields and IDs from other instruction families.
    pub fn from_code(code: u32) -> Option<Self> {
        let op = forms::key(code);
        let g = ((code >> 10) & 15) as u8;
        let size = forms::from_size_tag(((code >> 14) & 15) as u8);
        let form = Self::select(op, g, size)?;
        (form.code == code).then_some(form)
    }

    /// The selector of an x86 instruction's form, or `None` for other targets and
    /// for forms outside this catalog.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        (i.profile.target == Target::X86).then(|| Self::from_code(i.code))?
    }
    /// The VEX or EVEX opcode map number: 1, 2, 3, 5 or 6.
    pub const fn opcode_map(self) -> u8 {
        match forms::key(self.code) >> 8 {
            3 => 1,
            7 => 2,
            11 => 3,
            14 => 5,
            _ => 6,
        }
    }
    /// The opcode byte within its map.
    pub const fn opcode(self) -> u8 {
        self.code as u8
    }
    /// The `pp` field: 0 for no prefix, 1 for 66, 2 for F3 and 3 for F2.
    pub const fn pp(self) -> u8 {
        ((self.code >> 10) & 3) as u8
    }
    /// The W bit recorded in the form ID.
    pub const fn w(self) -> bool {
        self.code & (4 << 10) != 0
    }
    /// The form ID.
    pub const fn code(self) -> u32 {
        self.code
    }
    /// Mnemonic of the form.
    pub const fn mnemonic(self) -> &'static str {
        self.name
    }
    /// Encoded vector length in bits. BSRINIT has no vector operands.
    pub const fn bits(self) -> u16 {
        self.bits
    }
    /// Version on the AVX10 path. ACE operations return None.
    pub const fn avx10_version(self) -> Option<u8> {
        self.version
    }

    /// Construct from Intel-order operands, validating the profile, supplied
    /// register classes, transfer widths, decorators and immediates.
    #[cfg(feature = "encode")]
    pub fn build(
        self,
        p: Profile,
        ops: &[Operand<'_>],
        options: EvexOptions,
    ) -> Result<Instruction<'static>> {
        let op = forms::key(self.code);
        let mods = if op == ace::INIT {
            if options != EvexOptions::default() {
                return Err(Error::Operand);
            }
            0
        } else {
            options.modifiers()?
        };
        construct::make(
            p,
            op,
            ((self.code >> 10) & 15) as u8,
            (self.bits / 8) as u8,
            mods,
            ops,
        )
    }
}
