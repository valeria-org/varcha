//! Checked fixed-point arithmetic and bit operations. The exact mnemonic
//! selects overflow enable (OE) and recording (Rc). All operands use
//! architectural order, including RA before RS on logical instructions.
use super::*;

/// Architectural XER bit positions in the low word.
pub const SO: u32 = 1 << 31;
/// Overflow flag (`XER[OV]`).
pub const OV: u32 = 1 << 30;
/// Carry flag (`XER[CA]`).
pub const CA: u32 = 1 << 29;
/// 32-bit overflow flag (`XER[OV32]`, Power ISA 3.0).
pub const OV32: u32 = 1 << 19;
/// 32-bit carry flag (`XER[CA32]`, Power ISA 3.0).
pub const CA32: u32 = 1 << 18;
/// Fixed bits of ADDPCIS. Operand 1 is the absolute address produced.
pub const ADDPCIS: u32 = 0x4c00_0004;
const X: u32 = 31 << 26;
const ADDEX: u32 = X | 170 << 1;
const DARN: u32 = X | 755 << 1;

#[derive(Clone, Copy, Default)]
pub(super) struct Behavior {
    reads: u32,
    writes: u32,
    high_undefined: bool,
    conditional: bool,
}

impl Behavior {
    fn overflow(mut self) -> Self {
        // Sticky SO depends on its incoming value even without Rc.
        self.reads |= SO;
        self.writes |= OV | SO;
        self
    }
    fn word(mut self) -> Self {
        self.high_undefined = true;
        self
    }
}

fn carry(input: bool) -> Behavior {
    Behavior {
        reads: if input { CA } else { 0 },
        writes: CA,
        ..Behavior::default()
    }
}

fn simple(code: u32, name: &'static str, args: &'static [Field]) -> Form {
    spec(code, name, args, Arithmetic(Behavior::default()))
}

pub(super) fn primary(w: u32) -> Option<Form> {
    let code = w & 0xfc00_0000;
    let op = code >> 26;
    Some(match op {
        4 => {
            let name = match w & 63 {
                48 => "maddhd",
                49 => "maddhdu",
                51 => "maddld",
                _ => return None,
            };
            simple(code | w & 63, name, &[T, A, B, RcGpr])
                .wide()
                .since(P9)
        }
        7 => simple(code, "mulli", &[T, A, Signed16]),
        8 | 12 | 13 => spec(
            code,
            match op {
                8 => "subfic",
                12 => "addic",
                _ => "addic.",
            },
            &[T, A, Signed16],
            Arithmetic(carry(false)),
        ),
        14 | 15 => simple(
            code,
            if op == 14 { "addi" } else { "addis" },
            &[T, A, Signed16],
        ),
        19 if w & 62 == 4 => simple(ADDPCIS, "addpcis", &[T, NiaHigh]).since(P9),
        24..=29 => simple(
            code,
            ["ori", "oris", "xori", "xoris", "andi.", "andis."][(op - 24) as usize],
            &[A, T, U(0, 16)],
        ),
        _ => return None,
    })
}

pub(super) fn register(w: u32, x: u32) -> Option<Form> {
    let code = X | x << 1;
    let fixed = |name, fields| simple(code, name, fields);
    let partial = Behavior {
        conditional: true,
        ..Behavior::default()
    };
    let f = match x {
        // CY remains an explicit operand, including reserved values.
        _ if x & 255 == 170 => spec(
            ADDEX,
            "addex",
            &[T, A, B, U(9, 2)],
            Arithmetic(Behavior {
                reads: OV,
                writes: OV,
                ..Behavior::default()
            }),
        )
        .since(P9),
        755 => fixed("darn", &[T, U(16, 2)]).since(P9),
        74 => fixed("addg6s", &[T, A, B]),
        282 => fixed("cdtbcd", &[A, T]),
        314 => spec(code, "cbcdtd", &[A, T], Arithmetic(partial)),
        154 => fixed("prtyw", &[A, T]),
        186 => fixed("prtyd", &[A, T]).wide(),
        252 => fixed("bpermd", &[A, T, B]).wide(),
        156 => fixed("pdepd", &[A, T, B]).wide().since(POWER10),
        188 => fixed("pextd", &[A, T, B]).wide().since(POWER10),
        220 => fixed("cfuged", &[A, T, B]).wide().since(POWER10),
        // Modulo uses a ten-bit XO. Bit 21 selects the signed form.
        265 | 777 => spec(
            code,
            if x == 265 { "modud" } else { "modsd" },
            &[T, A, B],
            Arithmetic(partial),
        )
        .wide()
        .since(P9),
        267 | 779 => spec(
            code,
            if x == 267 { "moduw" } else { "modsw" },
            &[T, A, B],
            Arithmetic(partial.word()),
        )
        .since(P9),
        _ => return recordable(w, x, partial),
    };
    Some(f)
}

fn recordable(w: u32, x: u32, partial: Behavior) -> Option<Form> {
    let plain = Behavior::default();
    let rc = (w & 1) as usize;
    let code = X | (x << 1) | w & 1;
    let logical = match x {
        28 => ["and", "and."],
        60 => ["andc", "andc."],
        444 => ["or", "or."],
        412 => ["orc", "orc."],
        316 => ["xor", "xor."],
        124 => ["nor", "nor."],
        476 => ["nand", "nand."],
        284 => ["eqv", "eqv."],
        24 => ["slw", "slw."],
        536 => ["srw", "srw."],
        792 => ["sraw", "sraw."],
        27 => ["sld", "sld."],
        539 => ["srd", "srd."],
        _ => ["", ""],
    };
    if !logical[rc].is_empty() {
        let behavior = if x == 792 { carry(false) } else { plain };
        let f = spec(code, logical[rc], &[A, T, B], Arithmetic(behavior));
        return Some(if matches!(x, 27 | 539) { f.wide() } else { f });
    }
    // High multiplication reserves the bit used for OE by low multiply.
    if matches!(x, 9 | 11 | 73 | 75) {
        let names = match x {
            9 => ["mulhdu", "mulhdu."],
            11 => ["mulhwu", "mulhwu."],
            73 => ["mulhd", "mulhd."],
            _ => ["mulhw", "mulhw."],
        };
        return Some(if x & 2 == 0 {
            simple(code, names[rc], &[T, A, B]).wide()
        } else {
            spec(code, names[rc], &[T, A, B], Arithmetic(plain.word()))
        });
    }
    // Nine-bit XO, followed by separate OE and Rc choices.
    let xo = x & 511;
    let (names, mut action) = match xo {
        8 => (["subfc", "subfc.", "subfco", "subfco."], carry(false)),
        10 => (["addc", "addc.", "addco", "addco."], carry(false)),
        40 => (["subf", "subf.", "subfo", "subfo."], plain),
        104 => (["neg", "neg.", "nego", "nego."], plain),
        136 => (["subfe", "subfe.", "subfeo", "subfeo."], carry(true)),
        138 => (["adde", "adde.", "addeo", "addeo."], carry(true)),
        200 => (["subfze", "subfze.", "subfzeo", "subfzeo."], carry(true)),
        202 => (["addze", "addze.", "addzeo", "addzeo."], carry(true)),
        232 => (["subfme", "subfme.", "subfmeo", "subfmeo."], carry(true)),
        234 => (["addme", "addme.", "addmeo", "addmeo."], carry(true)),
        266 => (["add", "add.", "addo", "addo."], plain),
        233 => (["mulld", "mulld.", "mulldo", "mulldo."], plain),
        235 => (["mullw", "mullw.", "mullwo", "mullwo."], plain),
        393 => (["divdeu", "divdeu.", "divdeuo", "divdeuo."], partial),
        395 => (["divweu", "divweu.", "divweuo", "divweuo."], partial.word()),
        425 => (["divde", "divde.", "divdeo", "divdeo."], partial),
        427 => (["divwe", "divwe.", "divweo", "divweo."], partial.word()),
        457 => (["divdu", "divdu.", "divduo", "divduo."], partial),
        459 => (["divwu", "divwu.", "divwuo", "divwuo."], partial.word()),
        489 => (["divd", "divd.", "divdo", "divdo."], partial),
        491 => (["divw", "divw.", "divwo", "divwo."], partial.word()),
        _ => return None,
    };
    let oe = x >> 9;
    if oe != 0 {
        action = action.overflow()
    }
    let fields: &[Field] = if matches!(xo, 104 | 200 | 202 | 232 | 234) {
        &[T, A]
    } else {
        &[T, A, B]
    };
    let f = spec(
        code,
        names[2 * oe as usize + rc],
        fields,
        Arithmetic(action),
    );
    Some(if matches!(xo, 233 | 393 | 425 | 457 | 489) {
        f.wide()
    } else {
        f
    })
}

pub(super) fn reserved(f: Form, w: u32) -> bool {
    match f.code {
        ADDEX => w & (3 << 9) != 0,
        DARN => w >> 16 & 3 == 3,
        _ => false,
    }
}

/// Signed 16-bit ADDPCIS operand for the given address and destination.
/// NIA is the address of the following instruction, including wraparound.
pub fn high_delta(ip: u64, target: u64) -> Result<i16> {
    let delta = target.wrapping_sub(ip.wrapping_add(4)) as i64;
    if delta & 65535 != 0 {
        return Err(Error::Alignment);
    }
    i16::try_from(delta >> 16).map_err(|_| Error::Range)
}

/// Static XER and result masks. Upper-half masks use ordinary integer
/// bit numbering. Possible data-dependent invalid results are separate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Info {
    /// Bitmask of potentially read `XER` bits.
    pub xer_read: u32,
    /// Bitmask of potentially written `XER` bits.
    pub xer_written: u32,
    /// Bitmask of destination GPR bits left undefined.
    pub result_undefined: u64,
    /// Whether the result may be undefined for some operand values.
    pub may_be_undefined: bool,
    /// Whether overflow enable (`OE=1`) is set.
    pub overflow_enabled: bool,
    /// Whether the recording bit (`Rc=1`) is set.
    pub record: bool,
}

fn describe(f: Form, p: Profile) -> Option<Info> {
    let a = match f.kind {
        Arithmetic(a) => a,
        Compute
            if matches!(
                f.name,
                "srad" | "srad." | "sradi" | "sradi." | "srawi" | "srawi."
            ) =>
        {
            carry(false)
        }
        Compute => Behavior::default(),
        _ => return None,
    };
    let record = f.name.ends_with('.');
    let mut writes = a.writes;
    if p.options & P9 != 0 {
        if writes & CA != 0 {
            writes |= CA32;
        }
        if writes & OV != 0 {
            writes |= OV32;
        }
    }
    Some(Info {
        xer_read: a.reads | if record { SO } else { 0 },
        xer_written: writes,
        result_undefined: if a.high_undefined && p.mode == 64 {
            0xffff_ffff_0000_0000
        } else {
            0
        },
        may_be_undefined: a.conditional,
        overflow_enabled: writes & SO != 0,
        record,
    })
}

/// Reserved ADDEX or DARN selectors have no assigned arithmetic semantics.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    if !i.available || i.profile.target != Target::Power || i.profile.options & VLE != 0 {
        return None;
    }
    let f = form(i.code)?;
    if f.code != i.code {
        return None;
    }
    describe(f, i.profile)
}

pub(super) fn apply(i: &mut Instruction<'_>, w: u32, f: Form) -> (u8, u8) {
    if reserved(f, w) {
        i.available = false;
        return (0, 0);
    }
    let status = describe(f, i.profile).expect("integer computation");
    if status.xer_read != 0 {
        i.modifiers |= READ_XER;
    }
    if status.xer_written != 0 {
        i.modifiers |= WRITE_XER;
    }
    if status.record {
        record(i);
        if status.result_undefined != 0 {
            i.effects.undefined = CR0 & 0xe000_0000;
        }
    }
    if f.code == ADDPCIS {
        i.modifiers |= PC_RELATIVE
    }
    let zero = matches!(w >> 26, 14 | 15) && w >> 16 & 31 == 0;
    if zero {
        i.modifiers |= ZERO_BASE;
    }
    let mut reads = 0;
    for (n, o) in i.operands().iter().enumerate().skip(1) {
        if matches!(o, Reg(_)) && !zero {
            reads |= 1 << n;
        }
    }
    (reads, 1)
}

/// Exact instruction identity, including record and overflow bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Op(u32);

impl Op {
    /// Validate an ALU form ID and return its [`Op`] handle.
    pub fn from_code(code: u32) -> Option<Self> {
        let f = form(code)?;
        (f.code == code && matches!(f.kind, Arithmetic(_) | Compute)).then_some(Self(code))
    }
    /// Return the ALU [`Op`] matching a decoded instruction, if any.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Power || i.profile.options & VLE != 0 {
            return None;
        }
        Self::from_code(i.code)
    }
    /// Return the numeric form ID matching [`Instruction::code`].
    pub const fn code(self) -> u32 {
        self.0
    }
    /// Return the canonical mnemonic.
    pub fn mnemonic(self) -> &'static str {
        form(self.0).expect("ALU form").name
    }
    /// Look up an ALU form by case-insensitive canonical mnemonic.
    pub fn select(name: &str) -> Option<Self> {
        forms().find(|f| f.mnemonic().eq_ignore_ascii_case(name))
    }
    /// Return zero-valued operand fields at the earliest applicable
    /// classic profile. ADDPCIS yields address 4 at IP 0.
    pub fn example(self) -> Result<Instruction<'static>> {
        let f = form(self.0).ok_or(Error::Unsupported)?;
        let p = match f.level {
            0 if !f.wide => PPC32,
            0 => PPC64,
            P8 => PPC64.with_options(POWER8),
            P9 => PPC64.with_options(POWER9),
            POWER10 => PPC64.with_options(POWER10),
            _ => return Err(Error::Unsupported),
        };
        let mut i = Instruction::new(p, 0, &[], 0, "");
        super::decode(&mut i, self.0, f)?;
        i.advance = 4;
        Ok(i)
    }
    /// Assemble this ALU form with `args` at `ip` under `p`.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        super::from_code(p, ip, self.0, args)
    }
}

/// Enumerate fixed-point immediate, arithmetic, binary-coded decimal,
/// logical, shift, count and bit-permutation IDs in this catalog.
pub fn forms() -> impl Iterator<Item = Op> {
    (0..32)
        .map(|op| op << 26)
        .chain([0x1000_0030, 0x1000_0031, 0x1000_0033, ADDPCIS])
        .chain((0..2048).map(|low| X | low))
        .filter_map(Op::from_code)
}
