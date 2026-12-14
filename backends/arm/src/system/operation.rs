//! A64 SYS, SYSL and SYSP aliases, Arm A-profile 2026-03.
//! Names describe assigned selectors independently of runtime access.
use super::*;
use Operand::Index;
use forms::SYSP;

/// The named spelling determines which registers are visible.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Arguments {
    /// No register operand. Rt must be 31.
    Omitted,
    /// One register read as the source operand.
    Source,
    /// One register written as the destination (SYSL).
    Destination,
    /// An even-odd register pair (SYSP), or XZR.
    Pair,
}
use Arguments::*;

/// A selector with an assigned architectural spelling. The operation key is
/// the encoding with Rt cleared. Instruction.code remains the base form key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Operation {
    key: u32,
    name: &'static str,
    option: &'static str,
    nxs: bool,
    arguments: Arguments,
}

/// Enumerate the named subset of the three base instructions, in key order.
pub fn operations() -> impl Iterator<Item = Operation> {
    [SYS, SYSL, SYSP]
        .into_iter()
        .flat_map(|base| (0..0x4000).filter_map(move |k| Operation::from_code(base | k << 5)))
}

impl Operation {
    /// The operation key: the SYS, SYSL or SYSP encoding with Rt cleared.
    pub const fn code(self) -> u32 {
        self.key
    }
    /// Lowercase alias mnemonic, for example `"tlbi"`, `"dc"` or `"gcspushm"`.
    pub const fn mnemonic(self) -> &'static str {
        self.name
    }
    /// The option without its optional `nxs` suffix, or an empty string.
    pub const fn option(self) -> &'static str {
        self.option
    }
    /// Whether the option carries the `nxs` suffix.
    pub const fn nxs(self) -> bool {
        self.nxs
    }
    /// The register operands of the named spelling.
    pub const fn arguments(self) -> Arguments {
        self.arguments
    }
    /// Look up an operation key. Returns None if the Rt field is set or the selector has
    /// no assigned spelling.
    pub fn from_code(key: u32) -> Option<Self> {
        if key & 31 != 0 {
            return None;
        }
        let base = key & 0xfff8_0000;
        // The selector is op1 : CRn : CRm : op2 (3, 4, 4, 3 bits).
        let field = (key >> 5 & 0x3fff) as u16;
        let mut nxs = false;
        let (name, option, arguments) = match base {
            SYS if field & 0x780 == 0x500 => {
                nxs = field & 0x40 != 0;
                let (op, args) = plbi(field & !0x40)?;
                ("plbi", op, args)
            }
            SYS | SYSP if field & 0x700 == 0x400 => {
                nxs = field & 0x80 != 0;
                let (op, args) = tlbi(field & !0x80)?;
                if base == SYSP {
                    if args == Omitted || op.starts_with("aside") || op.starts_with("rpa") {
                        return None;
                    }
                    ("tlbip", op, Pair)
                } else {
                    if nxs && matches!(op, "paall" | "paallos" | "rpaos" | "rpalos") {
                        return None;
                    }
                    ("tlbi", op, args)
                }
            }
            SYS => write_alias(field)?,
            SYSL => match field {
                0x0618 => ("gicr", "cdia", Destination),
                0x0619 => ("gicr", "cdnmia", Destination),
                0x1bb9 => ("gcspopm", "", Destination),
                0x1bbb => ("gcsss2", "", Destination),
                _ => return None,
            },
            _ => return None,
        };
        Some(Self {
            key,
            name,
            option,
            nxs,
            arguments,
        })
    }

    /// The spelling must preserve every selector and register on reassembly.
    /// Keep a numeric spelling if a register-free mnemonic would lose Rt.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return None;
        }
        let (field, rt) = match (i.code, i.operands) {
            (
                SYS,
                [
                    Imm(a @ 0..=7),
                    Imm(n @ 0..=15),
                    Imm(m @ 0..=15),
                    Imm(b @ 0..=7),
                    Reg(t),
                ],
            )
            | (
                SYSL,
                [
                    Reg(t),
                    Imm(a @ 0..=7),
                    Imm(n @ 0..=15),
                    Imm(m @ 0..=15),
                    Imm(b @ 0..=7),
                ],
            ) => ((a << 11 | n << 7 | m << 3 | b) as u32, t),
            (
                SYSP,
                [
                    Imm(a @ 0..=7),
                    Index(nm @ 0..=255),
                    Imm(b @ 0..=7),
                    Reg(t),
                    Reg(u),
                ],
            ) if matches!(t, 32..=XZR) && (t & 1 == 0 || t == XZR) && u == (t + 1).min(XZR) => {
                ((a as u32) << 11 | nm << 3 | b as u32, t)
            }
            _ => return None,
        };
        let op = Self::from_code(i.code | field << 5)?;
        ((32..=XZR).contains(&rt) && (op.arguments != Omitted || rt == XZR)).then_some(op)
    }

    /// Supply the architectural X number (0–31). Use 31 for omitted registers.
    /// A pair starts with an even register or encodes XZR twice.
    #[cfg(feature = "asm")]
    pub fn assemble(self, p: Profile, ip: u64, rt: u8) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if p.mode != 64 {
            return Err(Error::Profile);
        }
        if rt > 31
            || self.arguments == Omitted && rt != 31
            || self.arguments == Pair && rt != 31 && rt & 1 != 0
        {
            return Err(Error::Operand);
        }
        let mut i = Instruction::new(p, ip, &[], 0, "");
        a64::decode(&mut i, self.key | u32::from(rt))?;
        if !i.available {
            return Err(Error::Profile);
        }
        if Self::of(&i) != Some(self) {
            return Err(Error::Operand);
        }
        i.advance = 4;
        Ok(i)
    }
}

fn write_alias(k: u16) -> Option<(&'static str, &'static str, Arguments)> {
    Some(match k {
        0x0388 => ("ic", "ialluis", Omitted),
        0x03a8 => ("ic", "iallu", Omitted),
        0x1ba9 => ("ic", "ivau", Source),
        0x03bc => ("gcspushx", "", Omitted),
        0x03bd => ("gcspopcx", "", Omitted),
        0x03be => ("gcspopx", "", Omitted),
        0x0600 => ("gsb", "sys", Omitted),
        0x0601 => ("gsb", "ack", Omitted),
        0x060f => ("gic", "cdeoi", Omitted),
        0x0b94 => ("brb", "iall", Omitted),
        0x0b95 => ("brb", "inj", Omitted),
        0x1b97 => ("trcit", "", Source),
        0x1b9c => ("cfp", "rctx", Source),
        0x1b9d => ("dvp", "rctx", Source),
        0x1b9e => ("cosp", "rctx", Source),
        0x1b9f => ("cpp", "rctx", Source),
        0x1bb8 => ("gcspushm", "", Source),
        0x1bba => ("gcsss1", "", Source),
        0x3380 => ("apas", "", Source),
        0x0608..=0x0611 | 0x2608..=0x2611 | 0x3608..=0x3611 => ("gic", gic(k)?, Source),
        0x03c0..=0x03ca | 0x23c0..=0x23ca | 0x33c0..=0x33ca => ("at", at(k)?, Source),
        _ => ("dc", dc(k)?, Source),
    })
}
fn gic(k: u16) -> Option<&'static str> {
    let names = match k & 0x3800 {
        0 => [
            "cddis", "cden", "cdpri", "cdaff", "cdpend", "cdrcfg", "cddi", "cdhm",
        ],
        0x2000 => [
            "vddis", "vden", "vdpri", "vdaff", "vdpend", "vdrcfg", "vddi", "vdhm",
        ],
        0x3000 => [
            "lddis", "lden", "ldpri", "ldaff", "ldpend", "ldrcfg", "lddi", "ldhm",
        ],
        _ => return None,
    };
    Some(
        names[match k & 31 {
            n @ 8..=13 => usize::from(n - 8),
            16 => 6,
            17 => 7,
            _ => return None,
        }],
    )
}
fn at(k: u16) -> Option<&'static str> {
    Some(match k {
        0x03c0 => "s1e1r",
        0x03c1 => "s1e1w",
        0x03c2 => "s1e0r",
        0x03c3 => "s1e0w",
        0x03c8 => "s1e1rp",
        0x03c9 => "s1e1wp",
        0x03ca => "s1e1a",
        0x23c0 => "s1e2r",
        0x23c1 => "s1e2w",
        0x23c4 => "s12e1r",
        0x23c5 => "s12e1w",
        0x23c6 => "s12e0r",
        0x23c7 => "s12e0w",
        0x23ca => "s1e2a",
        0x33c0 => "s1e3r",
        0x33c1 => "s1e3w",
        0x33ca => "s1e3a",
        _ => return None,
    })
}
fn dc(k: u16) -> Option<&'static str> {
    Some(match k {
        0x03b1 => "ivac",
        0x03b2 => "isw",
        0x03b3 => "igvac",
        0x03b4 => "igsw",
        0x03b5 => "igdvac",
        0x03b6 => "igdsw",
        0x03d2 => "csw",
        0x03d4 => "cgsw",
        0x03d6 => "cgdsw",
        0x03f2 => "cisw",
        0x03f4 => "cigsw",
        0x03f6 => "cigdsw",
        0x03f9 => "civaps",
        0x03fd => "cigdvaps",
        0x1ba1 => "zva",
        0x1ba3 => "gva",
        0x1ba4 => "gzva",
        0x1ba5 => "zgbva",
        0x1ba7 => "gbva",
        0x1bd1 => "cvac",
        0x1bd3 => "cgvac",
        0x1bd5 => "cgdvac",
        0x1bd8 => "cvaoc",
        0x1bd9 => "cvau",
        0x1bdf => "cgdvaoc",
        0x1be1 => "cvap",
        0x1be3 => "cgvap",
        0x1be5 => "cgdvap",
        0x1be9 => "cvadp",
        0x1beb => "cgvadp",
        0x1bed => "cgdvadp",
        0x1bf1 => "civac",
        0x1bf3 => "cigvac",
        0x1bf5 => "cigdvac",
        0x1bf8 => "civaoc",
        0x1bff => "cigdvaoc",
        0x23f0 => "cipae",
        0x23f7 => "cigdpae",
        0x33f1 => "cipapa",
        0x33f5 => "cigdpapa",
        _ => return None,
    })
}

fn plbi(k: u16) -> Option<(&'static str, Arguments)> {
    let (names, role) = match k & !0x30 {
        0x0508 => (["vmalle1os", "vmalle1is", "vmalle1"], Omitted),
        0x0509 => (["perme1os", "perme1is", "perme1"], Source),
        0x050a => (["aside1os", "aside1is", "aside1"], Source),
        0x050b => (["permae1os", "permae1is", "permae1"], Source),
        0x2508 => (["alle2os", "alle2is", "alle2"], Omitted),
        0x2509 => (["perme2os", "perme2is", "perme2"], Source),
        0x250c => (["alle1os", "alle1is", "alle1"], Omitted),
        0x3508 => (["alle3os", "alle3is", "alle3"], Omitted),
        0x3509 => (["perme3os", "perme3is", "perme3"], Source),
        _ => return None,
    };
    let n = match k & 0x30 {
        0 => 0,
        0x10 => 1,
        0x30 => 2,
        _ => return None,
    };
    Some((names[n], role))
}

fn tlbi(k: u16) -> Option<(&'static str, Arguments)> {
    // PA range and stage 2 IPAS2 operations use different domain fields.
    match k {
        0x340c => return Some(("paallos", Omitted)),
        0x343c => return Some(("paall", Omitted)),
        0x3423 => return Some(("rpaos", Source)),
        0x3427 => return Some(("rpalos", Source)),
        0x2401 => return Some(("ipas2e1is", Source)),
        0x2402 => return Some(("ripas2e1is", Source)),
        0x2405 => return Some(("ipas2le1is", Source)),
        0x2406 => return Some(("ripas2le1is", Source)),
        0x2420 => return Some(("ipas2e1os", Source)),
        0x2421 => return Some(("ipas2e1", Source)),
        0x2422 => return Some(("ripas2e1", Source)),
        0x2423 => return Some(("ripas2e1os", Source)),
        0x2424 => return Some(("ipas2le1os", Source)),
        0x2425 => return Some(("ipas2le1", Source)),
        0x2426 => return Some(("ripas2le1", Source)),
        0x2427 => return Some(("ripas2le1os", Source)),
        _ => (),
    }
    let crm = k >> 3 & 15;
    let (name, role) = match crm {
        1 | 3 | 7 => {
            let domain = if crm == 1 {
                0
            } else if crm == 3 {
                1
            } else {
                2
            };
            let (names, role) = match k & !0x78 {
                0x0400 => (["vmalle1os", "vmalle1is", "vmalle1"], Omitted),
                0x0401 => (["vae1os", "vae1is", "vae1"], Source),
                0x0402 => (["aside1os", "aside1is", "aside1"], Source),
                0x0403 => (["vaae1os", "vaae1is", "vaae1"], Source),
                0x0405 => (["vale1os", "vale1is", "vale1"], Source),
                0x0407 => (["vaale1os", "vaale1is", "vaale1"], Source),
                0x2400 => (["alle2os", "alle2is", "alle2"], Omitted),
                0x2401 => (["vae2os", "vae2is", "vae2"], Source),
                0x2404 => (["alle1os", "alle1is", "alle1"], Omitted),
                0x2405 => (["vale2os", "vale2is", "vale2"], Source),
                0x2406 => (["vmalls12e1os", "vmalls12e1is", "vmalls12e1"], Omitted),
                0x3400 => (["alle3os", "alle3is", "alle3"], Omitted),
                0x3401 => (["vae3os", "vae3is", "vae3"], Source),
                0x3405 => (["vale3os", "vale3is", "vale3"], Source),
                _ => return None,
            };
            (names[domain], role)
        }
        2 | 5 | 6 => {
            let domain = if crm == 5 {
                0
            } else if crm == 2 {
                1
            } else {
                2
            };
            let names = match k & !0x78 {
                0x0401 => ["rvae1os", "rvae1is", "rvae1"],
                0x0403 => ["rvaae1os", "rvaae1is", "rvaae1"],
                0x0405 => ["rvale1os", "rvale1is", "rvale1"],
                0x0407 => ["rvaale1os", "rvaale1is", "rvaale1"],
                0x2401 => ["rvae2os", "rvae2is", "rvae2"],
                0x2402 => ["vmallws2e1os", "vmallws2e1is", "vmallws2e1"],
                0x2405 => ["rvale2os", "rvale2is", "rvale2"],
                0x3401 => ["rvae3os", "rvae3is", "rvae3"],
                0x3405 => ["rvale3os", "rvale3is", "rvale3"],
                _ => return None,
            };
            (
                names[domain],
                if k & !0x78 == 0x2402 { Omitted } else { Source },
            )
        }
        _ => return None,
    };
    Some((name, role))
}
