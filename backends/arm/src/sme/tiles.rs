//! ZA tile additions, slice and row transfers, MOVA and MOVAZ.
//! Use [Form::select] to choose widths, direction and group shape without
//! an existing instruction. For arithmetic on ZA vector groups see [super::array].
use super::{Arg, Instruction, Kind, Op, Orientation, bits};
#[cfg(feature = "asm")]
use super::{Operand, Profile};
use varcha_core::Result;

/// Operation on the selected tile, slice or array view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shape {
    /// ADDHA or ADDVA with two merging predicates and one Z register.
    Add,
    /// Predicated LD1 or an entire ZA row with LDR.
    Load,
    /// Predicated ST1 or an entire ZA row with STR.
    Store,
    /// Move one or more Z registers into ZA.
    ToZa,
    /// Extract into Z registers. MOVAZ also zeroes the extracted part of ZA.
    FromZa,
}

/// A checked selector. The normalized code has all operand fields clear.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Form {
    op: Op,
    name: &'static str,
    shape: Shape,
    za_bits: u16,
    orientation: Orientation,
    count: u8,
}

/// All tile and row arrangements. The decoder recipe supplies the operation
/// and argument layout, including the independent SME2.1 MOVAZ feature gate.
pub fn forms() -> impl Iterator<Item = Form> {
    let rows = [0xe100_0000, 0xe120_0000];
    let adds = [0xc090_0000, 0xc091_0000, 0xc0d0_0000, 0xc0d1_0000];
    // Q uses an extra selector bit in addition to the size field for D.
    let single = (0u32..5).flat_map(|size| {
        let view = size.min(3) << 22;
        let memory = view | (u32::from(size == 4) << 24);
        let register = view | (u32::from(size == 4) << 16);
        [0, 0x8000].into_iter().flat_map(move |direction| {
            let load = 0xe000_0000 | memory | direction;
            let to_za = 0xc000_0000 | register | direction;
            [
                load,
                load | 0x20_0000,
                to_za,
                to_za | 0x2_0000,
                to_za | 0x2_0200,
            ]
        })
    });
    // A group can select horizontal or vertical tile slices, or a ZA.D
    // array vector with VGx2 or VGx4 and a W8–W11 index.
    let grouped = (0..4)
        .flat_map(|size| [size << 22, size << 22 | 0x8000])
        .chain([0x800])
        .flat_map(|view| {
            [0xc004_0000, 0xc004_0400]
                .into_iter()
                .flat_map(move |base| {
                    let to_za = base | view;
                    [to_za, to_za | 0x2_0000, to_za | 0x2_0200]
                })
        });
    rows.into_iter()
        .chain(adds)
        .chain(single)
        .chain(grouped)
        .filter_map(Form::from_code)
}

impl Form {
    /// Select by case-insensitive name, ZA width, orientation, group size
    /// and operation. Both MOV and MOVA select the same instruction.
    /// Row LDR and STR use width zero and horizontal orientation. Use
    /// [Orientation::None] for additions and array moves.
    pub fn select(
        name: &str,
        za_bits: u16,
        orientation: Orientation,
        count: u8,
        shape: Shape,
    ) -> Option<Self> {
        let name = if name.eq_ignore_ascii_case("mova") {
            "mov"
        } else {
            name
        };
        forms().find(|f| {
            f.shape == shape
                && f.za_bits == za_bits
                && f.orientation == orientation
                && f.count == count
                && f.name.eq_ignore_ascii_case(name)
        })
    }

    /// Resolve an exact form ID returned by [`Form::code`]. Returns None for
    /// other words and for words with operand fields set.
    pub fn from_code(code: u32) -> Option<Self> {
        if !matches!(code >> 24, 0xc0 | 0xe0 | 0xe1) {
            return None;
        }
        let op = Op::from_code(code);
        let form = op.form()?;
        let tile_width = || {
            form.args.iter().find_map(|arg| match arg {
                Arg::Tile(_, size) => Some(bits(*size)),
                _ => None,
            })
        };
        let (za_bits, orientation, count) = match form.kind {
            Kind::Tile => (tile_width()?, Orientation::None, 1),
            Kind::Row => (0, Orientation::Horizontal, 1),
            Kind::Slice { vertical, count } => {
                let direction = if vertical {
                    Orientation::Vertical
                } else {
                    Orientation::Horizontal
                };
                (tile_width()?, direction, count)
            }
            Kind::Array { size, vgx, .. } if matches!(form.name, "mov" | "movaz") => {
                (bits(size), Orientation::None, vgx)
            }
            _ => return None,
        };
        let shape = match form.name {
            "addha" | "addva" => Shape::Add,
            "mov" | "movaz" if matches!(form.args[0], Arg::Vect { .. }) => Shape::FromZa,
            "mov" => Shape::ToZa,
            name if name.starts_with("ld") => Shape::Load,
            name if name.starts_with("st") => Shape::Store,
            _ => return None,
        };
        Some(Self {
            op,
            name: form.name,
            shape,
            za_bits,
            orientation,
            count,
        })
    }

    /// Identify a decoded or assembled form, including an unavailable one.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        Self::from_code(Op::of(i)?.code())
    }
    /// The SME identity of this form.
    pub const fn op(self) -> Op {
        self.op
    }
    /// The form ID: the instruction word with every operand field clear.
    pub const fn code(self) -> u32 {
        self.op.code()
    }
    /// Canonical lowercase mnemonic. MOVA forms report `"mov"`.
    pub const fn mnemonic(self) -> &'static str {
        self.name
    }
    /// The operation on the tile, slice or array view.
    pub const fn shape(self) -> Shape {
        self.shape
    }
    /// Bits per ZA element, or zero for a whole row.
    pub const fn za_bits(self) -> u16 {
        self.za_bits
    }
    /// Slice direction, [`Orientation::Horizontal`] for whole rows and
    /// [`Orientation::None`] for additions and array moves.
    pub const fn orientation(self) -> Orientation {
        self.orientation
    }
    /// Number of Z registers for moves, one for additions or transfers.
    pub const fn count(self) -> u8 {
        self.count
    }

    /// A valid template under the minimum profile. Its operands identify
    /// the register, predicate, offset and memory slots for this layout.
    pub fn example(self) -> Result<Instruction<'static>> {
        self.op.template()
    }

    /// Construct using the canonical operand list and ordinary SME checks.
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
