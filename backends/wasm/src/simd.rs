//! WebAssembly wg-3.0 vector operators. Subopcodes are the decoded unsigned LEB after 0xfd.
//! Fixed SIMD is part of mode 2. Relaxed operators additionally require RELAXED_SIMD.
use super::{MEMORY64, MULTI_MEMORY, Read};
use varcha_core::Operand::{Bytes, Imm, Index};
use varcha_core::{Error, Instruction, Operand, Profile, Result};

/// Value-stack entries, in bottom-to-top order. Address width depends on the selected memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Value {
    /// Memory address type (`i32` or `i64` depending on the selected memory).
    Address,
    /// 32-bit integer value.
    I32,
    /// 64-bit integer value.
    I64,
    /// 32-bit floating-point value.
    F32,
    /// 64-bit floating-point value.
    F64,
    /// 128-bit SIMD vector value.
    V128,
}

/// Immediate operand shape of a `0xfd` SIMD operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shape {
    /// No immediate operands.
    None,
    /// 16-byte literal for `v128.const`.
    Vector,
    /// 16-byte lane-selector array for `i8x16.shuffle`.
    Shuffle,
    /// Single lane index bounded by the carried lane count.
    Lane(u8),
    /// Maximum alignment exponent and the lane count for a lane load/store.
    Memory {
        /// Maximum log2 byte alignment exponent.
        max_align: u8,
        /// Exclusive lane-index bound when the operator accesses one lane.
        lanes: Option<u8>,
    },
}

/// Static descriptor for one `0xfd` fixed or relaxed SIMD operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Operator {
    /// Canonical instruction mnemonic.
    pub name: &'static str,
    /// Value-stack inputs ordered bottom to top.
    pub inputs: &'static [Value],
    /// Optional value-stack result type.
    pub result: Option<Value>,
    /// Immediate operand shape.
    pub shape: Shape,
}

/// Lookup by wire subopcode. Reserved slots have no descriptor.
pub fn operator(sub: u32) -> Option<&'static Operator> {
    let descriptor = OPS.get(usize::try_from(sub).ok()?)?;
    (!descriptor.name.is_empty()).then_some(descriptor)
}

/// Convert a wire subopcode to a public instruction ID without aliasing prefix 0xfe.
pub fn code(sub: u32) -> Option<u32> {
    operator(sub)?;
    Some(if sub < 0x100 {
        0xfd00 | sub
    } else {
        0xfd0000 | sub
    })
}

/// Extract the `0xfd` wire subopcode from a public SIMD instruction ID.
pub fn subopcode(code: u32) -> Option<u32> {
    resolve(code).map(|(sub, _)| sub)
}

pub(super) fn resolve(code: u32) -> Option<(u32, &'static Operator)> {
    let sub = match code {
        0xfd00..=0xfdff => code & 0xff,
        0xfd0100..=0xfd0113 => code & 0xffff,
        _ => return None,
    };
    Some((sub, operator(sub)?))
}

pub(super) fn lookup(code: u32) -> Option<&'static Operator> {
    resolve(code).map(|(_, op)| op)
}

use Value::*;

const fn op(
    name: &'static str,
    inputs: &'static [Value],
    result: Option<Value>,
    shape: Shape,
) -> Operator {
    Operator {
        name,
        inputs,
        result,
        shape,
    }
}
const fn unary(name: &'static str) -> Operator {
    op(name, &[V128], Some(V128), Shape::None)
}
const fn test(name: &'static str) -> Operator {
    op(name, &[V128], Some(I32), Shape::None)
}
const fn binary(name: &'static str) -> Operator {
    op(name, &[V128, V128], Some(V128), Shape::None)
}
const fn shift(name: &'static str) -> Operator {
    op(name, &[V128, I32], Some(V128), Shape::None)
}
const fn ternary(name: &'static str) -> Operator {
    op(name, &[V128, V128, V128], Some(V128), Shape::None)
}
const fn splat(name: &'static str, inputs: &'static [Value]) -> Operator {
    op(name, inputs, Some(V128), Shape::None)
}
const fn extract(name: &'static str, lanes: u8, result: Value) -> Operator {
    op(name, &[V128], Some(result), Shape::Lane(lanes))
}
const fn replace(name: &'static str, lanes: u8, inputs: &'static [Value]) -> Operator {
    op(name, inputs, Some(V128), Shape::Lane(lanes))
}
const fn load(name: &'static str, max_align: u8) -> Operator {
    op(
        name,
        &[Address],
        Some(V128),
        Shape::Memory {
            max_align,
            lanes: None,
        },
    )
}
const fn lane_mem(name: &'static str, max_align: u8, result: Option<Value>) -> Operator {
    op(
        name,
        &[Address, V128],
        result,
        Shape::Memory {
            max_align,
            lanes: Some(16 >> max_align),
        },
    )
}
const RESERVED: Operator = op("", &[], None, Shape::None);

// Indexed by the unsigned subopcode. Keep holes visible in their original rows.
#[rustfmt::skip]
static OPS: [Operator; 0x114] = [
    // 0x00
    load("v128.load",4), load("v128.load8x8_s",3), load("v128.load8x8_u",3),
    load("v128.load16x4_s",3), load("v128.load16x4_u",3),
    load("v128.load32x2_s",3), load("v128.load32x2_u",3),
    load("v128.load8_splat",0), load("v128.load16_splat",1),
    load("v128.load32_splat",2), load("v128.load64_splat",3),
    op("v128.store", &[Address,V128], None, Shape::Memory { max_align: 4, lanes: None }),
    op("v128.const", &[], Some(V128), Shape::Vector),
    op("i8x16.shuffle", &[V128,V128], Some(V128), Shape::Shuffle),
    binary("i8x16.swizzle"), splat("i8x16.splat",&[I32]),
    // 0x10
    splat("i16x8.splat",&[I32]), splat("i32x4.splat",&[I32]), splat("i64x2.splat",&[I64]),
    splat("f32x4.splat",&[F32]), splat("f64x2.splat",&[F64]),
    extract("i8x16.extract_lane_s",16,I32), extract("i8x16.extract_lane_u",16,I32),
    replace("i8x16.replace_lane",16,&[V128,I32]),
    extract("i16x8.extract_lane_s",8,I32), extract("i16x8.extract_lane_u",8,I32),
    replace("i16x8.replace_lane",8,&[V128,I32]),
    extract("i32x4.extract_lane",4,I32), replace("i32x4.replace_lane",4,&[V128,I32]),
    extract("i64x2.extract_lane",2,I64), replace("i64x2.replace_lane",2,&[V128,I64]),
    extract("f32x4.extract_lane",4,F32),
    // 0x20
    replace("f32x4.replace_lane",4,&[V128,F32]),
    extract("f64x2.extract_lane",2,F64), replace("f64x2.replace_lane",2,&[V128,F64]),
    binary("i8x16.eq"), binary("i8x16.ne"), binary("i8x16.lt_s"), binary("i8x16.lt_u"),
    binary("i8x16.gt_s"), binary("i8x16.gt_u"), binary("i8x16.le_s"), binary("i8x16.le_u"),
    binary("i8x16.ge_s"), binary("i8x16.ge_u"),
    binary("i16x8.eq"), binary("i16x8.ne"), binary("i16x8.lt_s"),
    // 0x30
    binary("i16x8.lt_u"), binary("i16x8.gt_s"), binary("i16x8.gt_u"), binary("i16x8.le_s"),
    binary("i16x8.le_u"), binary("i16x8.ge_s"), binary("i16x8.ge_u"),
    binary("i32x4.eq"), binary("i32x4.ne"), binary("i32x4.lt_s"), binary("i32x4.lt_u"),
    binary("i32x4.gt_s"), binary("i32x4.gt_u"), binary("i32x4.le_s"),
    binary("i32x4.le_u"), binary("i32x4.ge_s"),
    // 0x40
    binary("i32x4.ge_u"),
    binary("f32x4.eq"), binary("f32x4.ne"), binary("f32x4.lt"),
    binary("f32x4.gt"), binary("f32x4.le"), binary("f32x4.ge"),
    binary("f64x2.eq"), binary("f64x2.ne"), binary("f64x2.lt"),
    binary("f64x2.gt"), binary("f64x2.le"), binary("f64x2.ge"),
    unary("v128.not"), binary("v128.and"), binary("v128.andnot"),
    // 0x50
    binary("v128.or"), binary("v128.xor"), ternary("v128.bitselect"), test("v128.any_true"),
    lane_mem("v128.load8_lane",0,Some(V128)), lane_mem("v128.load16_lane",1,Some(V128)),
    lane_mem("v128.load32_lane",2,Some(V128)), lane_mem("v128.load64_lane",3,Some(V128)),
    lane_mem("v128.store8_lane",0,None), lane_mem("v128.store16_lane",1,None),
    lane_mem("v128.store32_lane",2,None), lane_mem("v128.store64_lane",3,None),
    load("v128.load32_zero",2), load("v128.load64_zero",3),
    unary("f32x4.demote_f64x2_zero"), unary("f64x2.promote_low_f32x4"),
    // 0x60
    unary("i8x16.abs"), unary("i8x16.neg"), unary("i8x16.popcnt"),
    test("i8x16.all_true"), test("i8x16.bitmask"),
    binary("i8x16.narrow_i16x8_s"), binary("i8x16.narrow_i16x8_u"),
    unary("f32x4.ceil"), unary("f32x4.floor"), unary("f32x4.trunc"), unary("f32x4.nearest"),
    shift("i8x16.shl"), shift("i8x16.shr_s"), shift("i8x16.shr_u"),
    binary("i8x16.add"), binary("i8x16.add_sat_s"),
    // 0x70
    binary("i8x16.add_sat_u"), binary("i8x16.sub"), binary("i8x16.sub_sat_s"),
    binary("i8x16.sub_sat_u"), unary("f64x2.ceil"), unary("f64x2.floor"),
    binary("i8x16.min_s"), binary("i8x16.min_u"), binary("i8x16.max_s"),
    binary("i8x16.max_u"), unary("f64x2.trunc"), binary("i8x16.avgr_u"),
    unary("i16x8.extadd_pairwise_i8x16_s"), unary("i16x8.extadd_pairwise_i8x16_u"),
    unary("i32x4.extadd_pairwise_i16x8_s"), unary("i32x4.extadd_pairwise_i16x8_u"),
    // 0x80
    unary("i16x8.abs"), unary("i16x8.neg"), binary("i16x8.q15mulr_sat_s"),
    test("i16x8.all_true"), test("i16x8.bitmask"),
    binary("i16x8.narrow_i32x4_s"), binary("i16x8.narrow_i32x4_u"),
    unary("i16x8.extend_low_i8x16_s"), unary("i16x8.extend_high_i8x16_s"),
    unary("i16x8.extend_low_i8x16_u"), unary("i16x8.extend_high_i8x16_u"),
    shift("i16x8.shl"), shift("i16x8.shr_s"), shift("i16x8.shr_u"),
    binary("i16x8.add"), binary("i16x8.add_sat_s"),
    // 0x90
    binary("i16x8.add_sat_u"), binary("i16x8.sub"), binary("i16x8.sub_sat_s"),
    binary("i16x8.sub_sat_u"), unary("f64x2.nearest"), binary("i16x8.mul"),
    binary("i16x8.min_s"), binary("i16x8.min_u"), binary("i16x8.max_s"),
    binary("i16x8.max_u"), RESERVED, binary("i16x8.avgr_u"),
    binary("i16x8.extmul_low_i8x16_s"), binary("i16x8.extmul_high_i8x16_s"),
    binary("i16x8.extmul_low_i8x16_u"), binary("i16x8.extmul_high_i8x16_u"),
    // 0xa0
    unary("i32x4.abs"), unary("i32x4.neg"), RESERVED, test("i32x4.all_true"),
    test("i32x4.bitmask"), RESERVED, RESERVED,
    unary("i32x4.extend_low_i16x8_s"), unary("i32x4.extend_high_i16x8_s"),
    unary("i32x4.extend_low_i16x8_u"), unary("i32x4.extend_high_i16x8_u"),
    shift("i32x4.shl"), shift("i32x4.shr_s"), shift("i32x4.shr_u"),
    binary("i32x4.add"), RESERVED,
    // 0xb0
    RESERVED, binary("i32x4.sub"), RESERVED, RESERVED, RESERVED, binary("i32x4.mul"),
    binary("i32x4.min_s"), binary("i32x4.min_u"), binary("i32x4.max_s"),
    binary("i32x4.max_u"), binary("i32x4.dot_i16x8_s"), RESERVED,
    binary("i32x4.extmul_low_i16x8_s"), binary("i32x4.extmul_high_i16x8_s"),
    binary("i32x4.extmul_low_i16x8_u"), binary("i32x4.extmul_high_i16x8_u"),
    // 0xc0
    unary("i64x2.abs"), unary("i64x2.neg"), RESERVED, test("i64x2.all_true"),
    test("i64x2.bitmask"), RESERVED, RESERVED,
    unary("i64x2.extend_low_i32x4_s"), unary("i64x2.extend_high_i32x4_s"),
    unary("i64x2.extend_low_i32x4_u"), unary("i64x2.extend_high_i32x4_u"),
    shift("i64x2.shl"), shift("i64x2.shr_s"), shift("i64x2.shr_u"),
    binary("i64x2.add"), RESERVED,
    // 0xd0
    RESERVED, binary("i64x2.sub"), RESERVED, RESERVED, RESERVED, binary("i64x2.mul"),
    binary("i64x2.eq"), binary("i64x2.ne"), binary("i64x2.lt_s"),
    binary("i64x2.gt_s"), binary("i64x2.le_s"), binary("i64x2.ge_s"),
    binary("i64x2.extmul_low_i32x4_s"), binary("i64x2.extmul_high_i32x4_s"),
    binary("i64x2.extmul_low_i32x4_u"), binary("i64x2.extmul_high_i32x4_u"),
    // 0xe0
    unary("f32x4.abs"), unary("f32x4.neg"), RESERVED, unary("f32x4.sqrt"),
    binary("f32x4.add"), binary("f32x4.sub"), binary("f32x4.mul"), binary("f32x4.div"),
    binary("f32x4.min"), binary("f32x4.max"), binary("f32x4.pmin"), binary("f32x4.pmax"),
    unary("f64x2.abs"), unary("f64x2.neg"), RESERVED, unary("f64x2.sqrt"),
    // 0xf0
    binary("f64x2.add"), binary("f64x2.sub"), binary("f64x2.mul"), binary("f64x2.div"),
    binary("f64x2.min"), binary("f64x2.max"), binary("f64x2.pmin"), binary("f64x2.pmax"),
    unary("i32x4.trunc_sat_f32x4_s"), unary("i32x4.trunc_sat_f32x4_u"),
    unary("f32x4.convert_i32x4_s"), unary("f32x4.convert_i32x4_u"),
    unary("i32x4.trunc_sat_f64x2_s_zero"), unary("i32x4.trunc_sat_f64x2_u_zero"),
    unary("f64x2.convert_low_i32x4_s"), unary("f64x2.convert_low_i32x4_u"),
    // 0x100
    binary("i8x16.relaxed_swizzle"),
    unary("i32x4.relaxed_trunc_f32x4_s"), unary("i32x4.relaxed_trunc_f32x4_u"),
    unary("i32x4.relaxed_trunc_f64x2_s_zero"), unary("i32x4.relaxed_trunc_f64x2_u_zero"),
    ternary("f32x4.relaxed_madd"), ternary("f32x4.relaxed_nmadd"),
    ternary("f64x2.relaxed_madd"), ternary("f64x2.relaxed_nmadd"),
    ternary("i8x16.relaxed_laneselect"), ternary("i16x8.relaxed_laneselect"),
    ternary("i32x4.relaxed_laneselect"), ternary("i64x2.relaxed_laneselect"),
    binary("f32x4.relaxed_min"), binary("f32x4.relaxed_max"), binary("f64x2.relaxed_min"),
    // 0x110
    binary("f64x2.relaxed_max"), binary("i16x8.relaxed_q15mulr_s"),
    binary("i16x8.relaxed_dot_i8x16_i7x16_s"), ternary("i32x4.relaxed_dot_i8x16_i7x16_add_s"),
];

/// Typed immediate for construction and inspection. Alignment is a base-two exponent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Immediate<'a> {
    /// No immediate operands.
    None,
    /// 16-byte literal for `v128.const`.
    Vector(&'a [u8; 16]),
    /// 16-byte lane-selector array for `i8x16.shuffle`.
    Shuffle(&'a [u8; 16]),
    /// Single lane index.
    Lane(u8),
    /// Memory immediate with optional lane index for lane load/store ops.
    Memory {
        /// Base-two logarithm of alignment in bytes.
        align: u8,
        /// Linear memory index.
        memory: u32,
        /// Byte offset added to the stack address.
        offset: u64,
        /// Optional lane index.
        lane: Option<u8>,
    },
}

fn lane_index(value: u64, lanes: u8) -> Result<u8> {
    if value >= u64::from(lanes) {
        Err(Error::Range)
    } else {
        Ok(value as u8)
    }
}

impl Operator {
    /// Validate operand kinds and values, including the complete memory profile.
    pub fn immediate<'a>(&self, profile: Profile, ops: &[Operand<'a>]) -> Result<Immediate<'a>> {
        super::check(profile)?;
        match (self.shape, ops) {
            (Shape::None, []) => Ok(Immediate::None),
            (Shape::Lane(lanes), [Imm(index)]) => Ok(Immediate::Lane(lane_index(*index, lanes)?)),
            (Shape::Vector, [Bytes(b)]) => Ok(Immediate::Vector(
                (*b).try_into().map_err(|_| Error::Operand)?,
            )),
            (Shape::Shuffle, [Bytes(b)]) => {
                let lanes: &[u8; 16] = (*b).try_into().map_err(|_| Error::Operand)?;
                if lanes.iter().any(|&v| v >= 32) {
                    return Err(Error::Range);
                }
                Ok(Immediate::Shuffle(lanes))
            }
            (
                Shape::Memory { max_align, lanes },
                [Imm(align), Index(memory), Imm(offset), rest @ ..],
            ) => {
                if *align > u64::from(max_align)
                    || profile.options & MEMORY64 == 0 && *offset > u64::from(u32::MAX)
                {
                    return Err(Error::Range);
                }
                if *memory != 0 && profile.options & MULTI_MEMORY == 0 {
                    return Err(Error::Profile);
                }
                let lane = match (lanes, rest) {
                    (None, []) => None,
                    (Some(n), [Imm(v)]) => Some(lane_index(*v, n)?),
                    _ => return Err(Error::Operand),
                };
                Ok(Immediate::Memory {
                    align: *align as u8,
                    memory: *memory,
                    offset: *offset,
                    lane,
                })
            }
            _ => Err(Error::Operand),
        }
    }

    pub(super) fn build<'a>(
        &self,
        profile: Profile,
        code: u32,
        ops: &[Operand<'a>],
    ) -> Result<Instruction<'a>> {
        self.immediate(profile, ops)?;
        let mut i = Instruction::new(profile, 0, &[], code, self.name);
        i.operands[..ops.len()].copy_from_slice(ops);
        i.available = super::supported(code, profile);
        #[cfg(feature = "info")]
        {
            i.effects.pop = Some(self.inputs.len() as u16);
            i.effects.push = Some(u16::from(self.result.is_some()));
            i.effects.reads = (1 << ops.len()) - 1;
        }
        Ok(i)
    }

    pub(super) fn read<'a>(
        &self,
        p: Profile,
        code: u32,
        r: &mut Read<'a>,
    ) -> Result<Instruction<'a>> {
        let mut ops = [Operand::None; 4];
        let count = match self.shape {
            Shape::None => 0,
            Shape::Lane(_) => {
                ops[0] = Imm(r.byte()?.into());
                1
            }
            Shape::Vector | Shape::Shuffle => {
                ops[0] = Bytes(r.take(16)?);
                1
            }
            Shape::Memory { max_align, lanes } => {
                r.memarg(p, max_align, &mut ops)?;
                if lanes.is_some() {
                    ops[3] = Imm(r.byte()?.into());
                    4
                } else {
                    3
                }
            }
        };
        self.build(p, code, &ops[..count])
            .map_err(|e| if e == Error::Range { Error::Invalid } else { e })
    }
}

/// Construct an available, validated operator using a wire subopcode and typed immediate.
#[cfg(feature = "asm")]
pub fn assemble<'a>(
    profile: Profile,
    sub: u32,
    immediate: Immediate<'a>,
) -> Result<Instruction<'a>> {
    super::check(profile)?;
    let id = code(sub).ok_or(Error::Unsupported)?;
    let descriptor = operator(sub).ok_or(Error::Unsupported)?;
    if !super::supported(id, profile) {
        return Err(Error::Profile);
    }
    match (immediate, descriptor.shape) {
        (Immediate::None, Shape::None) => descriptor.build(profile, id, &[]),
        (Immediate::Vector(v), Shape::Vector) | (Immediate::Shuffle(v), Shape::Shuffle) => {
            descriptor.build(profile, id, &[Bytes(v)])
        }
        (Immediate::Lane(n), Shape::Lane(_)) => descriptor.build(profile, id, &[Imm(n.into())]),
        (
            Immediate::Memory {
                align,
                memory,
                offset,
                lane,
            },
            Shape::Memory { .. },
        ) => {
            let ops = [
                Imm(align.into()),
                Index(memory),
                Imm(offset),
                Imm(lane.unwrap_or(0).into()),
            ];
            descriptor.build(profile, id, &ops[..3 + usize::from(lane.is_some())])
        }
        _ => Err(Error::Operand),
    }
}

#[cfg(feature = "format")]
pub(super) fn format(
    i: &Instruction<'_>,
    op: &Operator,
    out: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    use core::fmt::Write;
    use varcha_core::printing::Role;
    let arg = op
        .immediate(i.profile, i.operands())
        .map_err(|_| core::fmt::Error)?;
    out.tag(Role::Mnemonic, op.name)?;
    out.operand(0);
    match arg {
        Immediate::None => {}
        Immediate::Vector(bytes) => {
            out.write_str(" i8x16")?;
            for b in bytes {
                out.write_char(' ')?;
                out.tag(Role::Bytes, format_args!("0x{b:02x}"))?;
            }
        }
        Immediate::Shuffle(bytes) => {
            for b in bytes {
                out.write_char(' ')?;
                out.tag(Role::Index, b)?;
            }
        }
        Immediate::Lane(index) => {
            out.write_char(' ')?;
            out.tag(Role::Index, index)?;
        }
        Immediate::Memory {
            align,
            memory,
            offset,
            lane,
        } => {
            super::format_memarg(out, align, memory, offset)?;
            if let Some(index) = lane {
                out.operand(3);
                out.write_char(' ')?;
                out.tag(Role::Index, index)?;
            }
        }
    }
    Ok(())
}
