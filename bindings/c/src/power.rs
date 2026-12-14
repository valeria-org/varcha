//! Checked Power templates. Original bytes, when present, remain authoritative.
use super::*;
use e::power::{
    classic, extended,
    integer::{self, AtomicFunction as Function, AtomicOp, alu},
    mma::{self, Ger, Move, Operation},
    system, vector, vle,
};
mod system_api;

#[repr(C)]
pub struct ExtendedInfo {
    vsr_read: u64,
    vsr_written: u64,
    fpscr_read: u64,
    fpscr_written: u64,
    fpscr_undefined: u64,
    ctr_undefined: u64,
    fpr_read: u32,
    fpr_written: u32,
    special_read: u32,
    special_written: u32,
    family: u8,
    pair_operands: u8,
    round_to_odd: u8,
    conditional_trap: u8,
    reserved_hint: u8,
    reserved: [u8; 3],
}

#[repr(C)]
pub struct AluInfo {
    result_undefined: u64,
    xer_read: u32,
    xer_written: u32,
    may_be_undefined: u8,
    overflow_enabled: u8,
    record: u8,
    reserved: [u8; 5],
}

#[repr(C)]
pub struct VleContext {
    group: u8,
    load: u8,
}

#[repr(C)]
pub struct AtomicInfo {
    implicit_read: u32,
    operation: u16,
    element_bits: u16,
    function: u8,
    fc: u8,
    returns_value: u8,
    read_offset: i8,
    read_bytes: u8,
    write_bytes: u8,
    conditional_write: u8,
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Masks {
    x: u8,
    y: u8,
    products: u8,
    has_products: u8,
}

#[repr(C)]
pub struct MmaInfo {
    vsr_read: u64,
    vsr_written: u64,
    vsr_undefined: u64,
    accumulator: u8,
    acc_read: u8,
    acc_written: u8,
    acc_undefined: u8,
    operation: u8,
    is_move: u8,
    rank: u8,
    columns: u8,
    saturates: u8,
    accumulates: u8,
    floating_point: u8,
    masked: u8,
    masks: Masks,
}

// Semantic IDs for va_power_atomic_function. FC alone is ambiguous.
const FUNCTIONS: [Function; 14] = [
    Function::Add,
    Function::Xor,
    Function::Or,
    Function::And,
    Function::MaximumUnsigned,
    Function::MaximumSigned,
    Function::MinimumUnsigned,
    Function::MinimumSigned,
    Function::Swap,
    Function::CompareAndSwapNotEqual,
    Function::IncrementBounded,
    Function::IncrementEqual,
    Function::DecrementBounded,
    Function::StoreTwin,
];

fn ger_selector(g: Ger) -> u8 {
    (g.code(false) >> 3) as u8
}

fn ger_from_selector(selector: u8) -> e::Result<Ger> {
    use mma::*;
    [
        XVI4GER8,
        XVI4GER8PP,
        XVI8GER4,
        XVI8GER4PP,
        XVI8GER4SPP,
        XVI16GER2,
        XVI16GER2PP,
        XVI16GER2S,
        XVI16GER2SPP,
        XVBF16GER2,
        XVBF16GER2PP,
        XVBF16GER2PN,
        XVBF16GER2NP,
        XVBF16GER2NN,
        XVF16GER2,
        XVF16GER2PP,
        XVF16GER2PN,
        XVF16GER2NP,
        XVF16GER2NN,
        XVF32GER,
        XVF32GERPP,
        XVF32GERPN,
        XVF32GERNP,
        XVF32GERNN,
        XVF64GER,
        XVF64GERPP,
        XVF64GERPN,
        XVF64GERNP,
        XVF64GERNN,
    ]
    .into_iter()
    .find(|&g| ger_selector(g) == selector)
    .ok_or(e::Error::Operand)
}

// Rebuild a byte-free template before formatting or querying metadata. Avoid
// trusting status, operand access or implicit register masks copied from C.
pub(super) fn checked(i: &e::Instruction<'_>) -> e::Result<e::Instruction<'static>> {
    if !i.available {
        return Err(e::Error::Profile);
    }
    let built = if i.profile.options & e::power::VLE != 0 {
        vle::from_code(i.profile, i.ip, i.code, i.operands())?
    } else if let Some(op) = classic::Op::of(i) {
        op.assemble(i.profile, i.ip, i.operands())?
    } else if let Some(op) = alu::Op::of(i) {
        op.assemble(i.profile, i.ip, i.operands())?
    } else if let Some(op) = extended::Op::of(i) {
        op.assemble(i.profile, i.ip, i.operands())?
    } else if let Some(op) = system::Op::of(i) {
        op.assemble(i.profile, i.ip, i.operands())?
    } else if i.modifiers & e::power::ATOMIC_MEMORY != 0 {
        let v = integer::from_code(i.profile, i.ip, i.code, i.operands())?;
        integer::atomic_info(&v).ok_or(e::Error::Operand)?;
        v
    } else {
        let op = vector::Op::from_code(i.code)?;
        let v = vector::assemble(i.profile, i.ip, op, i.operands())?;
        mma::info(&v).ok_or(e::Error::Unsupported)?;
        v
    };
    if built.operands != i.operands || built.modifiers != i.modifiers {
        return Err(e::Error::Operand);
    }
    Ok(built)
}

unsafe fn make(
    out: *mut Instruction,
    build: impl FnOnce() -> e::Result<e::Instruction<'static>>,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let i = build()?;
        let cursor = Cursor {
            ip: i.ip,
            ..Cursor::default()
        };
        let value = Instruction::export(i, cursor)?;
        unsafe { out.write(value) };
        Ok(0)
    })
}

#[repr(C)]
pub struct BranchInfo {
    link_address: u64,
    destination: u8,
    cr_test: u8,
    ctr_test: u8,
    prediction: u8,
    bh: u8,
    reserved_hint: u8,
    return_hint: u8,
    link: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_classic_at(index: usize, out: *mut Instruction) -> i32 {
    unsafe {
        catalog_at(out, || {
            classic::forms().nth(index).map(classic::Op::example)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_classic_select(
    name: Name,
    prefix_relative: u8,
    out: *mut u32,
) -> i32 {
    if prefix_relative > 1 {
        return 15;
    }
    unsafe {
        catalog_select(name, out, |s| {
            classic::Op::select(s, prefix_relative != 0).map(classic::Op::code)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_classic_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        catalog_make(args, count, out, |ops| {
            let op = classic::Op::from_code(code).ok_or(e::Error::Unsupported)?;
            op.assemble(profile.try_into()?, ip, ops)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_branch_query(
    view: *const Instruction,
    out: *mut BranchInfo,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let m = classic::branch_info(&i).ok_or(e::Error::Unsupported)?;
        let test = |value: Option<bool>| value.map_or(0, |v| 1 + u8::from(v));
        out.write(BranchInfo {
            link_address: m.link_address.unwrap_or(0),
            destination: m.destination as u8,
            cr_test: test(m.cr_set),
            ctr_test: test(m.ctr_zero),
            prediction: m.prediction as u8,
            bh: m.bh.unwrap_or(u8::MAX),
            reserved_hint: m.reserved_hint.into(),
            return_hint: m.return_hint.into(),
            link: m.link_address.is_some().into(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_alu_at(index: usize, out: *mut Instruction) -> i32 {
    unsafe { catalog_at(out, || alu::forms().nth(index).map(alu::Op::example)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_extended_at(index: usize, out: *mut Instruction) -> i32 {
    unsafe {
        catalog_at(out, || {
            extended::forms().nth(index).map(extended::Op::example)
        })
    }
}

unsafe fn catalog_at(
    out: *mut Instruction,
    example: impl FnOnce() -> Option<e::Result<e::Instruction<'static>>>,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(i) = example() else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(i?, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_alu_select(name: Name, out: *mut u32) -> i32 {
    unsafe { catalog_select(name, out, |s| alu::Op::select(s).map(alu::Op::code)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_extended_select(name: Name, out: *mut u32) -> i32 {
    unsafe {
        catalog_select(name, out, |s| {
            extended::Op::select(s).map(extended::Op::code)
        })
    }
}

unsafe fn catalog_select(
    name: Name,
    out: *mut u32,
    select: impl FnOnce(&str) -> Option<u32>,
) -> i32 {
    if out.is_null() || (name.len != 0 && name.data.is_null()) {
        return 15;
    }
    guard(|| {
        let name = std::str::from_utf8(unsafe { input(name.data, name.len)? })
            .map_err(|_| e::Error::Operand)?;
        let code = select(name).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(code) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_alu_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        catalog_make(args, count, out, |ops| {
            let op = alu::Op::from_code(code).ok_or(e::Error::Unsupported)?;
            op.assemble(profile.try_into()?, ip, ops)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_extended_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        catalog_make(args, count, out, |ops| {
            let op = extended::Op::from_code(code).ok_or(e::Error::Unsupported)?;
            op.assemble(profile.try_into()?, ip, ops)
        })
    }
}

unsafe fn catalog_make(
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
    build: impl FnOnce(&[e::Operand<'_>]) -> e::Result<e::Instruction<'static>>,
) -> i32 {
    if count != 0 && args.is_null() {
        return 15;
    }
    unsafe {
        make(out, || {
            let mut ops = [e::Operand::None; 5];
            if count > ops.len() {
                return Err(e::Error::Operand);
            }
            for (slot, arg) in ops.iter_mut().zip(input(args, count)?) {
                // Exact construction checks that a memory target occurs
                // only on R=1 prefixed transfers, including base and width.
                if !matches!(arg.kind, 1..=5) || arg.kind == 5 && arg.has_target > 1 {
                    return Err(e::Error::Operand);
                }
                *slot = arg.import()?;
            }
            build(&ops[..count])
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_extended_query(
    view: *const Instruction,
    out: *mut ExtendedInfo,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let m = extended::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(ExtendedInfo {
            vsr_read: m.vsr_read,
            vsr_written: m.vsr_written,
            fpscr_read: m.fpscr_read,
            fpscr_written: m.fpscr_written,
            fpscr_undefined: m.fpscr_undefined,
            ctr_undefined: m.ctr_undefined,
            fpr_read: m.fpr_read,
            fpr_written: m.fpr_written,
            special_read: m.special_read,
            special_written: m.special_written,
            family: m.family as u8,
            pair_operands: m.pair_operands,
            round_to_odd: m.round_to_odd.into(),
            conditional_trap: m.conditional_trap.into(),
            reserved_hint: m.reserved_hint.into(),
            reserved: [0; 3],
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_alu_query(view: *const Instruction, out: *mut AluInfo) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let m = alu::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(AluInfo {
            result_undefined: m.result_undefined,
            xer_read: m.xer_read,
            xer_written: m.xer_written,
            may_be_undefined: m.may_be_undefined.into(),
            overflow_enabled: m.overflow_enabled.into(),
            record: m.record.into(),
            reserved: [0; 5],
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_vle_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    if count != 0 && args.is_null() {
        return 15;
    }
    unsafe {
        make(out, || {
            let mut ops = [e::Operand::None; 5];
            if count > ops.len() {
                return Err(e::Error::Operand);
            }
            for (slot, arg) in ops.iter_mut().zip(input(args, count)?) {
                // Exact construction checks that a memory target occurs
                // only on R=1 prefixed transfers, including base and width.
                if !matches!(arg.kind, 1..=5) || arg.kind == 5 && arg.has_target > 1 {
                    return Err(e::Error::Operand);
                }
                *slot = arg.import()?;
            }
            vle::from_code(profile.try_into()?, ip, code, &ops[..count])
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_vle_branch(
    profile: Profile,
    ip: u64,
    target: u64,
    width: u8,
    condition: u8,
    bi: u8,
    link: u8,
    out: *mut Instruction,
) -> i32 {
    use vle::{Condition, Width};
    unsafe {
        make(out, || {
            let width = match width {
                2 => Width::Short,
                4 => Width::Long,
                _ => return Err(e::Error::Operand),
            };
            let condition = match condition {
                0 if bi == 0 => Condition::Always,
                1 => Condition::Clear(bi),
                2 => Condition::Set(bi),
                3 if bi == 0 => Condition::CounterNonzero,
                4 if bi == 0 => Condition::CounterZero,
                _ => return Err(e::Error::Operand),
            };
            if link > 1 {
                return Err(e::Error::Operand);
            }
            vle::branch(profile.try_into()?, ip, target, width, condition, link == 1)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_vle_context_query(
    view: *const Instruction,
    out: *mut VleContext,
) -> i32 {
    use vle::ContextGroup::*;
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let context = vle::context_transfer(&i).ok_or(e::Error::Unsupported)?;
        out.write(VleContext {
            group: match context.group {
                Gpr => 0,
                Spr => 1,
                Srr => 4,
                Csrr => 5,
                Dsrr => 6,
                Mcsrr => 7,
            },
            load: context.load.into(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_atomic(
    profile: Profile,
    ip: u64,
    operation: u16,
    rt_rs: u8,
    ra: u8,
    function: u8,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        make(out, || {
            let op = match operation {
                582 => AtomicOp::Lwat,
                614 => AtomicOp::Ldat,
                710 => AtomicOp::Stwat,
                742 => AtomicOp::Stdat,
                _ => return Err(e::Error::Operand),
            };
            let f = FUNCTIONS
                .get(usize::from(function))
                .ok_or(e::Error::Operand)?;
            integer::atomic(profile.try_into()?, ip, op, rt_rs, ra, *f)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_move_acc(
    profile: Profile,
    ip: u64,
    operation: u8,
    acc: u8,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        make(out, || {
            let op = match operation {
                0 => Move::From,
                1 => Move::To,
                3 => Move::Zero,
                _ => return Err(e::Error::Operand),
            };
            mma::move_acc(profile.try_into()?, ip, op, acc)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_ger(
    profile: Profile,
    ip: u64,
    operation: u8,
    acc: u8,
    xa: u8,
    xb: u8,
    masks: *const Masks,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        make(out, || {
            let op = ger_from_selector(operation)?;
            let masks = if let Some(&m) = masks.as_ref() {
                let products = match m.has_products {
                    0 if m.products == 0 => None,
                    1 => Some(m.products),
                    _ => return Err(e::Error::Operand),
                };
                Some(mma::Masks {
                    x: m.x,
                    y: m.y,
                    products,
                })
            } else {
                None
            };
            mma::ger(profile.try_into()?, ip, op, acc, xa, xb, masks)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_atomic_query(
    view: *const Instruction,
    out: *mut AtomicInfo,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let m = integer::atomic_info(&i).ok_or(e::Error::Unsupported)?;
        let id = FUNCTIONS
            .iter()
            .position(|&f| f == m.function)
            .ok_or(e::Error::Unsupported)?;
        out.write(AtomicInfo {
            implicit_read: m.implicit_read,
            operation: m.op as u16,
            element_bits: m.op.element_bits(),
            function: id as u8,
            fc: m.function.code(),
            returns_value: m.op.returns_value().into(),
            read_offset: m.read_offset,
            read_bytes: m.read_bytes,
            write_bytes: m.write_bytes,
            conditional_write: m.conditional_write.into(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_mma_query(view: *const Instruction, out: *mut MmaInfo) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let m = mma::info(&i).ok_or(e::Error::Unsupported)?;
        let (operation, ger) = match m.operation {
            Operation::Move(op) => (op as u8, None),
            Operation::Ger(op) => (ger_selector(op), Some(op)),
        };
        out.write(MmaInfo {
            vsr_read: m.vsr_read,
            vsr_written: m.vsr_written,
            vsr_undefined: m.vsr_undefined,
            accumulator: m.accumulator,
            acc_read: m.acc_read,
            acc_written: m.acc_written,
            acc_undefined: m.acc_undefined,
            operation,
            is_move: ger.is_none().into(),
            rank: ger.map_or(0, Ger::rank),
            columns: ger.map_or(0, Ger::columns),
            saturates: ger.is_some_and(Ger::saturates).into(),
            accumulates: ger.is_some_and(Ger::accumulates).into(),
            floating_point: ger.is_some_and(Ger::floating_point).into(),
            masked: m.masks.is_some().into(),
            masks: m
                .masks
                .map(|a| Masks {
                    x: a.x,
                    y: a.y,
                    products: a.products.unwrap_or(0),
                    has_products: a.products.is_some().into(),
                })
                .unwrap_or_default(),
        });
        Ok(0)
    })
}
