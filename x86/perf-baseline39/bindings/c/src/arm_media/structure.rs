//! A-profile Advanced SIMD structure loads and stores.
use super::*;
use arm::structure::{self, Op, Update};

#[repr(C)]
pub struct Form {
    alignment_bits: u16,
    kind: u8,
    update: u8,
    load: u8,
    fields: u8,
    element_bits: u8,
    registers: u8,
    stride: u8,
    reserved: [u8; 3],
}

#[repr(C)]
pub struct Info {
    form: Form,
    a32_code: u32,
    t32_code: u32,
    register_mask: u32,
    transfer_bytes: u8,
    reserved: [u8; 3],
}

fn profile(mode: u32) -> e::Result<e::Profile> {
    match mode {
        16 => Ok(arm::THUMB),
        32 => Ok(arm::A32),
        _ => Err(e::Error::Profile),
    }
}

impl Form {
    fn select(&self) -> e::Result<Op> {
        if self.load > 1 || self.reserved != [0; 3] {
            return Err(e::Error::Operand);
        }
        let load = self.load != 0;
        let update = match self.update {
            0 => Update::None,
            1 => Update::Immediate,
            2 => Update::Register,
            _ => return Err(e::Error::Operand),
        };
        let fields = self.fields;
        let bits = self.element_bits;
        let count = self.registers;
        let stride = self.stride;
        let align = self.alignment_bits;
        match self.kind {
            0 => Op::multiple(load, fields, bits, count, stride, align, update),
            1 if fields == count => Op::lane(load, fields, bits, stride, align, update),
            2 if load => Op::replicate(fields, bits, count, stride, align, update),
            _ => Err(e::Error::Operand),
        }
    }
}

// Enumerate typed selectors. The Rust constructors own every combination
// rule. Update is orthogonal, so adjacent entries select the three updates.
fn selectors(update: Update) -> impl Iterator<Item = (Op, u8, bool)> {
    let transfers = [false, true]
        .into_iter()
        .flat_map(|load| (1..=4).map(move |fields| (load, fields)));
    let widths =
        transfers.flat_map(|(load, fields)| [8, 16, 32, 64].map(|bits| (load, fields, bits)));
    let layouts = widths.flat_map(|shape| {
        [1, 2]
            .into_iter()
            .flat_map(move |stride| [0, 16, 32, 64, 128, 256].map(|align| (shape, stride, align)))
    });
    layouts.flat_map(move |((load, fields, bits), stride, align)| {
        let lane = Op::lane(load, fields, bits, stride, align, update).map(|op| (op, fields, true));
        let lists = (1..=4).flat_map(move |count| {
            let whole = Op::multiple(load, fields, bits, count, stride, align, update);
            let dup = load.then(|| Op::replicate(fields, bits, count, stride, align, update));
            whole
                .into_iter()
                .chain(dup.into_iter().flatten())
                .map(move |op| (op, count, false))
        });
        lane.into_iter().chain(lists)
    })
}

fn example(p: e::Profile, index: usize) -> e::Result<Option<e::Instruction<'static>>> {
    use e::Operand::{Imm, Mem, Reg};
    let update = [Update::None, Update::Immediate, Update::Register][index % 3];
    let Some((op, count, lane)) = selectors(update).nth(index / 3) else {
        return Ok(None);
    };
    let rm = (update == Update::Register).then_some(0);
    let args = [
        Reg(arm::neon::View::D.reg(0)?),
        Imm(count.into()),
        Mem(op.memory(1, rm)?),
        Imm(0),
    ];
    let len = if lane { 4 } else { 3 };
    structure::assemble(p, 0, op, &args[..len]).map(Some)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_structure_at(
    mode: u32,
    index: usize,
    out: *mut Instruction,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(i) = example(profile(mode)?, index)? else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(i, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_structure_select(
    mode: u32,
    form: *const Form,
    code: *mut u32,
) -> i32 {
    if form.is_null() || code.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let p = profile(mode)?;
        code.write((*form).select()?.code(p));
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_structure_memory(
    code: u32,
    base: u8,
    index: i32,
    out: *mut Operand,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let op = Op::from_code(code).ok_or(e::Error::Unsupported)?;
        let offset = match index {
            -1 => None,
            r => Some(u8::try_from(r).map_err(|_| e::Error::Operand)?),
        };
        let m = op.memory(base, offset)?;
        unsafe { out.write(e::Operand::Mem(m).into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_structure_make(
    profile: Profile,
    origin: Cursor,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        make(
            Family::Structure,
            profile,
            origin,
            code,
            14,
            args,
            count,
            out,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_structure_query(view: *const Instruction, out: *mut Info) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let op = Op::of(&i).ok_or(e::Error::Unsupported)?;
        let f = structure::info(&i).ok_or(e::Error::Operand)?;
        out.write(Info {
            form: Form {
                alignment_bits: f.alignment_bits,
                kind: f.kind as u8,
                update: f.update as u8,
                load: f.load as u8,
                fields: f.fields,
                element_bits: f.element_bits,
                registers: f.registers,
                stride: f.stride,
                reserved: [0; 3],
            },
            a32_code: op.code(arm::A32),
            t32_code: op.code(arm::THUMB),
            register_mask: f.register_mask,
            transfer_bytes: f.transfer_bytes,
            reserved: [0; 3],
        });
        Ok(0)
    })
}
