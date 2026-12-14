use super::*;
use e::x86::{
    BsrAccess, EvexOptions, Register, Rounding, VectorForm, bfly_control, bsr_access, evex_options,
};

#[derive(Default)]
#[repr(C)]
pub struct Options {
    mask: u8,
    zeroing: u8,
    broadcast: u8,
    rounding: u8,
}

impl From<EvexOptions> for Options {
    fn from(opt: EvexOptions) -> Self {
        Self {
            mask: opt.mask,
            zeroing: opt.zeroing.into(),
            broadcast: opt.broadcast.into(),
            rounding: opt.rounding.map_or(0, |r| r as u8),
        }
    }
}

impl TryFrom<Options> for EvexOptions {
    type Error = e::Error;
    fn try_from(v: Options) -> Result<Self, Self::Error> {
        if v.zeroing > 1 || v.broadcast > 1 {
            return Err(e::Error::Operand);
        }
        let rounding = match v.rounding {
            0 => None,
            1 => Some(Rounding::Nearest),
            2 => Some(Rounding::Down),
            3 => Some(Rounding::Up),
            4 => Some(Rounding::TowardZero),
            5 => Some(Rounding::Sae),
            _ => return Err(e::Error::Operand),
        };
        let opts = EvexOptions {
            mask: v.mask,
            zeroing: v.zeroing != 0,
            broadcast: v.broadcast != 0,
            rounding,
        };
        opts.modifiers()?;
        Ok(opts)
    }
}

#[repr(C)]
pub struct Candidate {
    name: Name,
    code: u32,
    bits: u16,
    prefix: u8,
    reserved: u8,
}

#[repr(C)]
pub struct Selection {
    address: u64,
    evex: Options,
    bits: u16,
    prefix: u8,
    reserved: u8,
}

impl From<e::x86::VectorCandidate> for Candidate {
    fn from(c: e::x86::VectorCandidate) -> Self {
        Self {
            name: c.mnemonic().into(),
            code: c.code(),
            bits: c.bits(),
            prefix: c.prefix() as u8,
            reserved: 0,
        }
    }
}

// Both public lookup APIs share immutable, profile-independent form IDs.
// Initialize in static storage so the catalog never crosses the FFI stack.
fn vector_mnemonic(text: &str) -> e::Result<e::x86::VectorMnemonic> {
    use e::x86::{VectorIndexStorage, VectorMnemonic};
    use std::sync::RwLock;

    static INDEX: RwLock<VectorIndexStorage> = RwLock::new(VectorIndexStorage::empty());
    if let Ok(table) = INDEX.read()
        && let Some(index) = table.get()
    {
        return index.named(text);
    }
    if let Ok(mut table) = INDEX.write()
        && let Ok(index) = table.get_or_build()
    {
        return index.named(text);
    }
    // Preserve all candidates after lock poisoning or future catalog growth.
    VectorMnemonic::named(text)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_vector_lookup(
    name: Name,
    out: *mut Candidate,
    capacity: usize,
    needed: *mut usize,
    immediate: *mut u16,
) -> i32 {
    if name.data.is_null()
        || needed.is_null()
        || immediate.is_null()
        || (capacity != 0 && out.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let text =
            std::str::from_utf8(input(name.data, name.len)?).map_err(|_| e::Error::Operand)?;
        let op = vector_mnemonic(text)?;
        let count = op.candidates().len();
        needed.write(count);
        immediate.write(op.implicit_immediate().map_or(256, u16::from));
        if capacity < count {
            return Err(e::Error::Capacity(count));
        }
        for (index, c) in op.candidates().enumerate() {
            out.add(index).write(c.into());
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_vector_candidates(
    out: *mut Candidate,
    capacity: usize,
    needed: *mut usize,
) -> i32 {
    if needed.is_null() || (capacity != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let n = e::x86::VectorCandidate::all().count();
        needed.write(n);
        if capacity < n {
            return Err(e::Error::Capacity(n));
        }
        for (index, c) in e::x86::VectorCandidate::all().enumerate() {
            out.add(index).write(c.into());
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_vector_options_query(
    view: *const Instruction,
    out: *mut Selection,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let o = e::x86::VectorOptions::of(&i).ok_or(e::Error::Unsupported)?;
        out.write(Selection {
            address: o.address,
            evex: o.evex.into(),
            bits: o.bits,
            prefix: o.prefix as u8,
            reserved: 0,
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_select_vector(
    profile: Profile,
    name: Name,
    args: *const Operand,
    count: usize,
    options: Selection,
    out: *mut Instruction,
) -> i32 {
    use e::x86::{VectorOptions, VectorPrefix};
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (count != 0 && args.is_null())
        || name.data.is_null()
    {
        return 15;
    }
    guard(|| unsafe {
        let mut operands = [e::Operand::None; 5];
        if count > operands.len() || options.reserved != 0 {
            return Err(e::Error::Operand);
        }
        let prefix = match options.prefix {
            0 => VectorPrefix::Auto,
            1 => VectorPrefix::Legacy,
            2 => VectorPrefix::Vex,
            3 => VectorPrefix::Evex,
            4 => VectorPrefix::Xop,
            _ => return Err(e::Error::Operand),
        };
        let request = VectorOptions {
            prefix,
            bits: options.bits,
            evex: options.evex.try_into()?,
            address: options.address,
        };
        for (slot, arg) in operands.iter_mut().zip(input(args, count)?) {
            if !matches!(arg.kind, 1..=3 | 5) || arg.kind == 5 && arg.has_target > 1 {
                return Err(e::Error::Operand);
            }
            *slot = arg.import()?;
        }
        let text =
            std::str::from_utf8(input(name.data, name.len)?).map_err(|_| e::Error::Operand)?;
        let op = vector_mnemonic(text)?;
        let i = e::x86::select_vector(profile.try_into()?, op, &operands[..count], request)?;
        out.write(Instruction::export(i, Cursor::default())?);
        Ok(0)
    })
}

#[repr(C)]
pub struct Info {
    name: Name,
    code: u32,
    bits: u16,
    avx10_version: u8,
    opcode_map: u8,
    opcode: u8,
    pp: u8,
    w: u8,
    options: Options,
    bsr_access: u8,
    group_a: u8,
    group_b: u8,
    butterfly: u8,
    twiddle_select: u8,
    pair_select: u8,
    gentleman_sande: u8,
    reserved_control: u8,
    scale_format: u8,
    reserved_scale: u8,
    source_pair: [u16; 2],
    mxcsr_read: u16,
    mxcsr_written: u16,
}

impl From<VectorForm> for Info {
    fn from(f: VectorForm) -> Self {
        Self {
            name: f.mnemonic().into(),
            code: f.code(),
            bits: f.bits(),
            avx10_version: f.avx10_version().unwrap_or_default(),
            opcode_map: f.opcode_map(),
            opcode: f.opcode(),
            pp: f.pp(),
            w: f.w().into(),
            options: Options::default(),
            bsr_access: 0,
            group_a: 0,
            group_b: 0,
            butterfly: 0,
            twiddle_select: 0,
            pair_select: 0,
            gentleman_sande: 0,
            reserved_control: 0,
            scale_format: 0,
            reserved_scale: 0,
            source_pair: [0; 2],
            mxcsr_read: 0,
            mxcsr_written: 0,
        }
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_vector_at(index: usize, out: *mut Info) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(f) = VectorForm::all().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Info::from(f)) };
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_vector_query(view: *const Instruction, out: *mut Info) -> i32 {
    if out.is_null()
        || view.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| {
        let i = unsafe { (*view).original()? };
        let mut info = Info::from(VectorForm::of(&i).ok_or(e::Error::Unsupported)?);
        if let Some(opt) = evex_options(&i) {
            info.options = opt.into();
        }
        use BsrAccess::*;
        info.bsr_access = match bsr_access(&i) {
            None => 0,
            Some(Initialize) => 1,
            Some(WriteFull) => 2,
            Some(WriteHigh) => 3,
            Some(WriteLow) => 4,
            Some(ReadHigh) => 5,
            Some(ReadLow) => 6,
            Some(ReadGroups { a, b }) => {
                info.group_a = a;
                info.group_b = b;
                7
            }
        };
        if let Some(scale) = e::x86::ace_scale(&i) {
            info.scale_format = match scale.format {
                e::x86::AceScaleFormat::E8M0 => 1,
                e::x86::AceScaleFormat::E5M3 => 2,
            };
            info.reserved_scale = scale.reserved;
        }
        if let Some(pair) = e::x86::ace_source_pair(&i) {
            info.source_pair = pair.map(Register::id);
        }
        if let Some(mxcsr) = e::x86::ace_mxcsr(&i) {
            info.mxcsr_read = mxcsr.read;
            info.mxcsr_written = mxcsr.written;
        }
        if let Some(k) = bfly_control(&i) {
            info.butterfly = 1;
            info.twiddle_select = k.twiddle_select;
            info.pair_select = k.pair_select;
            info.gentleman_sande = k.gentleman_sande.into();
            info.reserved_control = k.reserved;
        }
        unsafe { out.write(info) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_vector_make(
    profile: Profile,
    code: u32,
    args: *const Operand,
    count: usize,
    options: Options,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (count != 0 && args.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let f = VectorForm::from_code(code).ok_or(e::Error::Operand)?;
        let mut operands = [e::Operand::None; 4];
        if count > operands.len() {
            return Err(e::Error::Operand);
        }
        for (slot, arg) in operands.iter_mut().zip(input(args, count)?) {
            if !matches!(arg.kind, 1..=3 | 5) || arg.kind == 5 && arg.has_target > 1 {
                return Err(e::Error::Operand);
            }
            *slot = arg.import()?;
        }
        let i = f.build(profile.try_into()?, &operands[..count], options.try_into()?)?;
        out.write(Instruction::export(i, Cursor::default())?);
        Ok(0)
    })
}

fn register(r: e::Result<Register>, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        unsafe { out.write(r?.operand().into()) };
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_xmm(index: u8, out: *mut Operand) -> i32 {
    register(Register::xmm(index), out)
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_ymm(index: u8, out: *mut Operand) -> i32 {
    register(Register::ymm(index), out)
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_bsr0(out: *mut Operand) -> i32 {
    register(Ok(Register::BSR0), out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Barrier, thread};

    #[test]
    fn concurrent_vector_lookup() {
        let start = Barrier::new(8);
        thread::scope(|scope| {
            for id in 0..8 {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    for i in 0..64 {
                        match (id + i) % 4 {
                            0 => {
                                assert_eq!(vector_mnemonic("VaDdPs").unwrap().candidates().len(), 5)
                            }
                            1 => assert_eq!(
                                vector_mnemonic("vcmpeq_osps").unwrap().implicit_immediate(),
                                Some(16)
                            ),
                            2 => assert!(
                                vector_mnemonic("vcvtpd2psy")
                                    .unwrap()
                                    .candidates()
                                    .all(|c| c.bits() == 256)
                            ),
                            _ => assert_eq!(vector_mnemonic("vaddpsx"), Err(e::Error::Unsupported)),
                        }
                    }
                });
            }
        });
    }
}
