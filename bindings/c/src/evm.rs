use super::*;
use e::evm;

#[repr(C)]
pub struct Op {
    name: Name,
    introduced: u32,
    available: u8,
    depth: u8,
    pop: u8,
    push: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_opcode(profile: Profile, opcode: u8, out: *mut Op) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let version = evm::fork(profile.try_into()?)?;
        let op = evm::opcode(opcode, version).ok_or(e::Error::Unsupported)?;
        out.write(Op {
            name: op.name.into(),
            introduced: op.introduced as u32,
            available: u8::from(version >= op.introduced),
            depth: op.depth,
            pop: op.pop,
            push: op.push,
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_make(
    profile: Profile,
    kind: u32,
    value: u64,
    width: u8,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || kind > 4
        || (kind < 3 && width != 0)
    {
        return 15;
    }
    guard(|| unsafe {
        let fork = evm::fork(profile.try_into()?)?;
        let byte = || u8::try_from(value).map_err(|_| e::Error::Range);
        let i = match kind {
            0 => evm::simple(fork, byte()?)?,
            1 => evm::dup(fork, byte()?)?,
            2 => evm::swap(fork, byte()?)?,
            4 => evm::jump_address(fork, value, width)?,
            _ if width == 0 => evm::push_address(fork, value),
            _ => evm::push_target(fork, width, value)?,
        };
        out.write(Instruction::export(i, Cursor::default())?);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_dependency(view: *const Instruction, out: *mut u8) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let dep = evm::dependency(&(*view).import()?)?;
        out.write(dep.map_or(0, |d| d as u8));
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_declare_jump(
    view: *const Instruction,
    automatic: u8,
    out: *mut Instruction,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || automatic > 1
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let declared = evm::declare_jump(&(*view).import()?, automatic != 0)?;
        let staged = Instruction::export(declared, (*view).origin)?;
        out.write(staged);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_push(
    profile: Profile,
    data: *const u8,
    len: usize,
    minimal: u8,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (len != 0 && data.is_null())
        || minimal > 1
    {
        return 15;
    }
    guard(|| unsafe {
        let fork = evm::fork(profile.try_into()?)?;
        if len > 32 {
            return Err(e::Error::Range);
        }
        let payload = input(data, len)?;
        let i = if minimal == 1 {
            evm::push_minimal(fork, payload)?
        } else {
            evm::push(fork, payload)?
        };
        out.write(Instruction::export(i, Cursor::default())?);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_value(view: *const Instruction, out: *mut u8) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let value = evm::push_value(&(*view).import()?)?;
        ptr::copy_nonoverlapping(value.as_ptr(), out, value.len());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_is_jumpdest(
    data: *const u8,
    len: usize,
    offset: usize,
    out: *mut u8,
) -> i32 {
    if out.is_null() || len != 0 && data.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write(u8::from(evm::is_jumpdest(input(data, len)?, offset)));
        Ok(0)
    })
}
#[repr(C)]
pub struct StaticJump {
    push_offset: usize,
    jump_offset: usize,
    target: usize,
    raw_target: [u8; 32],
    kind: u8,
    has_target: u8,
    status: u8,
    pad: u8,
}

#[repr(C)]
pub struct StackAnalysis {
    block_count: usize,
    may_underflow: u8,
    may_overflow: u8,
    has_dynamic_jump: u8,
    evm_analysis_pad: u8,
}

#[repr(C)]
pub struct BlockStackState {
    block_start: usize,
    reachable: u8,
    entry_min: u16,
    entry_max: u16,
    underflow: u8,
    overflow: u8,
    joined: u8,
    evm_state_pad: u8,
}

#[repr(C)]
pub struct EofType {
    eof_inputs: u8,
    eof_outputs: u8,
    max_stack_height: u16,
}

#[repr(C)]
pub struct EofInfo {
    eof_types: usize,
    eof_codes: usize,
    eof_containers: usize,
    eof_data_offset: usize,
    eof_data_len: usize,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_select(
    profile: Profile,
    mnemonic: Name,
    ip: u64,
    operands: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (mnemonic.len != 0 && mnemonic.data.is_null())
        || (count != 0 && operands.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        if count > 5 {
            return Err(e::Error::Operand);
        }
        let name = std::str::from_utf8(input(mnemonic.data, mnemonic.len)?)
            .map_err(|_| e::Error::Operand)?;
        let mut args = [e::Operand::None; 5];
        for (slot, op) in args.iter_mut().zip(input(operands, count)?) {
            *slot = op.import()?;
        }
        let i = evm::select(profile.try_into()?, ip, name, &args[..count])?;
        out.write(Instruction::export(
            i,
            Cursor {
                ip,
                ..Cursor::default()
            },
        )?);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_build_jumpdests(
    data: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if needed.is_null() || (len != 0 && data.is_null()) || (cap != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let code = input(data, len)?;
        let req = evm::analyze::bitmap_len(code.len());
        needed.write(req);
        if cap < req {
            return Ok(8);
        }
        let dst = output(out, req)?;
        evm::analyze::build_jumpdests(code, dst)?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_validate_jumps(
    profile: Profile,
    data: *const u8,
    len: usize,
    out: *mut StaticJump,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if needed.is_null() || (len != 0 && data.is_null()) || (cap != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let p = profile.try_into()?;
        let code = input(data, len)?;
        let mut bits = vm::buffer(evm::analyze::bitmap_len(code.len()))?;
        let map = evm::analyze::build_jumpdests(code, &mut bits)?;
        let mut jumps = Vec::new();
        let n = loop {
            match evm::analyze::validate_jumps(p, code, &map, &mut jumps) {
                Ok(n) => break n,
                Err(e::Error::Scratch(req)) if req > jumps.len() => {
                    jumps.resize(
                        req,
                        evm::analyze::StaticJump {
                            push_offset: 0,
                            jump_offset: 0,
                            kind: evm::analyze::JumpKind::Jump,
                            raw_target: [0; 32],
                            target: None,
                            status: evm::analyze::JumpStatus::Valid,
                        },
                    );
                }
                Err(err) => return Err(err),
            }
        };
        needed.write(n);
        if cap < n {
            return Ok(8);
        }
        for (idx, j) in jumps[..n].iter().enumerate() {
            out.add(idx).write(StaticJump {
                push_offset: j.push_offset,
                jump_offset: j.jump_offset,
                target: j.target.unwrap_or(0),
                raw_target: j.raw_target,
                kind: match j.kind {
                    evm::analyze::JumpKind::Jump => 0,
                    evm::analyze::JumpKind::Jumpi => 1,
                },
                has_target: u8::from(j.target.is_some()),
                status: match j.status {
                    evm::analyze::JumpStatus::Valid => 0,
                    evm::analyze::JumpStatus::InvalidDest => 1,
                    evm::analyze::JumpStatus::OutOfRange => 2,
                },
                pad: 0,
            });
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_analyze_stack(
    profile: Profile,
    data: *const u8,
    len: usize,
    summary: *mut StackAnalysis,
    states: *mut BlockStackState,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if summary.is_null()
        || needed.is_null()
        || (len != 0 && data.is_null())
        || (cap != 0 && states.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let p = profile.try_into()?;
        let code = input(data, len)?;
        let mut bits = vm::buffer(evm::analyze::bitmap_len(code.len()))?;
        let map = evm::analyze::build_jumpdests(code, &mut bits)?;
        let mut blocks = Vec::new();
        let n = loop {
            match evm::analyze::build_blocks(p, code, &map, &mut blocks) {
                Ok(n) => break n,
                Err(e::Error::Scratch(req)) if req > blocks.len() => {
                    blocks.resize(
                        req,
                        evm::analyze::BasicBlock {
                            start: 0,
                            end: 0,
                            inst_count: 0,
                            min_stack: 0,
                            max_growth: 0,
                            delta: 0,
                            end_flow: e::Flow::Next,
                            fallthrough: None,
                            static_target: None,
                            dynamic_jump: false,
                        },
                    );
                }
                Err(err) => return Err(err),
            }
        };
        let mut st = vec![
            evm::analyze::BlockStackState {
                start: 0,
                reachable: false,
                entry_min: u16::MAX,
                entry_max: 0,
                underflow: false,
                overflow: false,
                joined: false,
            };
            n
        ];
        let res = evm::analyze::analyze_stack(p, code, &map, &mut blocks[..n], &mut st)?;
        needed.write(res.block_count);
        summary.write(StackAnalysis {
            block_count: res.block_count,
            may_underflow: u8::from(res.may_underflow),
            may_overflow: u8::from(res.may_overflow),
            has_dynamic_jump: u8::from(res.has_dynamic_jump),
            evm_analysis_pad: 0,
        });
        if cap < res.block_count {
            return Ok(8);
        }
        for (idx, s) in st[..res.block_count].iter().enumerate() {
            states.add(idx).write(BlockStackState {
                block_start: s.start,
                reachable: u8::from(s.reachable),
                entry_min: s.entry_min,
                entry_max: s.entry_max,
                underflow: u8::from(s.underflow),
                overflow: u8::from(s.overflow),
                joined: u8::from(s.joined),
                evm_state_pad: 0,
            });
        }
        Ok(0)
    })
}

fn eof_error_code(err: evm::eof::EofError) -> (u32, usize) {
    use evm::eof::EofError::*;
    match err {
        Truncated => (1, 0),
        TrailingBytes => (2, 0),
        BadMagic => (3, 0),
        BadVersion(v) => (4, usize::from(v)),
        BadSectionOrder => (5, 0),
        BadTypesSize => (6, 0),
        BadCodeCount => (7, 0),
        ZeroCodeSize => (8, 0),
        BadContainerCount => (9, 0),
        ZeroContainerSize => (10, 0),
        BadTypeEntry(i) => (11, i),
        BadFirstSectionType => (12, 0),
        ScratchTooSmall(n) => (13, n),
        InvalidOpcode(b) => (14, usize::from(b)),
        TruncatedImmediate(pc) => (15, pc),
        MissingTerminator(s) => (16, s),
        BadRelativeJump(pc) => (17, pc),
        BadCallfTarget(pc) => (18, pc),
        BadJumpfTarget(pc) => (19, pc),
        InvalidReturn(pc) => (20, pc),
        StackUnderflow(pc) => (21, pc),
        StackOverflow(pc) => (22, pc),
        StackHeightMismatch(pc) => (23, pc),
        MaxStackHeightMismatch(s) => (24, s),
        UnreachableCode(pc) => (25, pc),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_parse_eof(
    source: vm::Span,
    info: *mut EofInfo,
    types: *mut EofType,
    type_cap: usize,
    code_spans: *mut vm::Span,
    code_cap: usize,
    container_spans: *mut vm::Span,
    container_cap: usize,
    data_span: *mut vm::Span,
) -> i32 {
    if info.is_null()
        || (source.len != 0 && source.data.is_null())
        || (type_cap != 0 && types.is_null())
        || (code_cap != 0 && code_spans.is_null())
        || (container_cap != 0 && container_spans.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let bytes = input(source.data, source.len)?;
        let container = evm::eof::parse_eof(bytes).map_err(e::Error::from)?;
        let data = container.data_section();
        let data_offset = data.as_ptr().addr() - bytes.as_ptr().addr();
        let cc = container.code_count();
        let sc = container.container_count();
        info.write(EofInfo {
            eof_types: cc,
            eof_codes: cc,
            eof_containers: sc,
            eof_data_offset: data_offset,
            eof_data_len: data.len(),
        });
        if !data_span.is_null() {
            data_span.write(vm::Span {
                data: if data.is_empty() {
                    ptr::null()
                } else {
                    data.as_ptr()
                },
                len: data.len(),
            });
        }
        if type_cap < cc || code_cap < cc || container_cap < sc {
            return Ok(8);
        }
        for idx in 0..cc {
            let ty = container.type_entry(idx).ok_or(e::Error::Context)?;
            types.add(idx).write(EofType {
                eof_inputs: ty.inputs,
                eof_outputs: ty.outputs,
                max_stack_height: ty.max_stack_height,
            });
            let sec = container.code_section(idx).ok_or(e::Error::Context)?;
            code_spans.add(idx).write(vm::Span {
                data: sec.as_ptr(),
                len: sec.len(),
            });
        }
        for idx in 0..sc {
            let sub = container.container_section(idx).ok_or(e::Error::Context)?;
            container_spans.add(idx).write(vm::Span {
                data: sub.as_ptr(),
                len: sub.len(),
            });
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_validate_eof(
    source: vm::Span,
    error_code: *mut u32,
    error_detail: *mut usize,
) -> i32 {
    if source.len != 0 && source.data.is_null() {
        return 15;
    }
    guard(|| unsafe {
        if !error_code.is_null() {
            error_code.write(0);
        }
        if !error_detail.is_null() {
            error_detail.write(0);
        }
        let bytes = input(source.data, source.len)?;
        let container = match evm::eof::parse_eof(bytes) {
            Ok(c) => c,
            Err(err) => {
                let (code, detail) = eof_error_code(err);
                if !error_code.is_null() {
                    error_code.write(code);
                }
                if !error_detail.is_null() {
                    error_detail.write(detail);
                }
                return Err(err.into());
            }
        };
        let mut scratch = vec![0u16; evm::eof::scratch_len(&container)];
        if let Err(err) = evm::eof::validate_eof(&container, &mut scratch) {
            let (code, detail) = eof_error_code(err);
            if !error_code.is_null() {
                error_code.write(code);
            }
            if !error_detail.is_null() {
                error_detail.write(detail);
            }
            return Err(err.into());
        }
        Ok(0)
    })
}
