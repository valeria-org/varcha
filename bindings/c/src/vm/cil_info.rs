use super::*;
use e::cil::{self, Signature};

#[repr(C)]
pub struct MonoOperator {
    name: Span,
    pop: i32,
    push: i32,
    declared_pop: i32,
    declared_push: i32,
    width: u8,
    flow: u8,
    declared_flow: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_mono_operator(
    profile: Profile,
    sub: u8,
    out: *mut MonoOperator,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let desc = cil::mono::checked_operator(profile.try_into()?, sub)?;
        let counts = |s: Option<(u16, u16)>| {
            s.map_or((-1, -1), |(pop, push)| (i32::from(pop), i32::from(push)))
        };
        let (pop, push) = counts(desc.stack);
        let (declared_pop, declared_push) = counts(desc.declared_stack());
        out.write(MonoOperator {
            name: Span {
                data: desc.name.as_ptr(),
                len: desc.name.len(),
            },
            pop,
            push,
            declared_pop,
            declared_push,
            width: desc.width() as u8,
            flow: desc.flow as u8,
            declared_flow: desc.declared_flow() as u8,
        });
        Ok(0)
    })
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sig {
    parameters: u16,
    has_this: u8,
    explicit_this: u8,
    returns_value: u8,
}
impl TryFrom<Sig> for Signature {
    type Error = e::Error;

    fn try_from(s: Sig) -> e::Result<Self> {
        if (s.has_this | s.explicit_this | s.returns_value) > 1
            || s.explicit_this != 0 && (s.has_this == 0 || s.parameters == 0)
        {
            return Err(e::Error::Operand);
        }
        Ok(Self {
            parameters: s.parameters,
            has_this: s.has_this != 0,
            explicit_this: s.explicit_this != 0,
            returns_value: s.returns_value != 0,
        })
    }
}

#[repr(C)]
pub struct Token {
    value: u32,
    kind: u8,
}
impl From<cil::Token> for Token {
    fn from(t: cil::Token) -> Self {
        Self {
            value: t.value,
            kind: t.kind as u8,
        }
    }
}

#[repr(C)]
pub struct TokenSite {
    offset: usize,
    token: Token,
}

impl From<cil::TokenSite> for TokenSite {
    fn from(site: cil::TokenSite) -> Self {
        Self {
            offset: site.offset,
            token: site.token.into(),
        }
    }
}

// A caller can edit a decoded view or build one with no source bytes. Check
// the effective fields at origin.ip and rebuild all derived information.
// The original byte span, mnemonic and cached effects never select an opcode.
unsafe fn effective<'a>(
    view: &'a Instruction,
    scratch: &'a mut [u8; 32],
) -> e::Result<e::Instruction<'a>> {
    if view.profile.target != e::Target::Cil as u16 || view.available != 1 {
        return Err(e::Error::Profile);
    }
    let i = unsafe { view.import()? };
    if i.code == 0x45 {
        // A switch can be arbitrarily large. It has one relative table and
        // no legal prefixes. The encoder's size probe validates the complete
        // payload and every displacement before reporting capacity.
        if i.operands[1] != e::Operand::None {
            return Err(e::Error::Operand);
        }
        size(&mut |out| cil::encode(&i, i.ip, out))?;
        return Ok(i);
    }
    // At most 20 prefix bytes, two opcode bytes and an eight-byte constant.
    let n = cil::encode(&i, i.ip, scratch)?;
    let (checked, _) = cil::decode(i.profile, &scratch[..n], i.ip, e::State::default(), true)?;
    if checked.bytes.len() != n || checked.code != i.code || checked.operands != i.operands {
        return Err(e::Error::Operand);
    }
    Ok(checked)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_parse_signature(blob: Span, out: *mut Sig) -> i32 {
    if blob.invalid() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let s = Signature::parse(blob.read()?)?;
        out.write(Sig {
            parameters: s.parameters,
            has_this: u8::from(s.has_this),
            explicit_this: u8::from(s.explicit_this),
            returns_value: u8::from(s.returns_value),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_parse_local_signature(blob: Span, local_count: *mut u16) -> i32 {
    if blob.invalid() || local_count.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let sig = cil::LocalSignature::parse(blob.read()?)?;
        local_count.write(sig.count);
        Ok(0)
    })
}

#[repr(C)]
pub struct MethodDef {
    token: u32,
    rva: u32,
    impl_flags: u16,
    method_flags: u16,
    name: Name,
    signature: Span,
}

fn method_rid(token_or_rid: u32) -> e::Result<u32> {
    let table = token_or_rid >> 24;
    if table == 0 {
        Ok(token_or_rid)
    } else if table == 0x06 {
        Ok(token_or_rid & 0x00ff_ffff)
    } else {
        Err(e::Error::Invalid)
    }
}

fn token_kind_from_u8(kind: u8) -> e::Result<cil::TokenKind> {
    Ok(match kind {
        1 => cil::TokenKind::Type,
        2 => cil::TokenKind::Method,
        3 => cil::TokenKind::Field,
        4 => cil::TokenKind::String,
        5 => cil::TokenKind::Signature,
        6 => cil::TokenKind::Handle,
        7 => cil::TokenKind::LocalSignature,
        _ => return Err(e::Error::Operand),
    })
}

unsafe fn write_stack_map(
    code_len: usize,
    map: &cil::method::StackMap<'_>,
    entries: *mut Entry,
    cap: usize,
    stack: *mut Stack,
) -> e::Result<i32> {
    unsafe {
        stack.write(Stack {
            reachable: map.reachable,
            maximum: map.maximum,
        });
        if cap < map.reachable {
            return Ok(8);
        }
        let mut k = 0;
        for offset in 0..code_len as u32 {
            if let Some(height) = map.height(offset) {
                if k >= map.reachable {
                    return Err(e::Error::Context);
                }
                entries.add(k).write(Entry { offset, height });
                k += 1;
            }
        }
        if k != map.reachable {
            return Err(e::Error::Context);
        }
        Ok(0)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_pe_methods(
    pe: Span,
    out: *mut MethodDef,
    cap: usize,
    count: *mut usize,
) -> i32 {
    if pe.invalid() || invalid(out, cap) || count.is_null() {
        return 15;
    }
    guard(|| unsafe {
        count.write(0);
        let image = cil::container::PeImage::parse(pe.read()?)?;
        let meta = image.metadata();
        let n = meta.table_rows(0x06) as usize;
        count.write(n);
        if cap < n {
            return Ok(8);
        }
        for k in 0..n {
            let rid = (k + 1) as u32;
            let row = meta.method_def(rid)?;
            out.add(k).write(MethodDef {
                token: 0x0600_0000 | rid,
                rva: row.rva,
                impl_flags: row.impl_flags,
                method_flags: row.flags,
                name: row.name.into(),
                signature: Span {
                    data: row.signature.as_ptr(),
                    len: row.signature.len(),
                },
            });
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_pe_method_body(
    pe: Span,
    token_or_rid: u32,
    body_out: *mut Span,
) -> i32 {
    if pe.invalid() || body_out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let image = cil::container::PeImage::parse(pe.read()?)?;
        let rid = method_rid(token_or_rid)?;
        let Some(body) = image.method_def_body(rid)? else {
            return Err(e::Error::Unsupported);
        };
        let bytes = body.bytes();
        body_out.write(Span {
            data: bytes.as_ptr(),
            len: bytes.len(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_pe_token_name(pe: Span, token: Token, name_out: *mut Name) -> i32 {
    if pe.invalid() || name_out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let image = cil::container::PeImage::parse(pe.read()?)?;
        let t = cil::Token::new(token_kind_from_u8(token.kind)?, token.value)?;
        let Some(name) = image.metadata().token_name(t) else {
            return Err(e::Error::Unsupported);
        };
        name_out.write(name.into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_pe_analyze_method(
    profile: Profile,
    pe: Span,
    token_or_rid: u32,
    entries: *mut Entry,
    cap: usize,
    stack: *mut Stack,
) -> i32 {
    if pe.invalid() || invalid(entries, cap) || stack.is_null() {
        return 15;
    }
    guard(|| unsafe {
        stack.write(Stack::default());
        let p = profile.try_into()?;
        let image = cil::container::PeImage::parse(pe.read()?)?;
        let rid = method_rid(token_or_rid)?;
        let Some(body) = image.method_def_body(rid)? else {
            return Err(e::Error::Unsupported);
        };
        let mut tmp = buffer(body.stack_scratch()?)?;
        let Some(map) = image.analyze_method(p, rid, &mut tmp)? else {
            return Err(e::Error::Unsupported);
        };
        write_stack_map(body.code().len(), &map, entries, cap, stack)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_pe_verify_method(
    profile: Profile,
    pe: Span,
    token_or_rid: u32,
    strict: u8,
    entries: *mut Entry,
    cap: usize,
    stack: *mut Stack,
) -> i32 {
    if pe.invalid() || strict > 1 || invalid(entries, cap) || stack.is_null() {
        return 15;
    }
    guard(|| unsafe {
        stack.write(Stack::default());
        let p = profile.try_into()?;
        let image = cil::container::PeImage::parse(pe.read()?)?;
        let rid = method_rid(token_or_rid)?;
        let Some(body) = image.method_def_body(rid)? else {
            return Err(e::Error::Unsupported);
        };
        let mode = if strict == 0 {
            cil::VerifyMode::Valid
        } else {
            cil::VerifyMode::Verifiable
        };
        let mut tmp = buffer(body.verify_scratch()?)?;
        let Some(map) = image.verify_method(p, rid, mode, &mut tmp)? else {
            return Err(e::Error::Unsupported);
        };
        write_stack_map(body.code().len(), &map, entries, cap, stack)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_tokens(
    view: *const Instruction,
    out: *mut Token,
    cap: usize,
    count: *mut usize,
) -> i32 {
    if view.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
        || invalid(out, cap)
        || count.is_null()
    {
        return 15;
    }
    guard(|| unsafe {
        count.write(0);
        let mut scratch = [0; 32];
        let i = effective(&*view, &mut scratch)?;
        let n = cil::tokens(&i)?.count();
        count.write(n);
        if cap < n {
            return Ok(8);
        }
        for (k, t) in cil::tokens(&i)?.enumerate() {
            out.add(k).write(t.into());
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_token_sites(
    view: *const Instruction,
    out: *mut TokenSite,
    cap: usize,
    count: *mut usize,
) -> i32 {
    if view.is_null()
        || unsafe { (*view).size as usize } != size_of::<Instruction>()
        || invalid(out, cap)
        || count.is_null()
    {
        return 15;
    }
    guard(|| unsafe {
        count.write(0);
        let mut scratch = [0; 32];
        let i = effective(&*view, &mut scratch)?;
        let n = cil::token_sites(&i)?.count();
        count.write(n);
        if cap < n {
            return Ok(8);
        }
        for (k, t) in cil::token_sites(&i)?.enumerate() {
            out.add(k).write(t.into());
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_method_token_sites(
    profile: Profile,
    source: Span,
    out: *mut TokenSite,
    cap: usize,
    count: *mut usize,
) -> i32 {
    if source.invalid() || invalid(out, cap) || count.is_null() {
        return 15;
    }
    guard(|| unsafe {
        count.write(0);
        let p = profile.try_into()?;
        let body = cil::method::MethodBody::parse(source.read()?)?;
        let n = body.visit_token_sites(p, |_| Ok(()))?;
        count.write(n);
        if cap < n {
            return Ok(8);
        }
        let mut pos = 0;
        body.visit_token_sites(p, |site| {
            if pos >= n {
                return Err(e::Error::Context);
            }
            out.add(pos).write(site.into());
            pos += 1;
            Ok(())
        })?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_method_replace_tokens(
    profile: Profile,
    source: Span,
    values: *const u32,
    count: usize,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if source.invalid() || invalid(values, count) || invalid(out, cap) || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let p = profile.try_into()?;
        let body = cil::method::MethodBody::parse(source.read()?)?;
        let mut scratch = buffer(body.code().len().div_ceil(8))?;
        let values = input(values, count)?;
        let n = size(&mut |buf| body.replace_tokens(p, values, &mut scratch, buf))?;
        needed.write(n);
        if n > cap {
            return Ok(8);
        }
        body.replace_tokens(p, values, &mut scratch, output(out, n)?)?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_effects(
    view: *const Instruction,
    callee: *const Sig,
    owner: *const Sig,
    height: i32,
    out: *mut Effects,
) -> i32 {
    if view.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
        || out.is_null()
        || !(-1..=65535).contains(&height)
    {
        return 15;
    }
    guard(|| unsafe {
        let mut scratch = [0; 32];
        let i = effective(&*view, &mut scratch)?;
        let target = callee
            .as_ref()
            .copied()
            .map(Signature::try_from)
            .transpose()?;
        let parent = owner
            .as_ref()
            .copied()
            .map(Signature::try_from)
            .transpose()?;
        let effects = cil::effects_with(&i, parent, u16::try_from(height).ok(), |_| Ok(target))?;
        out.write(effects.into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_method_tokens(
    profile: Profile,
    source: Span,
    out: *mut Token,
    cap: usize,
    count: *mut usize,
) -> i32 {
    if source.invalid() || invalid(out, cap) || count.is_null() {
        return 15;
    }
    guard(|| unsafe {
        count.write(0);
        let p = profile.try_into()?;
        let body = cil::method::MethodBody::parse(source.read()?)?;
        let n = body.visit_tokens(p, |_| Ok(()))?;
        count.write(n);
        if cap < n {
            return Ok(8);
        }
        let mut pos = 0;
        body.visit_tokens(p, |t| {
            if pos >= n {
                return Err(e::Error::Context);
            }
            out.add(pos).write(t.into());
            pos += 1;
            Ok(())
        })?;
        Ok(0)
    })
}

#[repr(C)]
pub struct Resolution {
    token: u32,
    signature: Sig,
}
#[repr(C)]
pub struct Entry {
    offset: u32,
    height: u16,
}
#[derive(Default)]
#[repr(C)]
pub struct Stack {
    reachable: usize,
    maximum: u16,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_analyze_stack(
    profile: Profile,
    source: Span,
    owner: *const Sig,
    resolutions: *const Resolution,
    count: usize,
    entries: *mut Entry,
    cap: usize,
    stack: *mut Stack,
) -> i32 {
    unsafe {
        va_cil_analyze_stack_locals(
            profile,
            source,
            owner,
            -1,
            resolutions,
            count,
            entries,
            cap,
            stack,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_analyze_stack_locals(
    profile: Profile,
    source: Span,
    owner: *const Sig,
    local_count: i32,
    resolutions: *const Resolution,
    count: usize,
    entries: *mut Entry,
    cap: usize,
    stack: *mut Stack,
) -> i32 {
    if source.invalid()
        || owner.is_null()
        || !(-1..=65535).contains(&local_count)
        || invalid(resolutions, count)
        || invalid(entries, cap)
        || stack.is_null()
    {
        return 15;
    }
    guard(|| unsafe {
        stack.write(Stack::default());
        let p = profile.try_into()?;
        let owner = Signature::try_from(*owner)?;
        let locals = u16::try_from(local_count).ok();
        let table = input(resolutions, count)?;
        if table.windows(2).any(|p| p[0].token >= p[1].token) {
            return Ok(15);
        }
        for row in table {
            Signature::try_from(row.signature)?;
        }
        let body = cil::method::MethodBody::parse(source.read()?)?;
        let mut tmp = buffer(body.stack_scratch()?)?;
        let map = body.analyze_stack_with_locals(
            p,
            owner,
            locals,
            |t| {
                table
                    .binary_search_by_key(&t.value, |r| r.token)
                    .ok()
                    .map(|k| Signature::try_from(table[k].signature))
                    .transpose()
            },
            &mut tmp,
        )?;
        write_stack_map(body.code().len(), &map, entries, cap, stack)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(raw: &'static [u8]) -> Instruction {
        let (i, _) = cil::decode(cil::DEFAULT, raw, 0, e::State::default(), true).unwrap();
        Instruction::export(i, Cursor::default()).unwrap()
    }

    fn built(code: u32, op: e::Operand<'static>) -> Instruction {
        let mut i =
            Instruction::export(cil::instruction(code, op).unwrap(), Cursor::default()).unwrap();
        i.flow = 0;
        i.mnemonic = [0; 48];
        i.effects = Effects::default();
        i
    }

    // Both queries must reject bad fields before publishing any result,
    // even when a valid old byte stream is still available.
    fn rejects(view: &Instruction, expected: i32) {
        let mut token = Token {
            value: 42,
            kind: 42,
        };
        let mut n = 99;
        let mut effects = Effects {
            pop: 42,
            ..Effects::default()
        };
        unsafe {
            assert_eq!(va_cil_tokens(view, &mut token, 1, &mut n), expected);
            assert_eq!(
                va_cil_effects(view, ptr::null(), ptr::null(), -1, &mut effects),
                expected
            );
        }
        assert_eq!((n, token.value, token.kind, effects.pop), (0, 42, 42, 42));
    }

    #[test]
    fn current_opcode_tokens_and_effects_override_pristine_bytes() {
        let mut view = decoded(&[0x28, 1, 0, 0, 6]);
        let sig = Sig {
            parameters: 2,
            has_this: 1,
            explicit_this: 0,
            returns_value: 0,
        };
        let mut effects = Effects::default();
        let mut n = 0;
        let mut token = Token { value: 0, kind: 0 };
        view.operands[0].value = 0x0a00_0002;
        unsafe {
            assert_eq!(va_cil_tokens(&view, &mut token, 1, &mut n), 0);
            assert_eq!((n, token.value, token.kind), (1, 0x0a00_0002, 2));
            assert_eq!(
                va_cil_effects(&view, &sig, ptr::null(), -1, &mut effects),
                0
            );
            assert_eq!((effects.pop, effects.push), (3, 0));
            // Same operand, now newobj. Cached mnemonic, flow and effects
            // still belong to the original call.
            view.code = 0x73;
            assert_eq!(
                va_cil_effects(&view, &sig, ptr::null(), -1, &mut effects),
                0
            );
            assert_eq!((effects.pop, effects.push), (2, 1));
            view.code = 0x72;
            view.operands[0].value = 0x7000_0004;
            assert_eq!(va_cil_tokens(&view, &mut token, 1, &mut n), 0);
            assert_eq!((n, token.value, token.kind), (1, 0x7000_0004, 4));
        }
    }

    #[test]
    fn constructed_grouped_instruction_and_capacity() {
        let mut view = built(0x6f, e::Operand::Index(0x0600_0005));
        assert!(view.bytes.is_null());
        view.operands[1] = e::Operand::Bytes(&[0xfe, 0x16, 3, 0, 0, 2]).into();
        let mut tokens = [
            Token {
                value: 42,
                kind: 42,
            },
            Token { value: 0, kind: 0 },
        ];
        let mut n = 0;
        let mut effects = Effects::default();
        unsafe {
            assert_eq!(va_cil_tokens(&view, tokens.as_mut_ptr(), 1, &mut n), 8);
            assert_eq!((n, tokens[0].value), (2, 42));
            assert_eq!(va_cil_tokens(&view, tokens.as_mut_ptr(), 2, &mut n), 0);
            assert_eq!((tokens[0].value, tokens[0].kind), (0x0200_0003, 1));
            assert_eq!((tokens[1].value, tokens[1].kind), (0x0600_0005, 2));
            assert_eq!(
                va_cil_effects(&view, ptr::null(), ptr::null(), -1, &mut effects),
                0
            );
            assert_eq!((effects.pop, effects.push), (-1, -1));
        }
        view.operands[1] = e::Operand::Bytes(&[0xfe, 0x16, 3, 0, 0, 6]).into();
        rejects(&view, 3);
        view.operands[1] = e::Operand::Bytes(&[0xfe, 0x16]).into();
        rejects(&view, 2);
    }

    #[test]
    fn malformed_fields_do_not_fall_back_to_original_values() {
        let mut view = decoded(&[0x28, 1, 0, 0, 6]);
        view.available = 0;
        rejects(&view, 5);
        view.available = 1;
        view.modifiers = 1;
        rejects(&view, 3);
        view.modifiers = 0;
        view.operands[0].value = 0x0400_0001;
        rejects(&view, 3);
        view.operands[0].value = u64::MAX;
        rejects(&view, 6);
        view.operands[0] = e::Operand::Imm(0x0600_0001).into();
        rejects(&view, 6);
        view.operands[0] = e::Operand::Index(0x0600_0001).into();
        view.operands[4] = e::Operand::Imm(1).into();
        rejects(&view, 6);
        let mut branch = decoded(&[0xde, 0]);
        branch.operands[0].value = 1000;
        rejects(&branch, 7);
        branch.origin.ip = 998;
        let mut effects = Effects::default();
        unsafe {
            assert_eq!(
                va_cil_effects(&branch, ptr::null(), ptr::null(), 3, &mut effects),
                0
            );
        }
        assert_eq!((effects.pop, effects.push), (3, 0));
    }

    #[test]
    fn switch_tables_do_not_have_a_fixed_instruction_size_limit() {
        let mut view = built(0x45, e::Operand::Bytes(&[0; 256]));
        let mut n = 99;
        let mut effects = Effects::default();
        unsafe {
            assert_eq!(va_cil_tokens(&view, ptr::null_mut(), 0, &mut n), 0);
            assert_eq!(n, 0);
            assert_eq!(
                va_cil_effects(&view, ptr::null(), ptr::null(), -1, &mut effects),
                0
            );
        }
        assert_eq!((effects.pop, effects.push), (1, 0));
        view.operands[0].len -= 1;
        rejects(&view, 6);
        view.operands[0].data = ptr::null();
        rejects(&view, 3);
    }
}
