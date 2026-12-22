//! Zero-heap ECMA-335 Partition III verification-type analyzer.
use super::{Handler, Header, MethodBody, StackMap};
use crate::signature::{MethodSigCursor, TypeSig, local_type};
use crate::{Token, metadata, mono};
use varcha_core::{Error, Flow, Instruction, Operand, Profile, Result, State};

const END: u32 = u32::MAX;
const TYPE_BYTES: usize = 4;

/// Verification strictness for [`crate::container::Metadata::verify_method_body`]
/// and [`crate::container::PeImage::verify_method`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyMode {
    /// CLI execution-engine evaluation-stack validity (ECMA-335 I.12.3.2.1 & III.1.5):
    /// allows `[SkipLocalsInit]`, unsafe pointer operations (`localloc`, `cpblk`,
    /// `initblk`, `calli`, `jmp`), and pointer/`native int`/`byref` conversions while
    /// rejecting genuine type corruptions.
    Valid,
    /// Strict ECMA-335 Partition III.1.8 type safety on top of [`Self::Valid`]:
    /// requires `init_locals == true` whenever declared locals > 0, forbids
    /// unverifiable opcodes (`localloc`, `cpblk`, `initblk`, `calli`, `jmp`,
    /// `mkrefany`), forbids `Ptr`/`NativeInt` <-> `ByRef` reinterpretation and
    /// pointer arithmetic, forbids indirect accesses through `Ptr`/`NativeInt`,
    /// and forbids treating unresolved external `TypeRef` value types as integers.
    Verifiable,
}

const TAG_INT32: u8 = 0;
const TAG_INT64: u8 = 1;
const TAG_NATIVE_INT: u8 = 2;
const TAG_PTR: u8 = 3;
const TAG_FLOAT: u8 = 4;
const TAG_BY_REF: u8 = 5;
const TAG_OBJ_REF: u8 = 6;
const TAG_NULL: u8 = 7;
const TAG_TYPED_BY_REF: u8 = 8;
const TAG_VALUE_TYPE_DEF: u8 = 9;
const TAG_EXTERNAL_VALUE: u8 = 10;
const TAG_CONSTRUCTED_REF: u8 = 11;
const TAG_TYPE_VAR: u8 = 12;
const TAG_METHOD_VAR: u8 = 13;

/// Compact 4-byte verification stack slot type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub(crate) struct StackType(u32);

impl StackType {
    pub(crate) const INT32: Self = Self::plain(TAG_INT32);
    pub(crate) const INT64: Self = Self::plain(TAG_INT64);
    pub(crate) const NATIVE_INT: Self = Self::plain(TAG_NATIVE_INT);
    pub(crate) const PTR: Self = Self::plain(TAG_PTR);
    pub(crate) const FLOAT: Self = Self::plain(TAG_FLOAT);
    pub(crate) const BY_REF: Self = Self::plain(TAG_BY_REF);
    pub(crate) const OBJ_REF: Self = Self::plain(TAG_OBJ_REF);
    pub(crate) const NULL: Self = Self::plain(TAG_NULL);
    pub(crate) const TYPED_BY_REF: Self = Self::plain(TAG_TYPED_BY_REF);

    const fn plain(tag: u8) -> Self {
        Self((tag as u32) << 24)
    }

    pub(crate) const fn value_type_def(rid: u32) -> Self {
        Self(((TAG_VALUE_TYPE_DEF as u32) << 24) | (rid & 0x00ff_ffff))
    }

    pub(crate) const fn external_value(rid: u32) -> Self {
        Self(((TAG_EXTERNAL_VALUE as u32) << 24) | (rid & 0x00ff_ffff))
    }

    pub(crate) const fn constructed_ref(rid: u32) -> Self {
        Self(((TAG_CONSTRUCTED_REF as u32) << 24) | (rid & 0x00ff_ffff))
    }

    pub(crate) const fn type_var(idx: u16) -> Self {
        Self(((TAG_TYPE_VAR as u32) << 24) | (idx as u32))
    }

    pub(crate) const fn method_var(idx: u16) -> Self {
        Self(((TAG_METHOD_VAR as u32) << 24) | (idx as u32))
    }

    const fn tag(self) -> u8 {
        (self.0 >> 24) as u8
    }

    const fn payload(self) -> u32 {
        self.0 & 0x00ff_ffff
    }

    pub(crate) const fn is_value_category(self) -> bool {
        matches!(
            self.tag(),
            TAG_INT32
                | TAG_INT64
                | TAG_NATIVE_INT
                | TAG_FLOAT
                | TAG_TYPED_BY_REF
                | TAG_VALUE_TYPE_DEF
        )
    }

    pub(crate) const fn is_external_value(self) -> bool {
        self.tag() == TAG_EXTERNAL_VALUE
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiverKind {
    ObjRef,
    ValueType,
    ExternalTypeRef(u32),
    Any,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct CallSite<'a> {
    pub(crate) sig: &'a [u8],
    pub(crate) type_args: Option<&'a [u8]>,
    pub(crate) method_args: Option<&'a [u8]>,
    pub(crate) receiver: ReceiverKind,
    pub(crate) newobj_result: Option<StackType>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct FieldSite {
    pub(crate) field_type: StackType,
    pub(crate) owner: ReceiverKind,
}

pub(crate) trait VerifyEnv {
    fn owner_this_type(&self, typedef_rid: Option<u32>) -> Result<StackType>;
    fn resolve_type_sig(
        &self,
        sig: TypeSig,
        type_args: Option<&[u8]>,
        method_args: Option<&[u8]>,
        depth: u8,
    ) -> Result<StackType>;
    fn resolve_type_token(&self, token: u32) -> Result<StackType>;
    fn resolve_call_site(&self, token: Token) -> Result<CallSite<'_>>;
    fn resolve_field_site(&self, token: Token) -> Result<FieldSite>;
    fn runtime_handle(&mut self, token: Token) -> Result<StackType>;
    fn runtime_type_handle(&mut self) -> Result<StackType>;
    fn runtime_arg_handle(&mut self) -> Result<StackType>;
}

fn bit_is_set(bits: &[u8], idx: usize) -> bool {
    bits[idx / 8] & (1 << (idx % 8)) != 0
}

fn bit_set(bits: &mut [u8], idx: usize) {
    bits[idx / 8] |= 1 << (idx % 8);
}

fn bit_clear(bits: &mut [u8], idx: usize) {
    bits[idx / 8] &= !(1 << (idx % 8));
}

fn read_slot(buf: &[u8], index: usize) -> StackType {
    let at = index * TYPE_BYTES;
    StackType(u32::from_le_bytes([
        buf[at],
        buf[at + 1],
        buf[at + 2],
        buf[at + 3],
    ]))
}

fn write_slot(buf: &mut [u8], index: usize, value: StackType) {
    let at = index * TYPE_BYTES;
    buf[at..at + TYPE_BYTES].copy_from_slice(&value.0.to_le_bytes());
}

fn read_u32(buf: &[u8], index: usize) -> u32 {
    let at = index * 4;
    u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

fn write_u32(buf: &mut [u8], index: usize, value: u32) {
    let at = index * 4;
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn has_constrained(i: &Instruction<'_>) -> Result<bool> {
    let mut prefixes = metadata::prefixes(i)?;
    while !prefixes.is_empty() {
        let (op, n) = crate::header(i.profile, prefixes, true)?;
        if op == 0xfe16 {
            return Ok(true);
        }
        prefixes = &prefixes[n..];
    }
    Ok(false)
}

fn has_tail(i: &Instruction<'_>) -> Result<bool> {
    let mut prefixes = metadata::prefixes(i)?;
    while !prefixes.is_empty() {
        let (op, n) = crate::header(i.profile, prefixes, true)?;
        if op == 0xfe14 {
            return Ok(true);
        }
        prefixes = &prefixes[n..];
    }
    Ok(false)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegionKind {
    Try,
    Filter,
    Handler(Handler),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Region {
    clause_idx: usize,
    kind: RegionKind,
    start: u32,
    end: u32,
}

impl Region {
    fn contains(self, offset: u32) -> bool {
        self.start <= offset && offset < self.end
    }

    fn len(self) -> u32 {
        self.end - self.start
    }
}

fn try_for_each_region(
    body: MethodBody<'_>,
    mut f: impl FnMut(Region) -> Result<()>,
) -> Result<()> {
    for (idx, c) in body.clauses().enumerate() {
        f(Region {
            clause_idx: idx,
            kind: RegionKind::Try,
            start: c.protected.start,
            end: c.protected.end,
        })?;
        if let Handler::Filter(fs) = c.kind {
            f(Region {
                clause_idx: idx,
                kind: RegionKind::Filter,
                start: fs,
                end: c.handler.start,
            })?;
        }
        f(Region {
            clause_idx: idx,
            kind: RegionKind::Handler(c.kind),
            start: c.handler.start,
            end: c.handler.end,
        })?;
    }
    Ok(())
}

fn in_any_region(body: MethodBody<'_>, at: u32) -> bool {
    let mut found = false;
    let _ = try_for_each_region(body, |r| {
        if r.contains(at) {
            found = true;
        }
        Ok(())
    });
    found
}

fn innermost_region(body: MethodBody<'_>, at: u32, include_try: bool) -> Option<Region> {
    let mut best: Option<Region> = None;
    let _ = try_for_each_region(body, |r| {
        if (!include_try && r.kind == RegionKind::Try) || !r.contains(at) {
            return Ok(());
        }
        if best.is_none_or(|b| r.len() < b.len()) {
            best = Some(r);
        }
        Ok(())
    });
    best
}

fn check_leave_edge(body: MethodBody<'_>, at: u32, dst: u32) -> Result<()> {
    try_for_each_region(body, |r| {
        let src_in = r.contains(at);
        let dst_in = r.contains(dst);
        if src_in && !dst_in {
            if !matches!(
                r.kind,
                RegionKind::Try | RegionKind::Handler(Handler::Catch(_) | Handler::Filter(_))
            ) {
                return Err(Error::Invalid);
            }
        } else if !src_in && dst_in && (r.kind != RegionKind::Try || dst != r.start) {
            return Err(Error::Invalid);
        }
        Ok(())
    })
}

fn check_normal_edge(body: MethodBody<'_>, at: u32, dst: u32) -> Result<()> {
    try_for_each_region(body, |r| {
        let src_in = r.contains(at);
        let dst_in = r.contains(dst);
        if src_in && !dst_in {
            return Err(Error::Invalid);
        }
        if !src_in && dst_in && (r.kind != RegionKind::Try || dst != r.start) {
            return Err(Error::Invalid);
        }
        Ok(())
    })
}

fn validate_exception_clauses(
    p: Profile,
    body: MethodBody<'_>,
    code: &[u8],
    mode: VerifyMode,
    env: &impl VerifyEnv,
) -> Result<()> {
    for c in body.clauses() {
        let (ts, te) = (c.protected.start, c.protected.end);
        let (hs, he) = (c.handler.start, c.handler.end);
        if !(te <= hs || he <= ts) {
            return Err(Error::Invalid);
        }
        match c.kind {
            Handler::Filter(fs) => {
                if !(te <= fs || hs <= ts) {
                    return Err(Error::Invalid);
                }
                let mut pos = fs as usize;
                let end = hs as usize;
                let mut last_endfilter = false;
                while pos < end {
                    let (inst, _) =
                        crate::decode(p, &code[pos..], pos as u64, State::default(), true)?;
                    let next = pos.checked_add(inst.bytes.len()).ok_or(Error::Overflow)?;
                    if next > end {
                        return Err(Error::Invalid);
                    }
                    if inst.code == 0xfe11 {
                        if next != end {
                            return Err(Error::Invalid);
                        }
                        last_endfilter = true;
                    } else {
                        last_endfilter = false;
                    }
                    pos = next;
                }
                if !last_endfilter {
                    return Err(Error::Invalid);
                }
            }
            Handler::Catch(type_tok) => {
                let catch_ty = env.resolve_type_token(type_tok)?;
                if matches!(catch_ty.tag(), TAG_BY_REF | TAG_TYPED_BY_REF | TAG_PTR) {
                    return Err(Error::Invalid);
                }
                if mode == VerifyMode::Verifiable
                    && matches!(
                        catch_ty.tag(),
                        TAG_INT32
                            | TAG_INT64
                            | TAG_NATIVE_INT
                            | TAG_FLOAT
                            | TAG_VALUE_TYPE_DEF
                            | TAG_EXTERNAL_VALUE
                    )
                {
                    return Err(Error::Invalid);
                }
            }
            Handler::Finally | Handler::Fault => {}
        }
    }

    try_for_each_region(body, |a| {
        try_for_each_region(body, |b| {
            if b.clause_idx < a.clause_idx || (b.clause_idx == a.clause_idx && b.kind == a.kind) {
                return Ok(());
            }
            if a.end <= b.start || b.end <= a.start {
                return Ok(());
            }
            if a.start == b.start && a.end == b.end {
                if a.clause_idx != b.clause_idx
                    && a.kind == RegionKind::Try
                    && b.kind == RegionKind::Try
                {
                    return Ok(());
                }
                return Err(Error::Invalid);
            }
            if (a.start <= b.start && b.end <= a.end) || (b.start <= a.start && a.end <= b.end) {
                return Ok(());
            }
            Err(Error::Invalid)
        })
    })
}

fn is_ref_like(t: StackType) -> bool {
    matches!(
        t.tag(),
        TAG_OBJ_REF | TAG_NULL | TAG_CONSTRUCTED_REF | TAG_TYPE_VAR | TAG_METHOD_VAR
    )
}

fn is_indir_addr(t: StackType, mode: VerifyMode) -> bool {
    match mode {
        VerifyMode::Verifiable => t.tag() == TAG_BY_REF,
        VerifyMode::Valid => matches!(t.tag(), TAG_BY_REF | TAG_PTR | TAG_NATIVE_INT),
    }
}

fn is_int_or_ext(t: StackType, mode: VerifyMode) -> bool {
    match t.tag() {
        TAG_INT32 | TAG_NATIVE_INT => true,
        TAG_EXTERNAL_VALUE => mode == VerifyMode::Valid,
        _ => false,
    }
}

fn is_int_any(t: StackType, mode: VerifyMode) -> bool {
    match t.tag() {
        TAG_INT32 | TAG_INT64 | TAG_NATIVE_INT => true,
        TAG_EXTERNAL_VALUE => mode == VerifyMode::Valid,
        _ => false,
    }
}

fn is_branch_cond(t: StackType, mode: VerifyMode) -> bool {
    match t.tag() {
        TAG_INT32 | TAG_INT64 | TAG_NATIVE_INT | TAG_PTR | TAG_BY_REF | TAG_OBJ_REF | TAG_NULL => {
            true
        }
        TAG_EXTERNAL_VALUE | TAG_CONSTRUCTED_REF => mode == VerifyMode::Valid,
        _ => false,
    }
}

fn is_assignable(src: StackType, dst: StackType, mode: VerifyMode) -> bool {
    if src == dst {
        return true;
    }
    let st = src.tag();
    let dt = dst.tag();
    match (st, dt) {
        (TAG_NULL, TAG_OBJ_REF | TAG_CONSTRUCTED_REF | TAG_TYPE_VAR | TAG_METHOD_VAR) => true,
        (TAG_CONSTRUCTED_REF, TAG_OBJ_REF) | (TAG_OBJ_REF, TAG_CONSTRUCTED_REF) => true,
        (TAG_CONSTRUCTED_REF, TAG_EXTERNAL_VALUE) | (TAG_EXTERNAL_VALUE, TAG_CONSTRUCTED_REF) => {
            src.payload() == dst.payload()
        }
        // Function pointers (`ldftn`/`ldvirtftn`) initialize delegate `(object, native int)`.
        (TAG_PTR, TAG_NATIVE_INT) => true,
        _ if mode == VerifyMode::Valid => matches!(
            (st, dt),
            (
                TAG_PTR | TAG_NATIVE_INT | TAG_BY_REF,
                TAG_PTR | TAG_NATIVE_INT | TAG_BY_REF
            ) | (TAG_INT32, TAG_NATIVE_INT)
                | (TAG_EXTERNAL_VALUE, TAG_INT32 | TAG_INT64 | TAG_NATIVE_INT)
                | (TAG_INT32 | TAG_INT64 | TAG_NATIVE_INT, TAG_EXTERNAL_VALUE)
        ),
        _ => false,
    }
}

/// Strictly acyclic join-semilattice over `StackType`.
///
/// Ranks in `Valid` mode:
/// - Rank 0: `Null`, `Int32`, `Int64`, `Ptr`, `ConstructedRef(r)`
/// - Rank 1: `ExternalValue(r)`
/// - Rank 2: `NativeInt`, `ObjRef`, `TypeVar(n)`, `MethodVar(m)`
/// - Rank 3: `ByRef`
///
/// Every widening strictly increases rank, guaranteeing finite termination.
fn join_types(a: StackType, b: StackType, mode: VerifyMode) -> Result<StackType> {
    if a == b {
        return Ok(a);
    }
    let (at, bt) = (a.tag(), b.tag());
    let joined = match (at, bt) {
        (TAG_NULL, TAG_OBJ_REF) | (TAG_OBJ_REF, TAG_NULL) => StackType::OBJ_REF,
        (TAG_NULL, TAG_CONSTRUCTED_REF) | (TAG_CONSTRUCTED_REF, TAG_NULL) => StackType::OBJ_REF,
        (TAG_NULL, TAG_TYPE_VAR) => b,
        (TAG_TYPE_VAR, TAG_NULL) => a,
        (TAG_NULL, TAG_METHOD_VAR) => b,
        (TAG_METHOD_VAR, TAG_NULL) => a,
        (TAG_CONSTRUCTED_REF, TAG_OBJ_REF) | (TAG_OBJ_REF, TAG_CONSTRUCTED_REF) => {
            StackType::OBJ_REF
        }
        (TAG_CONSTRUCTED_REF, TAG_CONSTRUCTED_REF) => StackType::OBJ_REF,
        (TAG_CONSTRUCTED_REF, TAG_EXTERNAL_VALUE) if a.payload() == b.payload() => b,
        (TAG_EXTERNAL_VALUE, TAG_CONSTRUCTED_REF) if a.payload() == b.payload() => a,
        _ if mode == VerifyMode::Valid => match (at, bt) {
            (TAG_PTR, TAG_NATIVE_INT) | (TAG_NATIVE_INT, TAG_PTR) => StackType::NATIVE_INT,
            (TAG_PTR, TAG_BY_REF) | (TAG_BY_REF, TAG_PTR) => StackType::BY_REF,
            (TAG_NATIVE_INT, TAG_BY_REF) | (TAG_BY_REF, TAG_NATIVE_INT) => StackType::BY_REF,
            (TAG_INT32, TAG_NATIVE_INT) | (TAG_NATIVE_INT, TAG_INT32) => StackType::NATIVE_INT,
            (TAG_INT32, TAG_PTR) | (TAG_PTR, TAG_INT32) => StackType::NATIVE_INT,
            (TAG_INT32, TAG_BY_REF) | (TAG_BY_REF, TAG_INT32) => StackType::BY_REF,
            (TAG_INT32, TAG_EXTERNAL_VALUE) => b,
            (TAG_EXTERNAL_VALUE, TAG_INT32) => a,
            (TAG_EXTERNAL_VALUE, TAG_NATIVE_INT) | (TAG_NATIVE_INT, TAG_EXTERNAL_VALUE) => {
                StackType::NATIVE_INT
            }
            (TAG_EXTERNAL_VALUE, TAG_PTR) | (TAG_PTR, TAG_EXTERNAL_VALUE) => StackType::NATIVE_INT,
            (TAG_EXTERNAL_VALUE, TAG_BY_REF) | (TAG_BY_REF, TAG_EXTERNAL_VALUE) => {
                StackType::BY_REF
            }
            (TAG_INT64, TAG_EXTERNAL_VALUE) => b,
            (TAG_EXTERNAL_VALUE, TAG_INT64) => a,
            _ => return Err(Error::Invalid),
        },
        _ => return Err(Error::Invalid),
    };
    Ok(joined)
}

fn check_binary_add_sub(
    code: u32,
    a: StackType,
    b: StackType,
    mode: VerifyMode,
) -> Result<StackType> {
    let is_ovf_signed = matches!(code, 0xd6 | 0xda); // add.ovf, sub.ovf
    let is_sub = matches!(code, 0x59 | 0xda | 0xdb); // sub, sub.ovf, sub.ovf.un
    let at = a.tag();
    let bt = b.tag();
    let valid = mode == VerifyMode::Valid;

    match (at, bt) {
        (TAG_INT32, TAG_INT32) => Ok(StackType::INT32),
        (TAG_INT32, TAG_NATIVE_INT)
        | (TAG_NATIVE_INT, TAG_INT32)
        | (TAG_NATIVE_INT, TAG_NATIVE_INT) => Ok(StackType::NATIVE_INT),
        (TAG_INT64, TAG_INT64) => Ok(StackType::INT64),
        (TAG_FLOAT, TAG_FLOAT) if !matches!(code, 0xd6 | 0xd7 | 0xda | 0xdb) => {
            Ok(StackType::FLOAT)
        }
        // Pointer arithmetic (ECMA-335 Table III.2): allowed only in Valid mode.
        (TAG_BY_REF, TAG_INT32 | TAG_NATIVE_INT) if valid && !is_ovf_signed => {
            Ok(StackType::BY_REF)
        }
        (TAG_INT32 | TAG_NATIVE_INT, TAG_BY_REF) if valid && !is_sub && !is_ovf_signed => {
            Ok(StackType::BY_REF)
        }
        (TAG_PTR, TAG_INT32 | TAG_NATIVE_INT) if valid && !is_ovf_signed => {
            Ok(if is_sub && bt == TAG_NATIVE_INT {
                StackType::NATIVE_INT
            } else {
                StackType::PTR
            })
        }
        (TAG_INT32 | TAG_NATIVE_INT, TAG_PTR) if valid && !is_sub && !is_ovf_signed => {
            Ok(StackType::PTR)
        }
        (TAG_BY_REF | TAG_PTR, TAG_BY_REF | TAG_PTR) if valid && is_sub && !is_ovf_signed => {
            Ok(StackType::NATIVE_INT)
        }
        (TAG_BY_REF, TAG_NATIVE_INT) | (TAG_NATIVE_INT, TAG_BY_REF) if valid && is_sub => {
            Ok(StackType::NATIVE_INT)
        }
        (TAG_NATIVE_INT, TAG_PTR) if valid && is_sub => Ok(StackType::NATIVE_INT),
        (TAG_EXTERNAL_VALUE, _) if valid => match bt {
            TAG_INT32 => Ok(StackType::INT32),
            TAG_INT64 => Ok(StackType::INT64),
            TAG_NATIVE_INT => Ok(StackType::NATIVE_INT),
            TAG_BY_REF if !is_sub => Ok(StackType::BY_REF),
            TAG_PTR if !is_sub => Ok(StackType::PTR),
            TAG_EXTERNAL_VALUE => Ok(StackType::INT32),
            _ => Err(Error::Invalid),
        },
        (_, TAG_EXTERNAL_VALUE) if valid => match at {
            TAG_INT32 => Ok(StackType::INT32),
            TAG_INT64 => Ok(StackType::INT64),
            TAG_NATIVE_INT => Ok(StackType::NATIVE_INT),
            TAG_BY_REF => Ok(StackType::BY_REF),
            TAG_PTR => Ok(StackType::PTR),
            _ => Err(Error::Invalid),
        },
        _ => Err(Error::Invalid),
    }
}

fn check_binary_mul_div_rem(
    code: u32,
    a: StackType,
    b: StackType,
    mode: VerifyMode,
) -> Result<StackType> {
    let allow_float = matches!(code, 0x5a | 0x5b | 0x5d); // mul, div, rem
    let valid = mode == VerifyMode::Valid;
    match (a.tag(), b.tag()) {
        (TAG_INT32, TAG_INT32) => Ok(StackType::INT32),
        (TAG_INT32, TAG_NATIVE_INT)
        | (TAG_NATIVE_INT, TAG_INT32)
        | (TAG_NATIVE_INT, TAG_NATIVE_INT) => Ok(StackType::NATIVE_INT),
        (TAG_INT64, TAG_INT64) => Ok(StackType::INT64),
        (TAG_FLOAT, TAG_FLOAT) if allow_float => Ok(StackType::FLOAT),
        (TAG_PTR, TAG_INT32 | TAG_NATIVE_INT | TAG_PTR) | (TAG_INT32 | TAG_NATIVE_INT, TAG_PTR)
            if valid =>
        {
            Ok(StackType::NATIVE_INT)
        }
        (TAG_EXTERNAL_VALUE, TAG_INT32) | (TAG_INT32, TAG_EXTERNAL_VALUE) if valid => {
            Ok(StackType::INT32)
        }
        (TAG_EXTERNAL_VALUE, TAG_INT64) | (TAG_INT64, TAG_EXTERNAL_VALUE) if valid => {
            Ok(StackType::INT64)
        }
        (TAG_EXTERNAL_VALUE, TAG_NATIVE_INT) | (TAG_NATIVE_INT, TAG_EXTERNAL_VALUE) if valid => {
            Ok(StackType::NATIVE_INT)
        }
        (TAG_EXTERNAL_VALUE, TAG_EXTERNAL_VALUE) if valid => Ok(StackType::INT32),
        _ => Err(Error::Invalid),
    }
}

fn check_bitwise(a: StackType, b: StackType, mode: VerifyMode) -> Result<StackType> {
    let valid = mode == VerifyMode::Valid;
    match (a.tag(), b.tag()) {
        (TAG_INT32, TAG_INT32) => Ok(StackType::INT32),
        (TAG_INT32, TAG_NATIVE_INT)
        | (TAG_NATIVE_INT, TAG_INT32)
        | (TAG_NATIVE_INT, TAG_NATIVE_INT) => Ok(StackType::NATIVE_INT),
        (TAG_INT64, TAG_INT64) => Ok(StackType::INT64),
        (TAG_PTR, TAG_INT32 | TAG_NATIVE_INT | TAG_PTR) | (TAG_INT32 | TAG_NATIVE_INT, TAG_PTR)
            if valid =>
        {
            Ok(StackType::NATIVE_INT)
        }
        (TAG_BY_REF, TAG_INT32 | TAG_NATIVE_INT | TAG_BY_REF | TAG_PTR)
        | (TAG_INT32 | TAG_NATIVE_INT | TAG_PTR, TAG_BY_REF)
            if valid =>
        {
            Ok(StackType::NATIVE_INT)
        }
        (TAG_EXTERNAL_VALUE, TAG_INT32) | (TAG_INT32, TAG_EXTERNAL_VALUE) if valid => {
            Ok(StackType::INT32)
        }
        (TAG_EXTERNAL_VALUE, TAG_INT64) | (TAG_INT64, TAG_EXTERNAL_VALUE) if valid => {
            Ok(StackType::INT64)
        }
        (TAG_EXTERNAL_VALUE, TAG_NATIVE_INT) | (TAG_NATIVE_INT, TAG_EXTERNAL_VALUE) if valid => {
            Ok(StackType::NATIVE_INT)
        }
        (TAG_EXTERNAL_VALUE, TAG_EXTERNAL_VALUE) if valid => Ok(a),
        _ => Err(Error::Invalid),
    }
}

fn check_cmp(code: u32, a: StackType, b: StackType, mode: VerifyMode) -> Result<()> {
    let eq_or_ne = matches!(code, 0x2e | 0x33 | 0x3b | 0x40 | 0xfe01); // beq, bne.un, ceq
    let gt_un = matches!(code, 0x35 | 0x42 | 0xfe03); // bgt.un, cgt.un
    let valid = mode == VerifyMode::Valid;
    let ok = match (a.tag(), b.tag()) {
        (TAG_INT32, TAG_INT32)
        | (TAG_INT32, TAG_NATIVE_INT)
        | (TAG_NATIVE_INT, TAG_INT32)
        | (TAG_NATIVE_INT, TAG_NATIVE_INT)
        | (TAG_INT64, TAG_INT64)
        | (TAG_FLOAT, TAG_FLOAT) => true,
        (
            TAG_OBJ_REF | TAG_NULL | TAG_CONSTRUCTED_REF,
            TAG_OBJ_REF | TAG_NULL | TAG_CONSTRUCTED_REF,
        ) => eq_or_ne || gt_un,
        (TAG_BY_REF, TAG_BY_REF) => true,
        (TAG_PTR, TAG_PTR) => true,
        (TAG_PTR, TAG_NATIVE_INT | TAG_INT32) | (TAG_NATIVE_INT | TAG_INT32, TAG_PTR) if valid => {
            true
        }
        (TAG_BY_REF, TAG_PTR | TAG_NATIVE_INT | TAG_INT32)
        | (TAG_PTR | TAG_NATIVE_INT | TAG_INT32, TAG_BY_REF)
            if valid =>
        {
            true
        }
        (TAG_EXTERNAL_VALUE, TAG_EXTERNAL_VALUE) if a == b => true,
        (TAG_EXTERNAL_VALUE, TAG_INT32 | TAG_INT64 | TAG_NATIVE_INT | TAG_EXTERNAL_VALUE)
        | (TAG_INT32 | TAG_INT64 | TAG_NATIVE_INT, TAG_EXTERNAL_VALUE)
            if valid =>
        {
            true
        }
        (TAG_CONSTRUCTED_REF, TAG_EXTERNAL_VALUE) | (TAG_EXTERNAL_VALUE, TAG_CONSTRUCTED_REF)
            if a.payload() == b.payload() =>
        {
            eq_or_ne || gt_un
        }
        (TAG_TYPE_VAR, TAG_NULL) | (TAG_NULL, TAG_TYPE_VAR) => eq_or_ne || gt_un,
        (TAG_METHOD_VAR, TAG_NULL) | (TAG_NULL, TAG_METHOD_VAR) => eq_or_ne || gt_un,
        _ => false,
    };
    if ok { Ok(()) } else { Err(Error::Invalid) }
}

fn check_receiver(
    actual: StackType,
    required: ReceiverKind,
    constrained: bool,
    mode: VerifyMode,
    is_callvirt: bool,
) -> Result<()> {
    let valid = mode == VerifyMode::Valid;
    let ok = if is_callvirt && constrained {
        is_indir_addr(actual, mode)
    } else if is_callvirt {
        match actual.tag() {
            TAG_OBJ_REF | TAG_NULL | TAG_CONSTRUCTED_REF | TAG_TYPE_VAR | TAG_METHOD_VAR => true,
            TAG_PTR | TAG_NATIVE_INT if valid => true,
            _ => false,
        }
    } else {
        match required {
            ReceiverKind::ObjRef => match actual.tag() {
                TAG_OBJ_REF | TAG_NULL | TAG_CONSTRUCTED_REF | TAG_TYPE_VAR | TAG_METHOD_VAR => {
                    true
                }
                TAG_PTR | TAG_NATIVE_INT if valid => true,
                _ => false,
            },
            ReceiverKind::ValueType => is_indir_addr(actual, mode),
            ReceiverKind::ExternalTypeRef(_) | ReceiverKind::Any => match actual.tag() {
                TAG_OBJ_REF | TAG_BY_REF | TAG_NULL | TAG_CONSTRUCTED_REF | TAG_TYPE_VAR
                | TAG_METHOD_VAR => true,
                TAG_PTR | TAG_NATIVE_INT if valid => true,
                _ => false,
            },
        }
    };
    if ok { Ok(()) } else { Err(Error::Invalid) }
}

fn check_field_owner(
    actual: StackType,
    required: ReceiverKind,
    is_ldfld: bool,
    mode: VerifyMode,
) -> Result<()> {
    let valid = mode == VerifyMode::Valid;
    let ok = match actual.tag() {
        TAG_PTR | TAG_NATIVE_INT if valid => true,
        TAG_BY_REF | TAG_OBJ_REF | TAG_NULL | TAG_CONSTRUCTED_REF | TAG_TYPE_VAR
        | TAG_METHOD_VAR => true,
        TAG_VALUE_TYPE_DEF | TAG_EXTERNAL_VALUE | TAG_INT32 | TAG_INT64 | TAG_FLOAT
        | TAG_TYPED_BY_REF => is_ldfld && !matches!(required, ReceiverKind::ObjRef),
        _ => false,
    };
    if ok { Ok(()) } else { Err(Error::Invalid) }
}

fn check_conv(code: u32, src: StackType, mode: VerifyMode) -> Result<StackType> {
    let (to_float, target) = match code {
        0x67..=0x69 | 0x6d | 0x82..=0x84 | 0x86..=0x88 | 0xb3..=0xb8 | 0xd1 | 0xd2 => {
            (false, StackType::INT32)
        }
        0x6a | 0x6e | 0x85 | 0x89 | 0xb9 | 0xba => (false, StackType::INT64),
        0x8a | 0x8b | 0xd3..=0xd5 | 0xe0 => (false, StackType::NATIVE_INT),
        0x6b | 0x6c | 0x76 => (true, StackType::FLOAT),
        _ => return Err(Error::Invalid),
    };
    let valid = mode == VerifyMode::Valid;
    let ok = match src.tag() {
        TAG_INT32 | TAG_INT64 | TAG_NATIVE_INT => true,
        TAG_FLOAT => code != 0x76, // conv.r.un takes integer only
        TAG_EXTERNAL_VALUE => valid,
        TAG_PTR | TAG_BY_REF | TAG_OBJ_REF | TAG_NULL if valid && !to_float => true,
        _ => false,
    };
    if ok { Ok(target) } else { Err(Error::Invalid) }
}

fn check_unverifiable_opcode(code: u32, mode: VerifyMode) -> Result<()> {
    if mode == VerifyMode::Verifiable
        && matches!(
            code,
            0x27 | 0x29 | 0xc6 | 0xfe0f | 0xfe17 | 0xfe18 | 0xf000..=0xf0ff
        )
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

struct Work<'a> {
    typed: &'a mut [u8],
    in_queue: &'a mut [u8],
    links: &'a mut [u8],
    slot_offsets: &'a mut [u8],
    frames: &'a mut [u8],
    work: &'a mut [u8],
    pool_used: usize,
    head: u32,
    code_len: usize,
}

impl Work<'_> {
    fn seed(
        &mut self,
        offset: u32,
        height: usize,
        incoming: &[StackType],
        mode: VerifyMode,
    ) -> Result<()> {
        let at = offset as usize;
        if at >= self.code_len {
            return Err(Error::Range);
        }
        let mut changed = false;
        if !bit_is_set(self.typed, at) {
            bit_set(self.typed, at);
            let start = self.pool_used;
            let end = start.checked_add(height).ok_or(Error::Overflow)?;
            if end * TYPE_BYTES > self.frames.len() {
                return Err(Error::Range);
            }
            write_u32(
                self.slot_offsets,
                at,
                u32::try_from(start).map_err(|_| Error::Overflow)?,
            );
            for (k, &ty) in incoming.iter().enumerate() {
                write_slot(self.frames, start + k, ty);
            }
            self.pool_used = end;
            changed = true;
        } else {
            let start = read_u32(self.slot_offsets, at) as usize;
            for (k, &src) in incoming.iter().enumerate() {
                let dst = read_slot(self.frames, start + k);
                let merged = join_types(dst, src, mode)?;
                if merged != dst {
                    write_slot(self.frames, start + k, merged);
                    changed = true;
                }
            }
        }
        if changed && !bit_is_set(self.in_queue, at) {
            bit_set(self.in_queue, at);
            write_u32(self.links, at, self.head);
            self.head = offset;
        }
        Ok(())
    }

    fn seed_from_work(&mut self, offset: u32, height: usize, mode: VerifyMode) -> Result<()> {
        let at = offset as usize;
        if at >= self.code_len {
            return Err(Error::Range);
        }
        let mut changed = false;
        if !bit_is_set(self.typed, at) {
            bit_set(self.typed, at);
            let start = self.pool_used;
            let end = start.checked_add(height).ok_or(Error::Overflow)?;
            if end * TYPE_BYTES > self.frames.len() {
                return Err(Error::Range);
            }
            write_u32(
                self.slot_offsets,
                at,
                u32::try_from(start).map_err(|_| Error::Overflow)?,
            );
            for k in 0..height {
                let ty = read_slot(self.work, k);
                write_slot(self.frames, start + k, ty);
            }
            self.pool_used = end;
            changed = true;
        } else {
            let start = read_u32(self.slot_offsets, at) as usize;
            for k in 0..height {
                let dst = read_slot(self.frames, start + k);
                let src = read_slot(self.work, k);
                let merged = join_types(dst, src, mode)?;
                if merged != dst {
                    write_slot(self.frames, start + k, merged);
                    changed = true;
                }
            }
        }
        if changed && !bit_is_set(self.in_queue, at) {
            bit_set(self.in_queue, at);
            write_u32(self.links, at, self.head);
            self.head = offset;
        }
        Ok(())
    }

    fn pop(&mut self) -> Option<u32> {
        let at = self.head;
        if at == END {
            return None;
        }
        let idx = at as usize;
        self.head = read_u32(self.links, idx);
        bit_clear(self.in_queue, idx);
        Some(at)
    }

    fn load_work(&mut self, offset: u32, height: usize) {
        let start = read_u32(self.slot_offsets, offset as usize) as usize;
        let bytes = height * TYPE_BYTES;
        self.work[..bytes]
            .copy_from_slice(&self.frames[start * TYPE_BYTES..start * TYPE_BYTES + bytes]);
    }
}

fn pop_work(work: &[u8], sp: &mut usize) -> Result<StackType> {
    *sp = sp.checked_sub(1).ok_or(Error::Invalid)?;
    Ok(read_slot(work, *sp))
}

fn push_work(work: &mut [u8], sp: &mut usize, value: StackType) -> Result<()> {
    if (*sp + 1) * TYPE_BYTES > work.len() {
        return Err(Error::Range);
    }
    write_slot(work, *sp, value);
    *sp += 1;
    Ok(())
}

fn arg_type(
    owner_sig: &[u8],
    owner_typedef_rid: Option<u32>,
    idx: u16,
    env: &impl VerifyEnv,
) -> Result<StackType> {
    let cursor = MethodSigCursor::parse(owner_sig)?;
    let has_implicit_this = cursor.sig.has_this && !cursor.sig.explicit_this;
    if has_implicit_this {
        if idx == 0 {
            return env.owner_this_type(owner_typedef_rid);
        }
        let mut c = cursor;
        for _ in 0..(idx - 1) {
            c.next_param()?.ok_or(Error::Range)?;
        }
        let ty = c.next_param()?.ok_or(Error::Range)?;
        env.resolve_type_sig(ty, None, None, 0)
    } else {
        let mut c = cursor;
        for _ in 0..idx {
            c.next_param()?.ok_or(Error::Range)?;
        }
        let ty = c.next_param()?.ok_or(Error::Range)?;
        env.resolve_type_sig(ty, None, None, 0)
    }
}

fn local_stack_type(
    local_sig_blob: Option<&[u8]>,
    idx: u16,
    env: &impl VerifyEnv,
) -> Result<StackType> {
    let blob = local_sig_blob.ok_or(Error::Range)?;
    let ty = local_type(blob, idx)?;
    env.resolve_type_sig(ty, None, None, 0)
}

fn effective_stack_cap(body: MethodBody<'_>) -> usize {
    let max_stack = match body.header() {
        Header::Tiny => 8u16,
        Header::Fat { max_stack, .. } => max_stack,
    };
    usize::from(max_stack).min(body.code().len().saturating_add(1))
}

impl MethodBody<'_> {
    /// Minimum scratch bytes required by [`crate::container::Metadata::verify_method_body`]
    /// and [`crate::container::PeImage::verify_method`].
    ///
    /// Bounds effective stack depth by `max_stack.min(code.len() + 1)` so
    /// synthetic `max_stack = 65535` headers never request excessive scratch
    /// while remaining exact for every reachable path.
    pub fn verify_scratch(self) -> Result<usize> {
        let n = self.code().len();
        let cap = effective_stack_cap(self);
        let stack_bytes = self.stack_scratch()?;
        let bits = n.div_ceil(8);
        let per_offset_u32 = n.checked_mul(4).ok_or(Error::Overflow)?;
        let frames = n
            .checked_mul(cap)
            .and_then(|s| s.checked_mul(TYPE_BYTES))
            .ok_or(Error::Overflow)?;
        let work = cap.checked_mul(TYPE_BYTES).ok_or(Error::Overflow)?;
        stack_bytes
            .checked_add(bits)
            .and_then(|v| v.checked_add(bits))
            .and_then(|v| v.checked_add(per_offset_u32))
            .and_then(|v| v.checked_add(per_offset_u32))
            .and_then(|v| v.checked_add(frames))
            .and_then(|v| v.checked_add(work))
            .ok_or(Error::Overflow)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_body<'s>(
    p: Profile,
    body: MethodBody<'_>,
    owner_typedef_rid: Option<u32>,
    owner_sig_blob: &[u8],
    local_sig_blob: Option<&[u8]>,
    local_count: u16,
    mode: VerifyMode,
    env: &mut impl VerifyEnv,
    scratch: &'s mut [u8],
) -> Result<StackMap<'s>> {
    crate::Signature::parse(owner_sig_blob)?;
    let owner_cursor = MethodSigCursor::parse(owner_sig_blob)?;
    let owner_sig = owner_cursor.sig;
    if mode == VerifyMode::Verifiable
        && let Header::Fat { init_locals, .. } = body.header()
        && local_count > 0
        && !init_locals
    {
        return Err(Error::Invalid);
    }

    let total = body.verify_scratch()?;
    let scratch = scratch.get_mut(..total).ok_or(Error::Scratch(total))?;
    let stack_bytes = body.stack_scratch()?;
    let (stack_buf, rest) = scratch.split_at_mut(stack_bytes);

    let map = body.analyze_stack_with_locals(
        p,
        owner_sig,
        Some(local_count),
        |t| {
            let sig = crate::Signature::parse(env.resolve_call_site(t)?.sig)?;
            Ok(Some(sig))
        },
        stack_buf,
    )?;

    let code = body.code();
    let n = code.len();
    let cap = effective_stack_cap(body);
    let bits = n.div_ceil(8);
    let (typed, rest) = rest.split_at_mut(bits);
    let (in_queue, rest) = rest.split_at_mut(bits);
    let (links, rest) = rest.split_at_mut(n * 4);
    let (slot_offsets, rest) = rest.split_at_mut(n * 4);
    let (frames, work) = rest.split_at_mut(n * cap * TYPE_BYTES);
    typed.fill(0);
    in_queue.fill(0);

    let mut w = Work {
        typed,
        in_queue,
        links,
        slot_offsets,
        frames,
        work,
        pool_used: 0,
        head: END,
        code_len: n,
    };

    validate_exception_clauses(p, body, code, mode, env)?;

    w.seed(0, 0, &[], mode)?;
    for clause in body.clauses() {
        match clause.kind {
            Handler::Filter(at) => {
                w.seed(at, 1, &[StackType::OBJ_REF], mode)?;
                w.seed(clause.handler.start, 1, &[StackType::OBJ_REF], mode)?;
            }
            Handler::Catch(type_tok) => {
                let catch_ty = env.resolve_type_token(type_tok)?;
                let seed_ty = if matches!(
                    catch_ty.tag(),
                    TAG_TYPE_VAR | TAG_METHOD_VAR | TAG_CONSTRUCTED_REF
                ) {
                    catch_ty
                } else {
                    StackType::OBJ_REF
                };
                w.seed(clause.handler.start, 1, &[seed_ty], mode)?;
            }
            Handler::Finally | Handler::Fault => {
                w.seed(clause.handler.start, 0, &[], mode)?;
            }
        }
    }

    let owner_ret = if owner_sig.returns_value {
        Some(env.resolve_type_sig(owner_cursor.return_type(), None, None, 0)?)
    } else {
        None
    };

    while let Some(at) = w.pop() {
        let height = usize::from(map.height(at).ok_or(Error::Context)?);
        w.load_work(at, height);
        let (i, _) = crate::decode(p, &code[at as usize..], at.into(), State::default(), true)?;
        let next = at + i.bytes.len() as u32;
        check_unverifiable_opcode(i.code, mode)?;
        if has_tail(&i)? && in_any_region(body, at) {
            return Err(Error::Invalid);
        }

        let mut sp = height;
        let mut clears_stack = false;
        let mut ends_path = false;

        match i.code {
            0x00 | 0x01 => {}
            0x02..=0x05 => {
                let idx = (i.code - 2) as u16;
                push_work(
                    w.work,
                    &mut sp,
                    arg_type(owner_sig_blob, owner_typedef_rid, idx, env)?,
                )?;
            }
            0x0e | 0xfe09 => {
                let Operand::Index(idx) = i.operands[0] else {
                    return Err(Error::Operand);
                };
                push_work(
                    w.work,
                    &mut sp,
                    arg_type(owner_sig_blob, owner_typedef_rid, idx as u16, env)?,
                )?;
            }
            0x0f | 0xfe0a => push_work(w.work, &mut sp, StackType::BY_REF)?,
            0x10 | 0xfe0b => {
                let Operand::Index(idx) = i.operands[0] else {
                    return Err(Error::Operand);
                };
                let val = pop_work(w.work, &mut sp)?;
                let expected = arg_type(owner_sig_blob, owner_typedef_rid, idx as u16, env)?;
                if !is_assignable(val, expected, mode) {
                    return Err(Error::Invalid);
                }
            }
            0x06..=0x09 => {
                let idx = (i.code - 6) as u16;
                push_work(w.work, &mut sp, local_stack_type(local_sig_blob, idx, env)?)?;
            }
            0x11 | 0xfe0c => {
                let Operand::Index(idx) = i.operands[0] else {
                    return Err(Error::Operand);
                };
                push_work(
                    w.work,
                    &mut sp,
                    local_stack_type(local_sig_blob, idx as u16, env)?,
                )?;
            }
            0x12 | 0xfe0d => push_work(w.work, &mut sp, StackType::BY_REF)?,
            0x0a..=0x0d => {
                let idx = (i.code - 0x0a) as u16;
                let val = pop_work(w.work, &mut sp)?;
                let expected = local_stack_type(local_sig_blob, idx, env)?;
                if !is_assignable(val, expected, mode) {
                    return Err(Error::Invalid);
                }
            }
            0x13 | 0xfe0e => {
                let Operand::Index(idx) = i.operands[0] else {
                    return Err(Error::Operand);
                };
                let val = pop_work(w.work, &mut sp)?;
                let expected = local_stack_type(local_sig_blob, idx as u16, env)?;
                if !is_assignable(val, expected, mode) {
                    return Err(Error::Invalid);
                }
            }
            0x14 => push_work(w.work, &mut sp, StackType::NULL)?,
            0x15..=0x20 => push_work(w.work, &mut sp, StackType::INT32)?,
            0x21 => push_work(w.work, &mut sp, StackType::INT64)?,
            0x22 | 0x23 => push_work(w.work, &mut sp, StackType::FLOAT)?,
            0x25 => {
                let v = pop_work(w.work, &mut sp)?;
                push_work(w.work, &mut sp, v)?;
                push_work(w.work, &mut sp, v)?;
            }
            0x26 => {
                let _ = pop_work(w.work, &mut sp)?;
            }
            0x27 => {
                if in_any_region(body, at) {
                    return Err(Error::Invalid);
                }
                ends_path = true;
            }
            0x28 | 0x29 | 0x6f | 0x73 => {
                let target = metadata::tokens(&i)?.last().ok_or(Error::Operand)?;
                let constrained = has_constrained(&i)?;
                let call = env.resolve_call_site(target)?;
                let mut cursor = MethodSigCursor::parse(call.sig)?;
                let callee = cursor.sig;
                let is_calli = i.code == 0x29;
                let is_newobj = i.code == 0x73;
                let is_callvirt = i.code == 0x6f;
                let has_receiver = callee.has_this && !callee.explicit_this && !is_newobj;
                let param_count = usize::from(callee.parameters);

                if is_calli {
                    let fptr = pop_work(w.work, &mut sp)?;
                    if !matches!(fptr.tag(), TAG_PTR | TAG_NATIVE_INT) {
                        return Err(Error::Invalid);
                    }
                }
                let base = sp
                    .checked_sub(param_count + usize::from(has_receiver))
                    .ok_or(Error::Invalid)?;
                if has_receiver {
                    let this_val = read_slot(w.work, base);
                    check_receiver(this_val, call.receiver, constrained, mode, is_callvirt)?;
                }
                let arg_base = base + usize::from(has_receiver);
                for k in 0..param_count {
                    let ps = cursor.next_param()?.ok_or(Error::Invalid)?;
                    let expected = env.resolve_type_sig(ps, call.type_args, call.method_args, 0)?;
                    let actual = read_slot(w.work, arg_base + k);
                    if !is_assignable(actual, expected, mode) {
                        return Err(Error::Invalid);
                    }
                }
                sp = base;
                if is_newobj {
                    let result = call.newobj_result.ok_or(Error::Invalid)?;
                    push_work(w.work, &mut sp, result)?;
                } else if callee.returns_value {
                    let ret = env.resolve_type_sig(
                        cursor.return_type(),
                        call.type_args,
                        call.method_args,
                        0,
                    )?;
                    push_work(w.work, &mut sp, ret)?;
                }
            }
            0x2a => {
                if in_any_region(body, at) {
                    return Err(Error::Invalid);
                }
                if let Some(expected) = owner_ret {
                    let actual = pop_work(w.work, &mut sp)?;
                    if !is_assignable(actual, expected, mode) {
                        return Err(Error::Invalid);
                    }
                }
                ends_path = true;
            }
            0x2b | 0x38 => {}
            0x2c | 0x2d | 0x39 | 0x3a => {
                let cond = pop_work(w.work, &mut sp)?;
                if !is_branch_cond(cond, mode) {
                    return Err(Error::Invalid);
                }
            }
            0x2e..=0x37 | 0x3b..=0x44 => {
                let b = pop_work(w.work, &mut sp)?;
                let a = pop_work(w.work, &mut sp)?;
                check_cmp(i.code, a, b, mode)?;
            }
            0x45 => {
                let idx = pop_work(w.work, &mut sp)?;
                if !is_int_or_ext(idx, mode) {
                    return Err(Error::Invalid);
                }
            }
            0x46..=0x4b => {
                let addr = pop_work(w.work, &mut sp)?;
                if !is_indir_addr(addr, mode) {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::INT32)?;
            }
            0x4c => {
                let addr = pop_work(w.work, &mut sp)?;
                if !is_indir_addr(addr, mode) {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::INT64)?;
            }
            0x4d => {
                let addr = pop_work(w.work, &mut sp)?;
                if !is_indir_addr(addr, mode) {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::NATIVE_INT)?;
            }
            0x4e | 0x4f => {
                let addr = pop_work(w.work, &mut sp)?;
                if !is_indir_addr(addr, mode) {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::FLOAT)?;
            }
            0x50 => {
                let addr = pop_work(w.work, &mut sp)?;
                if !is_indir_addr(addr, mode) {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::OBJ_REF)?;
            }
            0x51 => {
                let val = pop_work(w.work, &mut sp)?;
                let addr = pop_work(w.work, &mut sp)?;
                if !is_indir_addr(addr, mode) || !is_assignable(val, StackType::OBJ_REF, mode) {
                    return Err(Error::Invalid);
                }
            }
            0x52..=0x54 => {
                let val = pop_work(w.work, &mut sp)?;
                let addr = pop_work(w.work, &mut sp)?;
                if !is_indir_addr(addr, mode) || !is_int_or_ext(val, mode) {
                    return Err(Error::Invalid);
                }
            }
            0x55 => {
                let val = pop_work(w.work, &mut sp)?;
                let addr = pop_work(w.work, &mut sp)?;
                let ok_val = val.tag() == TAG_INT64
                    || (mode == VerifyMode::Valid && val.tag() == TAG_EXTERNAL_VALUE);
                if !is_indir_addr(addr, mode) || !ok_val {
                    return Err(Error::Invalid);
                }
            }
            0x56 | 0x57 => {
                let val = pop_work(w.work, &mut sp)?;
                let addr = pop_work(w.work, &mut sp)?;
                if !is_indir_addr(addr, mode) || val.tag() != TAG_FLOAT {
                    return Err(Error::Invalid);
                }
            }
            0xdf => {
                let val = pop_work(w.work, &mut sp)?;
                let addr = pop_work(w.work, &mut sp)?;
                let ok_val = matches!(val.tag(), TAG_INT32 | TAG_NATIVE_INT | TAG_PTR)
                    || (mode == VerifyMode::Valid
                        && matches!(val.tag(), TAG_BY_REF | TAG_EXTERNAL_VALUE));
                if !is_indir_addr(addr, mode) || !ok_val {
                    return Err(Error::Invalid);
                }
            }
            0x58 | 0x59 | 0xd6 | 0xd7 | 0xda | 0xdb => {
                let b = pop_work(w.work, &mut sp)?;
                let a = pop_work(w.work, &mut sp)?;
                let out = check_binary_add_sub(i.code, a, b, mode)?;
                push_work(w.work, &mut sp, out)?;
            }
            0x5a..=0x5e | 0xd8 | 0xd9 => {
                let b = pop_work(w.work, &mut sp)?;
                let a = pop_work(w.work, &mut sp)?;
                let out = check_binary_mul_div_rem(i.code, a, b, mode)?;
                push_work(w.work, &mut sp, out)?;
            }
            0x5f..=0x61 => {
                let b = pop_work(w.work, &mut sp)?;
                let a = pop_work(w.work, &mut sp)?;
                let out = check_bitwise(a, b, mode)?;
                push_work(w.work, &mut sp, out)?;
            }
            0x62..=0x64 => {
                let shift = pop_work(w.work, &mut sp)?;
                let val = pop_work(w.work, &mut sp)?;
                let ok_val =
                    is_int_any(val, mode) || (mode == VerifyMode::Valid && val.tag() == TAG_PTR);
                if !is_int_or_ext(shift, mode) || !ok_val {
                    return Err(Error::Invalid);
                }
                let out = if val.tag() == TAG_PTR {
                    StackType::NATIVE_INT
                } else {
                    val
                };
                push_work(w.work, &mut sp, out)?;
            }
            0x65 => {
                let v = pop_work(w.work, &mut sp)?;
                if !is_int_any(v, mode) && v.tag() != TAG_FLOAT {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, v)?;
            }
            0x66 => {
                let v = pop_work(w.work, &mut sp)?;
                if !is_int_any(v, mode) {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, v)?;
            }
            0x67..=0x6e | 0x76 | 0x82..=0x8b | 0xb3..=0xba | 0xd1..=0xd5 | 0xe0 => {
                let v = pop_work(w.work, &mut sp)?;
                let out = check_conv(i.code, v, mode)?;
                push_work(w.work, &mut sp, out)?;
            }
            0x70 => {
                let src = pop_work(w.work, &mut sp)?;
                let dst = pop_work(w.work, &mut sp)?;
                if !is_indir_addr(src, mode) || !is_indir_addr(dst, mode) {
                    return Err(Error::Invalid);
                }
            }
            0x71 => {
                let tok = metadata::tokens(&i)?.last().ok_or(Error::Operand)?;
                let addr = pop_work(w.work, &mut sp)?;
                if !is_indir_addr(addr, mode) {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, env.resolve_type_token(tok.value)?)?;
            }
            0x72 => push_work(w.work, &mut sp, StackType::OBJ_REF)?,
            0x74 | 0x75 => {
                let v = pop_work(w.work, &mut sp)?;
                if !is_ref_like(v) {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::OBJ_REF)?;
            }
            0x79 => {
                let v = pop_work(w.work, &mut sp)?;
                if !is_ref_like(v) {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::BY_REF)?;
            }
            0x7a => {
                let v = pop_work(w.work, &mut sp)?;
                if !is_ref_like(v) {
                    return Err(Error::Invalid);
                }
                ends_path = true;
            }
            0x7b | 0x7c => {
                let tok = metadata::tokens(&i)?.last().ok_or(Error::Operand)?;
                let field = env.resolve_field_site(tok)?;
                let obj = pop_work(w.work, &mut sp)?;
                check_field_owner(obj, field.owner, i.code == 0x7b, mode)?;
                push_work(
                    w.work,
                    &mut sp,
                    if i.code == 0x7c {
                        StackType::BY_REF
                    } else {
                        field.field_type
                    },
                )?;
            }
            0x7d => {
                let tok = metadata::tokens(&i)?.last().ok_or(Error::Operand)?;
                let field = env.resolve_field_site(tok)?;
                let val = pop_work(w.work, &mut sp)?;
                let obj = pop_work(w.work, &mut sp)?;
                check_field_owner(obj, field.owner, false, mode)?;
                if !is_assignable(val, field.field_type, mode) {
                    return Err(Error::Invalid);
                }
            }
            0x7e | 0x7f => {
                let tok = metadata::tokens(&i)?.last().ok_or(Error::Operand)?;
                let field = env.resolve_field_site(tok)?;
                push_work(
                    w.work,
                    &mut sp,
                    if i.code == 0x7f {
                        StackType::BY_REF
                    } else {
                        field.field_type
                    },
                )?;
            }
            0x80 => {
                let tok = metadata::tokens(&i)?.last().ok_or(Error::Operand)?;
                let field = env.resolve_field_site(tok)?;
                let val = pop_work(w.work, &mut sp)?;
                if !is_assignable(val, field.field_type, mode) {
                    return Err(Error::Invalid);
                }
            }
            0x81 => {
                let tok = metadata::tokens(&i)?.last().ok_or(Error::Operand)?;
                let expected = env.resolve_type_token(tok.value)?;
                let val = pop_work(w.work, &mut sp)?;
                let addr = pop_work(w.work, &mut sp)?;
                if !is_indir_addr(addr, mode) || !is_assignable(val, expected, mode) {
                    return Err(Error::Invalid);
                }
            }
            0x8c => {
                let tok = metadata::tokens(&i)?.last().ok_or(Error::Operand)?;
                let expected = env.resolve_type_token(tok.value)?;
                let val = pop_work(w.work, &mut sp)?;
                let ok = if expected.is_value_category() || expected.tag() == TAG_EXTERNAL_VALUE {
                    is_assignable(val, expected, mode)
                } else {
                    is_ref_like(val) || is_assignable(val, expected, mode)
                };
                if !ok {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::OBJ_REF)?;
            }
            0x8d => {
                let len = pop_work(w.work, &mut sp)?;
                if !is_int_or_ext(len, mode) {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::OBJ_REF)?;
            }
            0x8e => {
                let arr = pop_work(w.work, &mut sp)?;
                if !matches!(arr.tag(), TAG_OBJ_REF | TAG_NULL | TAG_CONSTRUCTED_REF) {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::NATIVE_INT)?;
            }
            0x8f => {
                let idx = pop_work(w.work, &mut sp)?;
                let arr = pop_work(w.work, &mut sp)?;
                if !is_int_or_ext(idx, mode)
                    || !matches!(arr.tag(), TAG_OBJ_REF | TAG_NULL | TAG_CONSTRUCTED_REF)
                {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::BY_REF)?;
            }
            0x90..=0x9a | 0xa3 => {
                let idx = pop_work(w.work, &mut sp)?;
                let arr = pop_work(w.work, &mut sp)?;
                if !is_int_or_ext(idx, mode)
                    || !matches!(arr.tag(), TAG_OBJ_REF | TAG_NULL | TAG_CONSTRUCTED_REF)
                {
                    return Err(Error::Invalid);
                }
                let elem = match i.code {
                    0x90..=0x95 => StackType::INT32,
                    0x96 => StackType::INT64,
                    0x97 => StackType::NATIVE_INT,
                    0x98 | 0x99 => StackType::FLOAT,
                    0x9a => StackType::OBJ_REF,
                    0xa3 => {
                        let tok = metadata::tokens(&i)?.last().ok_or(Error::Operand)?;
                        env.resolve_type_token(tok.value)?
                    }
                    _ => unreachable!(),
                };
                push_work(w.work, &mut sp, elem)?;
            }
            0x9b..=0xa2 | 0xa4 => {
                let val = pop_work(w.work, &mut sp)?;
                let idx = pop_work(w.work, &mut sp)?;
                let arr = pop_work(w.work, &mut sp)?;
                if !is_int_or_ext(idx, mode)
                    || !matches!(arr.tag(), TAG_OBJ_REF | TAG_NULL | TAG_CONSTRUCTED_REF)
                {
                    return Err(Error::Invalid);
                }
                let ok = match i.code {
                    0x9b..=0x9e => is_int_or_ext(val, mode),
                    0x9f => {
                        val.tag() == TAG_INT64
                            || (mode == VerifyMode::Valid && val.tag() == TAG_EXTERNAL_VALUE)
                    }
                    0xa0 | 0xa1 => val.tag() == TAG_FLOAT,
                    0xa2 => is_assignable(val, StackType::OBJ_REF, mode),
                    0xa4 => {
                        let tok = metadata::tokens(&i)?.last().ok_or(Error::Operand)?;
                        let expected = env.resolve_type_token(tok.value)?;
                        is_assignable(val, expected, mode)
                    }
                    _ => unreachable!(),
                };
                if !ok {
                    return Err(Error::Invalid);
                }
            }
            0xa5 => {
                let tok = metadata::tokens(&i)?.last().ok_or(Error::Operand)?;
                let v = pop_work(w.work, &mut sp)?;
                if !is_ref_like(v) {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, env.resolve_type_token(tok.value)?)?;
            }
            0xc2 => {
                let v = pop_work(w.work, &mut sp)?;
                if v.tag() != TAG_TYPED_BY_REF {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::BY_REF)?;
            }
            0xc3 => {
                let v = pop_work(w.work, &mut sp)?;
                if v.tag() != TAG_FLOAT {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::FLOAT)?;
            }
            0xc6 => {
                let addr = pop_work(w.work, &mut sp)?;
                if !is_indir_addr(addr, mode) {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::TYPED_BY_REF)?;
            }
            0xd0 => {
                let tok = metadata::tokens(&i)?.last().ok_or(Error::Operand)?;
                push_work(w.work, &mut sp, env.runtime_handle(tok)?)?;
            }
            0xdc => {
                if sp != 0
                    || !matches!(
                        innermost_region(body, at, true).map(|r| r.kind),
                        Some(RegionKind::Handler(Handler::Finally | Handler::Fault))
                    )
                {
                    return Err(Error::Invalid);
                }
                ends_path = true;
            }
            0xfe1a => {
                if !matches!(
                    innermost_region(body, at, false).map(|r| r.kind),
                    Some(RegionKind::Handler(Handler::Catch(_) | Handler::Filter(_)))
                ) {
                    return Err(Error::Invalid);
                }
                ends_path = true;
            }
            0xdd | 0xde => {
                sp = 0;
                clears_stack = true;
            }
            0xfe00 => push_work(w.work, &mut sp, env.runtime_arg_handle()?)?,
            0xfe01..=0xfe05 => {
                let b = pop_work(w.work, &mut sp)?;
                let a = pop_work(w.work, &mut sp)?;
                check_cmp(i.code, a, b, mode)?;
                push_work(w.work, &mut sp, StackType::INT32)?;
            }
            0xfe06 => push_work(w.work, &mut sp, StackType::PTR)?,
            0xfe07 => {
                let v = pop_work(w.work, &mut sp)?;
                if !is_ref_like(v)
                    && !(mode == VerifyMode::Valid && matches!(v.tag(), TAG_PTR | TAG_NATIVE_INT))
                {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::PTR)?;
            }
            0xfe0f => {
                let size = pop_work(w.work, &mut sp)?;
                if !is_int_or_ext(size, mode) {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, StackType::NATIVE_INT)?;
            }
            0xfe11 => {
                let v = pop_work(w.work, &mut sp)?;
                if !is_int_or_ext(v, mode) {
                    return Err(Error::Invalid);
                }
                let Some(r) = innermost_region(body, at, true) else {
                    return Err(Error::Invalid);
                };
                if r.kind != RegionKind::Filter || next != r.end {
                    return Err(Error::Invalid);
                }
                ends_path = true;
            }
            0xfe15 => {
                let addr = pop_work(w.work, &mut sp)?;
                if !is_indir_addr(addr, mode) {
                    return Err(Error::Invalid);
                }
            }
            0xfe17 => {
                let size = pop_work(w.work, &mut sp)?;
                let src = pop_work(w.work, &mut sp)?;
                let dst = pop_work(w.work, &mut sp)?;
                if !is_int_or_ext(size, mode)
                    || !is_indir_addr(src, mode)
                    || !is_indir_addr(dst, mode)
                {
                    return Err(Error::Invalid);
                }
            }
            0xfe18 => {
                let size = pop_work(w.work, &mut sp)?;
                let val = pop_work(w.work, &mut sp)?;
                let addr = pop_work(w.work, &mut sp)?;
                if !is_int_or_ext(size, mode)
                    || !is_int_or_ext(val, mode)
                    || !is_indir_addr(addr, mode)
                {
                    return Err(Error::Invalid);
                }
            }
            0xfe1c => push_work(w.work, &mut sp, StackType::INT32)?,
            0xfe1d => {
                let v = pop_work(w.work, &mut sp)?;
                if v.tag() != TAG_TYPED_BY_REF {
                    return Err(Error::Invalid);
                }
                push_work(w.work, &mut sp, env.runtime_type_handle()?)?;
            }
            0xf000..=0xf0ff => {
                let desc = mono::operator(p, i.code as u8).ok_or(Error::Invalid)?;
                let (pop, push) = desc.stack.ok_or(Error::Context)?;
                for _ in 0..pop {
                    let _ = pop_work(w.work, &mut sp)?;
                }
                let out = match desc.operation {
                    mono::Operation::Cisinst
                    | mono::Operation::Ccastclass
                    | mono::Operation::Newobj
                    | mono::Operation::Lddomain => StackType::OBJ_REF,
                    _ => StackType::NATIVE_INT,
                };
                for _ in 0..push {
                    push_work(w.work, &mut sp, out)?;
                }
                if desc.flow == Flow::Return || desc.flow == Flow::Trap {
                    ends_path = true;
                }
            }
            _ => return Err(Error::Invalid),
        }

        if clears_stack {
            sp = 0;
        }
        let is_leave = matches!(i.code, 0xdd | 0xde);
        if !ends_path {
            if let Operand::Target(t) = i.operands[0] {
                let dst = u32::try_from(t).map_err(|_| Error::Invalid)?;
                if dst as usize >= code.len() {
                    return Err(Error::Invalid);
                }
                if is_leave {
                    check_leave_edge(body, at, dst)?;
                } else {
                    check_normal_edge(body, at, dst)?;
                }
                w.seed_from_work(dst, sp, mode)?;
            } else if is_leave {
                return Err(Error::Operand);
            }
            if i.code == 0x45 {
                for t in crate::switch_targets(&i)? {
                    let dst = u32::try_from(t).map_err(|_| Error::Invalid)?;
                    if dst as usize >= code.len() {
                        return Err(Error::Invalid);
                    }
                    check_normal_edge(body, at, dst)?;
                    w.seed_from_work(dst, sp, mode)?;
                }
            }
            if !is_leave && matches!(i.flow, Flow::Next | Flow::Call | Flow::Conditional) {
                if next as usize >= code.len() {
                    return Err(Error::Invalid);
                }
                check_normal_edge(body, at, next)?;
                w.seed_from_work(next, sp, mode)?;
            }
        }
    }

    Ok(map)
}
