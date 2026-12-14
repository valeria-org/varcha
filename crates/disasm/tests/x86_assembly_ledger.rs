//! Per-form x86 assembly ledger for release gate A6.
//!
//! ASSEMBLY.psv lists every form ID of the dialect profiles in each mode,
//! as EFFECTS.psv does, with the request that reaches it by name. A row is
//! `scalar`, `vector` or `knc` with the selector, operand shape and the
//! operand variant or option that the request needs, `moffs` for the
//! explicit accumulator constructor, `layout` for a long branch that block
//! layout widens from the selected short form, or `exact` with the reason
//! why only the form ID reaches it.
//!
//! The ordinary test replays each recorded request on the representative
//! of its shape and requires the same form after encoding and decoding.
//! For an `exact` row it requires the stated reason: selection by the same
//! name and operands emits an equivalent instruction under another form ID
//! (`alias`), the same form without a redundant REX2 prefix (`rex2`), or
//! there is no published name (`unnamed`). Every row is then emitted
//! through the typed block assembler, laid out, decoded and compared. The
//! ignored release-mode sweep enumerates `forms` for every dialect, searches
//! the requests in a fixed order and requires the same ledger. Set
//! VARCHA_BLESS to a path to write a regenerated ledger.
#![cfg(all(feature = "x86", feature = "asm", feature = "alloc"))]
use std::collections::{BTreeMap, BTreeSet};
use varcha::x86::{Mnemonic::*, Modifiers as M, *};
use varcha::{Instruction, Operand, Operand::*, Profile};

const LEDGER: &str = include_str!("../../../backends/x86/ASSEMBLY.psv");
const HEADER: &str = "mode|form|dialect|mnemonic|route|shape|selector|request";

/// The dialect profiles of the opinfo round trip, in priority order.
fn dialects(mode: u32) -> Vec<(&'static str, Profile)> {
    let mut base = DEFAULT;
    base.mode = mode;
    let hi = |p: Profile, bits| p.with_extensions_hi(p.extensions_hi | bits);
    let mut out = vec![
        ("default", base),
        ("mpx", hi(base, MPX)),
        ("reserved-nop", hi(base, FORCE_RESERVED_NOP)),
        ("historical", hi(base, HISTORICAL | OLD_FPU | MOV_TR)),
        (
            "amd",
            hi(
                base.with_options(base.options | AMD_BRANCHES | AMD_PREFETCH)
                    .with_extensions(base.extensions | ALT_MOV_CR8 | SHORT_UD0),
                AMD_SEGMENT_LOAD,
            ),
        ),
        ("no-hints", hi(base, NO_PAUSE | NO_WBNOINVD)),
    ];
    if mode != 64 {
        out.push(("cyrix", hi(base, CYRIX | CYRIX_DMI | CYRIX_SMINT_0F7E)));
        out.push(("p5", hi(base, P5_REP)));
    }
    if mode == 16 {
        out.push((
            "early",
            base.with_extensions_2(base.extensions_2 | EARLY_16),
        ));
    }
    if mode == 64 {
        out.push(("knc", KNIGHTS_CORNER));
    }
    out
}

const SHAPES: [(OperandShape, &str); 2] = [
    (OperandShape::Register, "reg"),
    (OperandShape::Memory, "mem"),
];

/// Lookup tables built once: the vector index and the scalar selector
/// names. A display name also reaches its opcode-qualified selectors,
/// which extend it with a suffix, such as `sal_r6` or `reservednop_0f18`.
struct Catalog {
    vector: VectorIndexStorage,
    scalar: Vec<(&'static str, Mnemonic)>,
}

impl Catalog {
    fn new() -> Box<Self> {
        let mut c = Box::new(Self {
            vector: VectorIndexStorage::empty(),
            scalar: mnemonics().collect(),
        });
        c.vector.get_or_build().unwrap();
        c
    }
    fn vector(&self, name: &str) -> Option<VectorMnemonic> {
        self.vector.get().unwrap().named(name).ok()
    }
    fn scalar(&self, name: &str) -> Vec<(String, Mnemonic)> {
        let mut out = Vec::new();
        if let Ok(m) = Mnemonic::named(name) {
            out.push((name.to_string(), m));
        }
        let qualified = self.scalar.iter().map(|&(n, m)| (n, m)).chain(
            ["pmulhrw_cyrix", "smint_0f7e"]
                .into_iter()
                .map(|n| (n, Mnemonic::named(n).unwrap())),
        );
        for (n, m) in qualified {
            if n.len() > name.len()
                && n[..name.len()].eq_ignore_ascii_case(name)
                && !out.iter().any(|(_, x)| *x == m)
            {
                out.push((n.to_string(), m));
            }
        }
        out
    }
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Scalar(Mnemonic, M),
    Vector(VectorMnemonic, VectorOptions),
    Knc(MvexOptions),
    Moffs(u8),
}

/// One request by name. `tier` orders the search: plain requests first,
/// then options, qualified selectors and operand variants.
#[derive(Clone, Debug)]
struct Request {
    /// The representative's profile: the dialect with every CPU feature.
    profile: Profile,
    tier: u8,
    shape: &'static str,
    selector: String,
    label: String,
    kind: Kind,
    args: Vec<Operand<'static>>,
}

fn own(o: Operand<'_>) -> Operand<'static> {
    match o {
        Reg(r) => Reg(r),
        Imm(v) => Imm(v),
        Signed(v) => Signed(v),
        Mem(m) => Mem(m),
        Target(t) => Target(t),
        Operand::None => Operand::None,
        other => panic!("unexpected operand {other:?}"),
    }
}

/// Operand variants that change the encoding a selector prefers: wider
/// immediates defeat the sign-extended byte and count-of-one forms, and
/// extended registers need REX2, EVEX or a three-byte VEX.
fn variants(i: &Instruction<'_>) -> Vec<(u8, String, Vec<Operand<'static>>)> {
    let base: Vec<Operand<'static>> = i.operands().iter().map(|&o| own(o)).collect();
    let mut out = vec![(0, "-".to_string(), base.clone())];
    for (label, value) in [("imm", 0x80u64), ("imm64", 0x12_3456_789a)] {
        let mut x = base.clone();
        let mut any = false;
        for o in &mut x {
            if matches!(o, Imm(_) | Signed(_)) {
                *o = Imm(value);
                any = true;
            }
        }
        if any {
            out.push((3, label.to_string(), x));
        }
    }
    if i.profile.mode != 64 {
        return out;
    }
    let high_gpr = |id: u16| -> Option<u16> {
        let r = Register::from_id(id).ok()?;
        ((1..=128).contains(&id) && r.index() < 16)
            .then(|| Register::gpr(r.index() + 16, r.bits()).unwrap().id())
    };
    let high_vector = |id: u16, add: u8| -> Option<u16> {
        let r = Register::from_id(id).ok()?;
        if !(133..=228).contains(&id) || r.index() >= 8 {
            return Option::None;
        }
        let n = r.index() + add;
        Some(
            match r.bits() {
                128 => Register::xmm(n),
                256 => Register::ymm(n),
                _ => Register::zmm(n),
            }
            .unwrap()
            .id(),
        )
    };
    let mut all = base.clone();
    let mut any = false;
    for o in &mut all {
        match o {
            Reg(r) => {
                if let Some(h) = high_gpr(*r) {
                    *r = h;
                    any = true;
                }
            }
            Mem(m) => {
                for slot in [&mut m.base, &mut m.index] {
                    if let Some(h) = high_gpr(*slot) {
                        *slot = h;
                        any = true;
                    }
                }
            }
            _ => {}
        }
    }
    if any {
        out.push((4, "egpr".to_string(), all));
    }
    for k in 0..base.len() {
        let mut x = base.clone();
        let changed = match &mut x[k] {
            Reg(r) => high_gpr(*r).map(|h| *r = h).is_some(),
            Mem(m) => high_gpr(m.base).map(|h| m.base = h).is_some(),
            _ => false,
        };
        if changed {
            out.push((4, format!("egpr@{k}"), x));
        }
    }
    for k in 0..base.len() {
        for add in [8u8, 16] {
            let mut x = base.clone();
            if let Reg(r) = &mut x[k]
                && let Some(h) = high_vector(*r, add)
            {
                *r = h;
                out.push((4, format!("v{add}@{k}"), x));
            }
        }
    }
    out
}

fn width_flag(bits: u16) -> M {
    match bits {
        16 => M::BRANCH16,
        32 => M::BRANCH32,
        64 => M::BRANCH64,
        _ => M::NONE,
    }
}

/// The emission options of a representative that a caller states
/// explicitly: APX controls, hints, stack and branch widths, address size
/// and segment overrides. Compare the census reconstruction.
fn choices(i: &Instruction<'_>, op: Mnemonic) -> M {
    let mut flags = M::NONE;
    let mods = i.modifiers;
    for (bit, flag) in [(NF, M::NF), (ZU, M::ZU), (LOCK, M::LOCK)] {
        if mods & bit != 0 {
            flags = flags | flag;
        }
    }
    if let Some((_, dfv)) = conditional_compare(i) {
        flags = flags | M::default_flags(dfv).unwrap();
    }
    if let Some(hint) = hle(i) {
        flags = flags
            | match hint {
                Hle::Xacquire => M::XACQUIRE,
                Hle::Xrelease => M::XRELEASE,
            };
    }
    if has_bnd_prefix(i) {
        flags = flags | M::BND;
    }
    let embedded = matches!(op, Nop | Xchg) && matches!(i.code & 0x3ff, 0x90 | 0x290);
    if (embedded || matches!(op, StringForm(..) | Ret | PadLock(_))) && mods & HINT_F3 != 0 {
        flags = flags | M::REP;
    }
    if (embedded || matches!(op, StringForm(..))) && mods & HINT_F2 != 0 {
        flags = flags | M::REPNE;
    }
    if matches!(op, Push | Pop | Pushf | Popf | Leave | Enter) {
        flags = flags
            | match width(i) {
                16 => M::STACK16,
                32 => M::STACK32,
                64 => M::STACK64,
                _ => M::NONE,
            };
    }
    if matches!(op, Descriptor(_))
        && matches!(i.operands[0], Mem(_))
        && matches!((i.profile.mode, width(i)), (16, 32) | (32 | 64, 16))
    {
        flags = flags | M::OPERAND_OVERRIDE;
    }
    if matches!(i.operands[0], Target(_)) && op != Jmpabs {
        if width(i) > 8 && matches!(op, Jmp | Jcc(_)) {
            flags = flags | M::NEAR;
        }
        let bits = if op == Xbegin {
            width(i)
        } else {
            u16::from(branch_bits(i.profile, (width(i) / 8) as u8, mods))
        };
        flags = flags | width_flag(bits);
    }
    if (matches!(op, CallFar | JmpFar | Historical(HistoricalOp::Jmpe))
        && matches!(i.operands[0], Imm(_)))
        || matches!(op, Retf | Ret)
    {
        flags = flags | width_flag(width(i));
    }
    let sized = matches!(op, Fixed(o) if o.address_sized())
        || matches!(
            op,
            StringForm(..) | Xlatb | PadLock(_) | Loop | Loopne | Loope
        )
        || i.operands()
            .iter()
            .any(|o| matches!(o, Mem(x) if x.base == 0 && x.index == 0));
    if sized && mods & ADDR_OVERRIDE != 0 {
        flags = flags | M::ADDRESS_OVERRIDE;
    }
    let implicit = matches!(
        op,
        Xlatb
            | Fixed(Fixed01::Monitor | Fixed01::Monitorx | Fixed01::Clzero)
            | StateForm(StateOp::Umonitor)
            | StringForm(
                StringOp::Movs | StringOp::Cmps | StringOp::Lods | StringOp::Outs,
                _
            )
    );
    let memory = op != Lea && i.operands().iter().any(|o| matches!(o, Mem(_)));
    flags
        | match ((mods & SEGMENT_MASK) >> 8, op) {
            (0x3e, Call | Jmp) if matches!(i.operands[0], Mem(_) | Reg(_)) => M::NOTRACK,
            (0x3e, Jcc(_)) => M::HINT_TAKEN,
            (0x2e, Jcc(_)) => M::HINT_NOT_TAKEN,
            (seg, _) if seg != 0 && (memory || implicit) => match seg {
                0x26 => M::ES,
                0x2e => M::CS,
                0x36 => M::SS,
                0x3e => M::DS,
                0x64 => M::FS,
                0x65 => M::GS,
                _ => M::NONE,
            },
            _ => M::NONE,
        }
}

/// Every request by name for one representative, in search order.
fn requests(c: &Catalog, i: &Instruction<'_>, shape: &'static str) -> Vec<Request> {
    let mut out = Vec::new();
    let vars = variants(i);
    let push = |out: &mut Vec<Request>, tier, selector: &str, label: String, kind, args| {
        out.push(Request {
            profile: i.profile,
            tier,
            shape,
            selector: selector.to_string(),
            label,
            kind,
            args,
        })
    };
    if knc_form(i).is_some() {
        let options = mvex_options(i).unwrap_or_default();
        push(
            &mut out,
            0,
            i.mnemonic,
            "-".into(),
            Kind::Knc(options),
            vars[0].2.clone(),
        );
        return out;
    }
    if VectorCandidate::from_code(i.code).is_some() {
        let Some(op) = c.vector(i.mnemonic) else {
            return out;
        };
        let of = VectorOptions::of(i).unwrap_or_default();
        let auto = VectorOptions {
            prefix: VectorPrefix::Auto,
            bits: 0,
            ..of
        };
        for (tier, label, args) in &vars {
            for (extra, options) in [(0, auto), (1, of)] {
                let name = if extra == 0 {
                    label.clone()
                } else if label == "-" {
                    "options".to_string()
                } else {
                    format!("{label}+options")
                };
                push(
                    &mut out,
                    tier + extra,
                    i.mnemonic,
                    name,
                    Kind::Vector(op, options),
                    args.clone(),
                );
            }
        }
        return out;
    }
    if i.mnemonic == "mov" && (0xa0..=0xa3).contains(&(i.code & 0x3ff)) {
        let bits = address_bits(i.profile, i.modifiers);
        push(
            &mut out,
            2,
            "mov_moffs",
            "-".into(),
            Kind::Moffs(bits),
            vars[0].2.clone(),
        );
    }
    for (rank, (selector, op)) in c.scalar(i.mnemonic).into_iter().enumerate() {
        let op = match op {
            Call if far_offset_bits(i).is_some() => CallFar,
            Jmp if far_offset_bits(i).is_some() => JmpFar,
            other => other,
        };
        let flags = choices(i, op);
        for (tier, label, args) in &vars {
            for (extra, name) in [
                (M::NONE, ""),
                (M::FULL_IMMEDIATE, "full"),
                (M::EVEX, "evex"),
            ] {
                let tier = tier + u8::from(!name.is_empty()) + if rank > 0 { 2 } else { 0 };
                let label = match (label.as_str(), name) {
                    (l, "") => l.to_string(),
                    ("-", n) => n.to_string(),
                    (l, n) => format!("{l}+{n}"),
                };
                push(
                    &mut out,
                    tier,
                    &selector,
                    label,
                    Kind::Scalar(op, flags | extra),
                    args.clone(),
                );
            }
        }
    }
    out
}

fn run(r: &Request) -> varcha::Result<Instruction<'static>> {
    let p = r.profile;
    match r.kind {
        Kind::Scalar(op, flags) => select(p, op, &r.args, flags),
        Kind::Vector(op, options) => select_vector(p, op, &r.args, options),
        Kind::Knc(options) => select_knc(p, &r.selector, &r.args, options),
        Kind::Moffs(bits) => mov_moffs(p, r.args[0], r.args[1], bits),
    }
}

/// Encode at the representative's IP and decode the result.
fn decoded(i: &Instruction<'_>) -> varcha::Result<Instruction<'static>> {
    let mut out = [0u8; 15];
    let n = encode(i, i.ip, &mut out)?;
    let (d, _) = decode_fields(i.profile, &out[..n], i.ip, true)?;
    assert!(d.available, "{d:?}");
    Ok(detach(&d))
}

fn detach(d: &Instruction<'_>) -> Instruction<'static> {
    Instruction {
        bytes: &[],
        operands: d.operands.map(own),
        ..*d
    }
}

fn reaches(r: &Request, code: u32) -> bool {
    run(r)
        .and_then(|i| decoded(&i))
        .is_ok_and(|d| d.code == code)
}

/// Operands that differ only in a register's width spelling are the same
/// register field, as in the decoded and native ARPL forms.
fn logical(o: Operand<'_>) -> Operand<'_> {
    match o {
        Reg(r @ 1..=128) => Reg((r - 1) % 32),
        Signed(v) if v >= 0 => Imm(v as u64),
        other => other,
    }
}

fn equivalent(a: &Instruction<'_>, b: &Instruction<'_>) -> bool {
    a.mnemonic == b.mnemonic
        && a.operands().len() == b.operands().len()
        && a.operands()
            .iter()
            .zip(b.operands())
            .all(|(&x, &y)| logical(x) == logical(y))
}

#[derive(Debug, PartialEq, Eq)]
struct Route {
    route: &'static str,
    shape: &'static str,
    selector: String,
    request: String,
}

impl Route {
    fn row(&self, mode: u32, code: u32, dialect: &str, name: &str) -> String {
        format!(
            "{mode}|{code:08x}|{dialect}|{name}|{}|{}|{}|{}",
            self.route, self.shape, self.selector, self.request
        )
    }
}

fn route_of(r: &Request) -> &'static str {
    match r.kind {
        Kind::Scalar(..) => "scalar",
        Kind::Vector(..) => "vector",
        Kind::Knc(_) => "knc",
        Kind::Moffs(_) => "moffs",
    }
}

fn representatives(p: Profile, code: u32) -> Vec<(&'static str, Instruction<'static>)> {
    SHAPES
        .iter()
        .filter_map(|&(shape, name)| Some((name, representative(p, code, shape).ok()?)))
        .collect()
}

/// The requests of both shapes in search order.
fn ordered(c: &Catalog, reps: &[(&'static str, Instruction<'static>)]) -> Vec<Request> {
    let mut all: Vec<Request> = reps
        .iter()
        .flat_map(|(shape, i)| requests(c, i, shape))
        .collect();
    all.sort_by_key(|r| r.tier);
    all
}

/// Search the requests in tier order. This is the derivation the ledger
/// records for a form that a request reaches.
fn derive(c: &Catalog, p: Profile, code: u32) -> (Option<Route>, &'static str) {
    let reps = representatives(p, code);
    assert!(!reps.is_empty(), "{code:08x}: no representative");
    let name = reps[0].1.mnemonic;
    let found = ordered(c, &reps)
        .into_iter()
        .find(|r| reaches(r, code))
        .map(|r| Route {
            route: route_of(&r),
            shape: r.shape,
            selector: r.selector.clone(),
            request: r.label,
        });
    (found, name)
}

const REX2_BIT: u32 = (REX2 as u32) << 18;

/// Explain why only the form ID reaches a form. `selectable` reports
/// whether a request reaches another form of the same mode.
fn exact_reason(
    c: &Catalog,
    p: Profile,
    code: u32,
    reps: &[(&'static str, Instruction<'static>)],
    selectable: impl Fn(u32) -> bool,
) -> Route {
    let (shape, i) = &reps[0];
    let original = decoded(i).unwrap();
    if long_branch(i).is_some_and(|d| d.code == code) {
        return Route {
            route: "layout",
            shape,
            selector: i.mnemonic.to_string(),
            request: "far-target".into(),
        };
    }
    // A REX2 prefix without an extended register field: the same form
    // without it is selectable and decodes to the same operands.
    if code & REX2_BIT != 0 && selectable(code & !REX2_BIT) {
        let plain = representatives(p, code & !REX2_BIT);
        let (_, j) = plain
            .iter()
            .find(|(s, _)| s == shape)
            .unwrap_or_else(|| panic!("{code:08x}: no {shape} sibling"));
        let sibling = decoded(j).unwrap();
        assert!(
            equivalent(&sibling, &original),
            "{code:08x}: {sibling:?} is not equivalent to {original:?}"
        );
        return Route {
            route: "exact",
            shape,
            selector: i.mnemonic.to_string(),
            request: "rex2".into(),
        };
    }
    // Otherwise selection by the same name and operands must emit an
    // equivalent instruction under another form ID.
    let first = ordered(c, &reps[..1])
        .into_iter()
        .find_map(|r| Some((run(&r).and_then(|s| decoded(&s)).ok()?, r)));
    let Some((sibling, r)) = first else {
        assert!(
            knc_form(i).is_some() && i.mnemonic == "undoc",
            "{code:08x} {i:?}: no request selects anything"
        );
        return Route {
            route: "exact",
            shape,
            selector: "-".into(),
            request: "unnamed".into(),
        };
    };
    assert!(
        equivalent(&sibling, &original),
        "{code:08x}: {sibling:?} is not equivalent to {original:?}"
    );
    Route {
        route: "exact",
        shape,
        selector: r.selector,
        request: "alias".into(),
    }
}

/// A short mask branch that layout widens. Assemble a far destination.
fn long_branch(i: &Instruction<'_>) -> Option<Instruction<'static>> {
    let p = i.profile;
    let target = i.operands().iter().position(|o| matches!(o, Target(_)))?;
    let mut args: Vec<Operand<'static>> = i.operands().iter().map(|&o| own(o)).collect();
    args[target] = Target(i.ip + 0x1_0000);
    let mut asm = Assembler::new(p).ok()?;
    if knc_form(i).is_some() {
        asm.emit_knc(i.mnemonic, &args, mvex_options(i).unwrap_or_default())
            .ok()?;
    } else {
        return Option::None;
    }
    let out = asm.assemble(i.ip).ok()?;
    let (d, _) = decode_fields(p, &out.bytes, i.ip, true).ok()?;
    (d.bytes.len() == out.bytes.len()).then(|| detach(&d))
}

/// Emit one row through the typed block assembler, lay it out at the
/// representative's address, decode the bytes and return the form.
fn assemble(c: &Catalog, p: Profile, code: u32, route: &Route) -> u32 {
    let reps = representatives(p, code);
    let (_, i) = reps
        .iter()
        .find(|(s, _)| *s == route.shape)
        .unwrap_or_else(|| panic!("{code:08x}: no {} representative", route.shape));
    if route.route == "layout" {
        return long_branch(i).unwrap().code;
    }
    let p = i.profile;
    let mut asm = Assembler::new(p).unwrap();
    if route.route == "exact" {
        asm.exact(i).unwrap();
    } else {
        let r = requests(c, i, route.shape)
            .into_iter()
            .find(|r| r.selector == route.selector && r.label == route.request)
            .unwrap_or_else(|| panic!("{code:08x}: no request {route:?}"));
        match r.kind {
            Kind::Scalar(op, flags) => asm.emit(op, r.args.as_slice(), flags),
            Kind::Vector(op, options) => asm.emit_vector(op, &r.args, options),
            Kind::Knc(options) => asm.emit_knc(&r.selector, &r.args, options),
            Kind::Moffs(_) => asm.exact(&run(&r).unwrap()),
        }
        .unwrap_or_else(|e| panic!("{code:08x} {route:?}: {e}"));
    }
    let out = asm
        .assemble(i.ip)
        .unwrap_or_else(|e| panic!("{code:08x} {route:?}: {e}"));
    let (d, _) = decode_fields(p, &out.bytes, i.ip, true).unwrap();
    assert_eq!(d.bytes.len(), out.bytes.len(), "{code:08x}");
    assert!(d.available, "{code:08x}");
    d.code
}

fn parse(line: &str) -> (u32, u32, &str, &str, Route) {
    let f: Vec<&str> = line.split('|').collect();
    assert_eq!(f.len(), 8, "{line}");
    let shape = SHAPES
        .iter()
        .find(|(_, s)| *s == f[5])
        .unwrap_or_else(|| panic!("{line}"))
        .1;
    let route = ["scalar", "vector", "knc", "moffs", "layout", "exact"]
        .into_iter()
        .find(|r| *r == f[4])
        .unwrap_or_else(|| panic!("unknown route {line}"));
    (
        f[0].parse().unwrap(),
        u32::from_str_radix(f[1], 16).unwrap(),
        f[2],
        f[3],
        Route {
            route,
            shape,
            selector: f[6].into(),
            request: f[7].into(),
        },
    )
}

#[test]
fn every_form_is_selected_or_explained_and_assembles() {
    let c = Catalog::new();
    let mut lines = LEDGER.lines();
    assert_eq!(lines.next(), Some(HEADER));
    let mut totals: BTreeMap<(u32, String), usize> = BTreeMap::new();
    let selectable: BTreeSet<(u32, u32)> = LEDGER
        .lines()
        .skip(1)
        .map(parse)
        .filter(|(.., r)| r.route != "exact")
        .map(|(mode, code, ..)| (mode, code))
        .collect();
    for line in lines {
        let (mode, code, dialect, name, route) = parse(line);
        let (_, p) = *dialects(mode)
            .iter()
            .find(|(n, _)| *n == dialect)
            .unwrap_or_else(|| panic!("unknown dialect {line}"));
        let reps = representatives(p, code);
        let (_, i) = reps
            .iter()
            .find(|(s, _)| *s == route.shape)
            .unwrap_or_else(|| panic!("no representative {line}"));
        assert_eq!(reps[0].1.mnemonic, name, "{line}");
        match route.route {
            "exact" => {
                // Recompute the reason from the same evidence the sweep uses.
                let reason = exact_reason(&c, p, code, &reps, |x| selectable.contains(&(mode, x)));
                assert_eq!(reason, route, "{line}");
            }
            "layout" => assert_eq!(long_branch(i).map(|d| d.code), Some(code), "{line}"),
            _ => {
                let r = requests(&c, i, route.shape)
                    .into_iter()
                    .find(|r| r.selector == route.selector && r.label == route.request)
                    .unwrap_or_else(|| panic!("no such request {line}"));
                assert_eq!(route_of(&r), route.route, "{line}");
                let chosen = run(&r).unwrap_or_else(|e| panic!("{e:?} {line}"));
                assert_eq!(decoded(&chosen).unwrap().code, code, "{line}");
            }
        }
        assert_eq!(assemble(&c, p, code, &route), code, "{line}");
        let class = match route.route {
            "exact" => format!("exact {}", route.request),
            r => r.to_string(),
        };
        *totals.entry((mode, class)).or_default() += 1;
    }
    eprintln!("{totals:#?}");
    let forms: usize = totals.values().sum();
    assert_eq!(forms, 17_402);
}

#[test]
#[ignore = "release-mode walk of every form of every dialect"]
fn ledger_lists_every_form() {
    let c = Catalog::new();
    let mut rows = Vec::new();
    for mode in [16, 32, 64] {
        let mut seen = BTreeSet::new();
        for (dialect, p) in dialects(mode) {
            for code in forms(p) {
                if seen.insert(code) {
                    rows.push((mode, code, dialect, p));
                }
            }
        }
    }
    rows.sort_by_key(|&(mode, code, ..)| (mode, code));
    let derived: Vec<_> = rows
        .iter()
        .map(|&(_, code, _, p)| derive(&c, p, code))
        .collect();
    let selectable: BTreeSet<(u32, u32)> = rows
        .iter()
        .zip(&derived)
        .filter(|(_, (r, _))| r.is_some())
        .map(|(&(mode, code, ..), _)| (mode, code))
        .collect();
    let mut text = String::from(HEADER);
    for (&(mode, code, dialect, p), (route, name)) in rows.iter().zip(derived) {
        let route = route.unwrap_or_else(|| {
            let reps = representatives(p, code);
            exact_reason(&c, p, code, &reps, |x| selectable.contains(&(mode, x)))
        });
        text.push('\n');
        text.push_str(&route.row(mode, code, dialect, name));
    }
    text.push('\n');
    if let Some(path) = std::env::var_os("VARCHA_BLESS") {
        std::fs::write(path, &text).unwrap();
        return;
    }
    assert!(
        text == LEDGER.replace("\r\n", "\n"),
        "ASSEMBLY.psv is stale"
    );
}
