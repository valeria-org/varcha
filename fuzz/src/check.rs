//! Per-input checks: every Varcha API on the input must not panic and must
//! agree with itself; the first instruction is compared with the reference
//! decoders; recognized instructions go through encode and listing round
//! trips.
use crate::classify::{self, Facts};
use crate::llvm::{Disasm, Llvm};
use crate::oracle::{self, Verdict};
use crate::sink::{AsmItem, Sink, SoftItem, hex};
use varcha::printing::{Options, Part, Printer, Radix, Reference, ReferenceKind, Symbol};
use varcha::{Checkpoint, Error, Instruction, Profile, State, Summary, Syntax, Target};
use varcha::{arm, x86};

pub const SYNTAXES: [Syntax; 6] = [
    Syntax::Default,
    Syntax::Intel,
    Syntax::Gas,
    Syntax::Nasm,
    Syntax::Masm,
    Syntax::Fast,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    X86,
    A64,
    A32,
    T32,
    Riscv32,
    Riscv64,
}

impl Family {
    #[allow(dead_code)]
    pub fn name(self) -> &'static str {
        match self {
            Family::X86 => "x86",
            Family::A64 => "a64",
            Family::A32 => "a32",
            Family::T32 => "t32",
            Family::Riscv32 => "rv32",
            Family::Riscv64 => "rv64",
        }
    }
}

/// Per-worker state. Decoders and LLVM contexts are not shared.
pub struct Ctx {
    pub family: Family,
    pub mode: u32,
    pub profile: Profile,
    pub llvm: Disasm,
    /// AT&T-syntax LLVM disassembler (x86 only), for listing checks.
    pub llvm_att: Option<Disasm>,
    pub x86c: Option<x86::CompactDecoder>,
    pub a64c: Option<arm::CompactDecoder>,
    /// Intel XED in the same machine mode (x86 only, when enabled).
    pub xed: Option<crate::xed::Xed>,
    pub reassemble: bool,
}

/// The A64 profile used for differential work: every optional A64
/// feature bit that `check_profile` accepts, except the ones that remove
/// architecture (NO_FP, NO_ASIMD), change byte order or select vendor
/// encodings that LLVM's `+all` does not include.
pub fn a64_all() -> Profile {
    let mut options = 0u64;
    let excluded = arm::NO_FP | arm::NO_ASIMD | arm::APPLE_M1_SYS | arm::APPLE_AMX;
    for bit in 0..64 {
        let b = 1u64 << bit;
        if b & excluded == 0 && arm::check_profile(arm::A64.with_options(options | b)).is_ok() {
            options |= b;
        }
    }
    let mut ext = 0u64;
    for bit in 0..64 {
        let b = 1u64 << bit;
        if arm::check_profile(arm::A64.with_options(options).with_extensions(ext | b)).is_ok() {
            ext |= b;
        }
    }
    arm::A64.with_options(options).with_extensions(ext)
}

pub fn x86_profile(mode: u32) -> Profile {
    let p = varcha::presets(Target::X86);
    let name = match mode {
        16 => "x86-16",
        32 => "x86-32",
        _ => "x86-64",
    };
    p.iter().find(|(n, _)| *n == name).unwrap().1
}

impl Ctx {
    pub fn new(family: Family, mode: u32, reassemble: bool) -> Result<Self, String> {
        let (profile, kind) = match family {
            Family::X86 => (x86_profile(mode), Llvm::for_x86(mode)),
            Family::A64 => (a64_all(), Llvm::AArch64),
            Family::A32 => (arm::A32, Llvm::Arm32),
            Family::T32 => (arm::THUMB, Llvm::Thumb32),
            Family::Riscv32 => (crate::check_riscv::all_profile(false, 0), Llvm::Riscv32),
            Family::Riscv64 => (crate::check_riscv::all_profile(true, 0), Llvm::Riscv64),
        };
        Ok(Self {
            family,
            mode,
            profile,
            llvm: Disasm::new(kind)?,
            llvm_att: if family == Family::X86 {
                Some(Disasm::with_variant(kind, false)?)
            } else {
                None
            },
            x86c: (family == Family::X86).then(|| x86::CompactDecoder::new(profile).unwrap()),
            a64c: (family == Family::A64).then(|| arm::CompactDecoder::new(profile).unwrap()),
            xed: if family == Family::X86 && crate::xed::enabled() {
                Some(crate::xed::Xed::new(mode)?)
            } else {
                None
            },
            reassemble,
        })
    }
}

/// Decode `bytes` at `ip` and describe the result (for evidence).
pub fn describe_bytes(ctx: &Ctx, bytes: &[u8], ip: u64) -> String {
    outcome(&varcha::step(
        ctx.profile,
        bytes,
        ip,
        State::default(),
        true,
    ))
}

pub fn describe(i: &Instruction<'_>) -> String {
    let text = varcha::format_owned(i, Syntax::Intel).unwrap_or_else(|e| format!("<{e}>"));
    format!(
        "{} [code {:#x} mods {:#x} avail {} len {}]",
        text,
        i.code,
        i.modifiers,
        i.available,
        i.bytes.len()
    )
}

pub(crate) fn outcome(r: &varcha::Result<(Instruction<'_>, State)>) -> String {
    match r {
        Ok((i, _)) => describe(i),
        Err(e) => format!("error {e:?}"),
    }
}

/// Run all checks on one input. `generator` and `seed` are only recorded.
pub fn check(ctx: &Ctx, bytes: &[u8], ip: u64, generator: &'static str, seed: u64, s: &mut Sink) {
    let p = ctx.profile;
    let state = State::default();
    let r1 = varcha::step(p, bytes, ip, state, true);
    let r2 = varcha::step(p, bytes, ip, state, true);
    if r1 != r2 {
        s.fail(
            "api.nondeterministic",
            "decode",
            format!("{} vs {}", outcome(&r1), outcome(&r2)),
        );
    }
    match &r1 {
        Ok((i, out)) => {
            s.count("varcha.accepted");
            if !i.available {
                s.count("varcha.unavailable");
            }
            if *out != state && ctx.family == Family::A64 {
                s.fail(
                    "api.a64-state",
                    i.mnemonic,
                    format!("outgoing state {out:?}"),
                );
            }
            if i.bytes.is_empty()
                || i.bytes.len() > bytes.len()
                || i.bytes != &bytes[..i.bytes.len()]
            {
                s.fail("api.span", i.mnemonic, describe(i));
            }
            if ctx.family == Family::X86 && i.bytes.len() > 15 {
                s.fail("api.x86-length-limit", i.mnemonic, describe(i));
            }
            if ctx.family == Family::A64 && i.bytes.len() != 4 {
                s.fail("api.a64-length", i.mnemonic, describe(i));
            }
        }
        Err(e) => s.count(format!("varcha.error.{e:?}").replace(|c: char| c.is_ascii_digit(), "")),
    }
    nonfinal(ctx, bytes, ip, &r1, s);
    diagnose(ctx, bytes, ip, &r1, s);
    match ctx.family {
        Family::X86 => x86_views(ctx, bytes, ip, &r1, s),
        Family::A64 => a64_views(ctx, bytes, ip, &r1, s),
        Family::A32 | Family::T32 => unreachable!("A32/T32 uses check_arm32"),
        Family::Riscv32 | Family::Riscv64 => unreachable!("RISC-V uses check_riscv"),
    }
    if let Ok((i, _)) = &r1 {
        formatting(i, s);
        queries(ctx, i);
        replay(ctx, i, s);
        encode(ctx, i, s);
    }
    let llvm_len = differential(ctx, bytes, ip, &r1, generator, seed, s);
    if let Ok((i, _)) = &r1
        && ctx.reassemble
        && i.available
        && i.modifiers & (x86_invalid(ctx)) == 0
        && llvm_len == Some(i.bytes.len())
        // A64 MOVPRFX constrains the next instruction; it is not assembled
        // on its own in a batch of unrelated lines.
        && i.mnemonic != "movprfx"
    {
        let syntaxes: &[Syntax] = match ctx.family {
            Family::X86 => &[Syntax::Intel, Syntax::Gas],
            Family::A64 | Family::A32 | Family::T32 | Family::Riscv32 | Family::Riscv64 => {
                &[Syntax::Default]
            }
        };
        for &syntax in syntaxes {
            s.asm.push(AsmItem {
                bytes: i.bytes.to_vec(),
                ip,
                syntax,
                case_seed: seed,
                generator,
            });
        }
    }
}

fn x86_invalid(ctx: &Ctx) -> u64 {
    match ctx.family {
        Family::X86 => x86::INVALID_LOCK | x86::INVALID_ENCODING,
        Family::A64 | Family::A32 | Family::T32 | Family::Riscv32 | Family::Riscv64 => 0,
    }
}

pub(crate) fn nonfinal_profile(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    r1: &varcha::Result<(Instruction<'_>, State)>,
    s: &mut Sink,
) {
    let nf = varcha::step(p, bytes, ip, state, false);
    let ok = match (r1, &nf) {
        (Ok(a), Ok(b)) => a == b,
        (_, Err(Error::NeedMore(n))) => *n >= 1,
        (Err(a), Err(b)) => a == b,
        _ => false,
    };
    if !ok {
        s.fail(
            "api.nonfinal",
            format!("{:?}", nf.as_ref().err()),
            format!("final {} non-final {}", outcome(r1), outcome(&nf)),
        );
    }
}

/// A non-final read must either match the final read or ask for more bytes.
fn nonfinal(
    ctx: &Ctx,
    bytes: &[u8],
    ip: u64,
    r1: &varcha::Result<(Instruction<'_>, State)>,
    s: &mut Sink,
) {
    nonfinal_profile(ctx.profile, bytes, ip, State::default(), r1, s);
}

pub(crate) fn diagnose_profile(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    r1: &varcha::Result<(Instruction<'_>, State)>,
    max_evidence: Option<usize>,
    s: &mut Sink,
) {
    let at = Checkpoint {
        position: 0,
        ip,
        state,
    };
    let d = varcha::diagnose(p, bytes, at, true);
    let ok = match (r1, &d) {
        (Ok(_), None) => true,
        (Err(_), None) if bytes.is_empty() => true,
        (Err(e), Some(d)) => {
            let cap = max_evidence.map_or(bytes.len(), |m| m.min(bytes.len()));
            d.fault.error == *e && d.fault.at == at && d.evidence.len() <= cap
        }
        _ => false,
    };
    if !ok {
        s.fail(
            "api.diagnose",
            "diagnose",
            format!("{} vs {:?}", outcome(r1), d),
        );
    }
}

fn diagnose(
    ctx: &Ctx,
    bytes: &[u8],
    ip: u64,
    r1: &varcha::Result<(Instruction<'_>, State)>,
    s: &mut Sink,
) {
    diagnose_profile(ctx.profile, bytes, ip, State::default(), r1, None, s);
}

fn x86_views(
    ctx: &Ctx,
    bytes: &[u8],
    ip: u64,
    r1: &varcha::Result<(Instruction<'_>, State)>,
    s: &mut Sink,
) {
    let p = ctx.profile;
    let fields = x86::decode_fields(p, bytes, ip, true);
    match (r1, &fields) {
        (Ok((a, _)), Ok((b, _))) if a == b => {}
        (Err(a), Err(b)) if a == b => {}
        _ => s.fail(
            "api.decode-fields",
            "decode_fields",
            format!(
                "{} vs {:?}",
                outcome(r1),
                fields.as_ref().map(|f| describe(&f.0))
            ),
        ),
    }
    let c = ctx.x86c.as_ref().unwrap();
    let view = c.decode(bytes, ip, true);
    match (r1, &view) {
        (Ok((i, _)), Ok(v)) => {
            let mut bad = Vec::new();
            if v.bytes() != i.bytes {
                bad.push("bytes");
            }
            if v.code() != i.code {
                bad.push("code");
            }
            if v.modifiers() != i.modifiers {
                bad.push("modifiers");
            }
            if v.is_available() != i.available {
                bad.push("available");
            }
            if v.flow() != i.flow {
                bad.push("flow");
            }
            if v.mnemonic() != i.mnemonic {
                bad.push("mnemonic");
            }
            if v.operands() != i.operands {
                bad.push("operands");
            }
            if v.opcode_offset() != i.opcode_offset {
                bad.push("opcode_offset");
            }
            if v.expand() != *i {
                bad.push("expand");
            }
            if v.summary(7) != Summary::from_instruction(i, 7) {
                bad.push("summary");
            }
            if let Ok((_, f)) = &fields
                && v.fields() != *f
            {
                bad.push("fields");
            }
            let (e, ef) = v.expand_fields();
            if e != *i || fields.as_ref().is_ok_and(|f| f.1 != ef) {
                bad.push("expand_fields");
            }
            if !bad.is_empty() {
                s.fail(
                    "api.compact-view",
                    bad.join(","),
                    format!(
                        "{} view {:?} expand {}",
                        describe(i),
                        v,
                        describe(&v.expand())
                    ),
                );
            }
        }
        (Err(a), Err(b)) if a == b => {}
        _ => s.fail(
            "api.compact-view",
            "result",
            format!(
                "{} vs {:?}",
                outcome(r1),
                view.as_ref().map(|v| describe(&v.expand()))
            ),
        ),
    }
    let summary = x86::decode_summary(p, bytes, ip, 3, true);
    let expect = r1
        .as_ref()
        .map(|(i, _)| Summary::from_instruction(i, 3))
        .map_err(|e| *e);
    if summary != expect {
        s.fail(
            "api.summary",
            "decode_summary",
            format!("{summary:?} vs {expect:?}"),
        );
    }
    let scan = c.summary(bytes, ip, true);
    let expect0 = r1
        .as_ref()
        .map(|(i, _)| Summary::from_instruction(i, 0))
        .map_err(|e| *e);
    if scan != expect0 {
        s.fail(
            "api.summary",
            "compact.summary",
            format!("{scan:?} vs {expect0:?}"),
        );
    }
}

fn a64_views(
    ctx: &Ctx,
    bytes: &[u8],
    ip: u64,
    r1: &varcha::Result<(Instruction<'_>, State)>,
    s: &mut Sink,
) {
    let c = ctx.a64c.as_ref().unwrap();
    let view = c.read(bytes, ip, State::default(), true);
    match (r1, &view) {
        (Ok((i, st)), Ok((v, vs))) => {
            let mut bad = Vec::new();
            if v.bytes() != i.bytes {
                bad.push("bytes");
            }
            if v.mnemonic() != i.mnemonic {
                bad.push("mnemonic");
            }
            if v.operands() != i.operands {
                bad.push("operands");
            }
            if v.expand() != *i {
                bad.push("expand");
            }
            if v.summary(5) != Summary::from_instruction(i, 5) {
                bad.push("summary");
            }
            if vs != st {
                bad.push("state");
            }
            if !bad.is_empty() {
                s.fail(
                    "api.compact-view",
                    bad.join(","),
                    format!("{} expand {}", describe(i), describe(&v.expand())),
                );
            }
        }
        (Err(a), Err(b)) if a == b => {}
        _ => s.fail(
            "api.compact-view",
            "result",
            format!(
                "{} vs {:?}",
                outcome(r1),
                view.as_ref().map(|v| describe(&v.0.expand()))
            ),
        ),
    }
    let scan = c.scan(bytes, ip, State::default(), 9, true);
    let expect = r1
        .as_ref()
        .map(|(i, st)| (Summary::from_instruction(i, 9), *st))
        .map_err(|e| *e);
    if scan != expect {
        s.fail("api.summary", "scan", format!("{scan:?} vs {expect:?}"));
    }
}

/// Every syntax must produce nonempty text. `render` must agree with
/// `format` and report contiguous, nonempty spans covering the text.
pub(crate) fn formatting(i: &Instruction<'_>, s: &mut Sink) {
    for syntax in SYNTAXES {
        let text = match varcha::format_owned(i, syntax) {
            Ok(t) => t,
            Err(e) => {
                s.fail(
                    "format.error",
                    format!("{syntax:?}"),
                    format!("{} {e:?}", hex(i.bytes)),
                );
                continue;
            }
        };
        if text.is_empty() {
            s.fail("format.empty", format!("{syntax:?}"), hex(i.bytes));
        }
        let mut parts: Vec<Part> = Vec::new();
        let mut rendered = String::new();
        let mut observe = |p: Part| parts.push(p);
        let r = varcha::render(
            i,
            &mut Printer::new(
                &mut rendered,
                Options {
                    syntax,
                    ..Default::default()
                },
                None,
                Some(&mut observe),
            ),
        );
        if r.is_err() || rendered != text {
            s.fail(
                "format.render-mismatch",
                format!("{syntax:?}"),
                format!("{} format {text:?} render {rendered:?}", hex(i.bytes)),
            );
            continue;
        }
        let mut at = 0;
        let mut contiguous = true;
        for p in &parts {
            if p.offset != at || p.len == 0 {
                contiguous = false;
            }
            at = p.offset + p.len;
        }
        if !contiguous || at != text.len() {
            s.fail(
                "format.spans",
                format!("{syntax:?}"),
                format!("{} {text:?} {parts:?}", hex(i.bytes)),
            );
        }
        // Option variants and a resolver that names every reference.
        for radix in [Radix::Decimal, Radix::Hex] {
            let mut out = String::new();
            let mut resolve = |r: Reference| match r.kind {
                ReferenceKind::Target => Some(Symbol {
                    name: "sym",
                    addend: (r.address & 0xff) as i64 - 0x80,
                }),
                _ => (r.address & 1 == 0).then(|| Symbol::new("data")),
            };
            let r = varcha::render(
                i,
                &mut Printer::new(
                    &mut out,
                    Options {
                        syntax,
                        radix,
                        uppercase_mnemonics: radix == Radix::Hex,
                        uppercase_registers: radix == Radix::Decimal,
                        no_aliases: radix == Radix::Hex,
                    },
                    Some(&mut resolve),
                    None,
                ),
            );
            if r.is_err() || out.is_empty() {
                s.fail(
                    "format.options",
                    format!("{syntax:?}/{radix:?}"),
                    hex(i.bytes),
                );
            }
        }
    }
}

/// Effect and usage queries. Only panics matter here (caught by the caller).
fn queries(ctx: &Ctx, i: &Instruction<'_>) {
    match ctx.family {
        Family::X86 => {
            let _ = x86::usage(i, |_| {});
            for bits in [16, 32, 64] {
                let _ = x86::usage_with_stack(i, bits, |_| {});
            }
            let _ = x86::usage_with_repeat(i, ctx.mode, 0, |_| {});
            let _ = x86::usage_with_repeat(i, ctx.mode, 3, |_| {});
            let _ = x86::flags(i, None);
            let _ = x86::flags(i, Some(1));
            let _ = x86::flags(i, Some(0));
            let _ = x86::analyze(i, None);
            let _ = x86::analyze(i, Some(31));
            let _ = x86::width(i);
            let _ = x86::condition(i);
            for cpl in [None, Some(0), Some(3)] {
                let _ = x86::diagnostics(i, cpl);
            }
            let _ = x86::cpuid::requirements(i);
            let _ = x86::cpuid::requirements_for(i, x86::Vendor::Amd);
            let _ = x86::cpuid::requirements_for(i, x86::Vendor::Intel);
            let _ = x86::ace_op(i);
            let _ = x86::bsr_access(i);
            let _ = x86::ace_scale(i);
            let _ = x86::ace_source_pair(i);
            let _ = x86::ace_mxcsr(i);
            let _ = x86::is_amx(i);
            let _ = x86::amx_destination_pair(i);
            let _ = x86::is_jmpabs(i);
            let _ = x86::conditional_move_effects(i, 0);
            let _ = x86::conditional_move_effects(i, 0xffff_ffff);
            let _ = x86::avx10_version(i);
            let _ = x86::bit_string_use(i, 0);
            let _ = x86::bit_string_use(i, u64::MAX);
            let _ = x86::conditional_compare(i);
            let _ = x86::conditional_effects(i, 0x8d5);
            let _ = x86::cyrix_op(i);
            let _ = x86::cyrix_effects(i);
            let _ = x86::d3now_op(i);
            let _ = x86::descriptor_op(i);
            let _ = x86::evex_options(i);
            let _ = x86::far_offset_bits(i);
            let _ = x86::far_pointer(i);
            let _ = x86::fixed01_op(i);
            let _ = x86::has_bnd_prefix(i);
            let _ = x86::hle(i);
            let _ = x86::hint_status(i);
            let _ = x86::historical_op(i);
            let _ = x86::key_locker_op(i);
            let _ = x86::legacy38_implicit(i);
            let _ = x86::knc_form(i);
            let _ = x86::mvex_options(i);
            let _ = x86::mpx_op(i);
            let _ = x86::msr_op(i);
            let _ = x86::padlock_info(i);
            for m in [
                x86::PadLockModel::Union,
                x86::PadLockModel::Via,
                x86::PadLockModel::Zhaoxin,
            ] {
                let _ = x86::padlock_info_for(i, m);
            }
            let _ = x86::is_xbegin(i);
            for n in [1, 2, 4] {
                let _ = x86::relative_target_bits(i, n);
            }
            let _ = x86::is_simd0f(i);
            let _ = x86::state_op(i);
            let _ = x86::is_state(i);
            let _ = x86::string_info(i);
            let _ = x86::system_op(i);
            let _ = x86::loaded_segment(i);
            let _ = x86::x87_condition(i);
            let _ = x86::x87_stack(i);
            let _ = x86::is_xop(i);
            let _ = x86::address_bits(i.profile, i.modifiers);
        }
        Family::A64 => {
            let _ = arm::scalar64::info(i);
            for nzcv in [0, 0xf, 6] {
                let _ = arm::scalar64::info_with_nzcv(i, nzcv);
                let _ = arm::simd::scalar::info_with_nzcv(i, nzcv);
                let _ = arm::simd::fp_controls_with_nzcv(i, nzcv);
            }
            let _ = arm::atomic::form(i);
            let _ = arm::atomic::info(i);
            let _ = arm::fpatomic::info(i);
            let _ = arm::load::effects(i);
            let _ = arm::lsui::info(i);
            let _ = arm::mops::info(i);
            let _ = arm::mops::group_len(i);
            let _ = arm::mte::info(i);
            let _ = arm::mte::resolve_address(i, 0x1000, None);
            let _ = arm::mte::resolve_address(i, u64::MAX, Some(4));
            let _ = arm::ordered::info(i);
            let _ = arm::pauth::info(i);
            let _ = arm::rcw::info(i);
            let _ = arm::crypto::operation(i);
            let _ = arm::simd::effects(i);
            let _ = arm::simd::fp_arithmetic(i);
            let _ = arm::simd::fp_controls(i);
            let _ = arm::simd::fp_conversion(i);
            let _ = arm::simd::fp_bf16(i);
            let _ = arm::simd::fp_complex(i);
            let _ = arm::simd::saturation(i);
            let _ = arm::simd::scalar::info(i);
            let _ = arm::sve::info(i);
            let _ = arm::sme::info(i);
            let _ = arm::condition(i);
            let _ = arm::fp_immediate(i);
            let _ = arm::check_move(i);
        }
        Family::A32 | Family::T32 => unreachable!("A32/T32 uses check_arm32"),
        Family::Riscv32 | Family::Riscv64 => unreachable!("RISC-V uses check_riscv"),
    }
}

/// Exact replay: the Decoded proof, its snapshot and the snapshot's view.
fn replay(ctx: &Ctx, i: &Instruction<'_>, s: &mut Sink) {
    let p = ctx.profile;
    let mut d = match varcha::Decoder::with_ip(p, i.bytes, i.ip) {
        Ok(d) => d,
        Err(e) => return s.fail("api.replay", "decoder", format!("{e:?}")),
    };
    let decoded = match d.try_decode() {
        Ok(Some(x)) => x,
        other => {
            return s.fail(
                "api.replay",
                "redecode-span",
                format!(
                    "{} -> {:?}",
                    describe(i),
                    other.map(|o| o.map(|x| describe(&x)))
                ),
            );
        }
    };
    if *decoded != *i {
        s.fail(
            "api.replay",
            "redecode-span",
            format!("{} -> {}", describe(i), describe(&decoded)),
        );
    }
    let mut out = [0u8; 16];
    match decoded.replay(i.ip, &mut out) {
        Ok(n) if &out[..n] == i.bytes => {}
        r => s.fail("api.replay", "replay", format!("{} -> {r:?}", describe(i))),
    }
    if decoded.replay(i.ip.wrapping_add(4), &mut out) != Err(Error::Context) {
        s.fail("api.replay", "replay-ip", describe(i));
    }
    let snap = decoded.snapshot();
    match snap.view() {
        Ok(v) if *v == *i => {}
        r => s.fail(
            "api.replay",
            "snapshot-view",
            format!("{} -> {:?}", describe(i), r.map(|v| describe(&v))),
        ),
    }
    match snap.replay(i.ip, &mut out) {
        Ok(n) if &out[..n] == i.bytes => s.count("replay.exact"),
        r => s.fail(
            "api.replay",
            "snapshot-replay",
            format!("{} -> {r:?}", describe(i)),
        ),
    }
}

/// Operand equality where a PC-relative memory operand is identified by its
/// absolute target: re-encoding may change the instruction length, so the
/// encoder keeps the target and recomputes the displacement (ENCODER.md).
pub fn same_operands(a: &[varcha::Operand<'_>; 5], b: &[varcha::Operand<'_>; 5]) -> bool {
    use varcha::{Memory, Operand};
    a.iter().zip(b).all(|(x, y)| match (x, y) {
        (Operand::Mem(m), Operand::Mem(n)) if m.target.is_some() || n.target.is_some() => {
            Memory {
                displacement: 0,
                ..*m
            } == Memory {
                displacement: 0,
                ..*n
            }
        }
        _ => x == y,
    })
}

/// Fields that must survive a canonical encode and re-decode.
pub fn semantic_difference(a: &Instruction<'_>, b: &Instruction<'_>) -> Option<&'static str> {
    if a.code != b.code {
        Some("code")
    } else if a.mnemonic != b.mnemonic {
        Some("mnemonic")
    } else if !same_operands(&a.operands, &b.operands) {
        Some("operands")
    } else if a.modifiers != b.modifiers {
        Some("modifiers")
    } else if a.flow != b.flow {
        Some("flow")
    } else if a.available != b.available {
        Some("available")
    } else if a.effects != b.effects {
        Some("effects")
    } else {
        None
    }
}

fn encode(ctx: &Ctx, i: &Instruction<'_>, s: &mut Sink) {
    let p = ctx.profile;
    let mut out = [0u8; 32];
    let structural = !i.available || i.modifiers & x86_invalid(ctx) != 0;
    let r = varcha::encode(i, i.ip, &mut out);
    if structural {
        match r {
            Err(_) => s.count("encode.refused-structural"),
            Ok(n) => {
                // A recognized but invalid or unavailable form must not be
                // emitted by canonical encoding (CONTRACT.md, Operands).
                s.fail(
                    "encode.accepted-structural",
                    i.mnemonic,
                    format!("{} -> {}", describe(i), hex(&out[..n])),
                );
            }
        }
        return;
    }
    let n = match r {
        Ok(n) => n,
        Err(e) => {
            match classify::encode_refusal(ctx, i, e) {
                Some(cat) => s.count(format!("encode.refused.{cat}")),
                None => s.fail(
                    "encode.refused",
                    format!("{}:{e:?}", i.mnemonic),
                    format!("{} -> {e:?}", describe(i)),
                ),
            }
            return;
        }
    };
    s.count("encode.ok");
    let bytes = out[..n].to_vec();
    // Exact-capacity contract.
    let mut short = vec![0u8; n - 1];
    if varcha::encode(i, i.ip, &mut short) != Err(Error::Capacity(n)) {
        s.fail("encode.capacity", i.mnemonic, describe(i));
    }
    if ctx.family == Family::X86 {
        match x86::encode_fields(i, i.ip, &mut out) {
            Ok((m, _)) if out[..m] == bytes[..] => {}
            r => s.fail(
                "encode.fields",
                i.mnemonic,
                format!("{} -> {r:?}", describe(i)),
            ),
        }
    }
    if bytes == i.bytes {
        s.count("encode.identical");
    }
    match varcha::step(p, &bytes, i.ip, State::default(), true) {
        Ok((j, _)) if j.bytes.len() == n => match semantic_difference(i, &j) {
            None => s.count("encode.roundtrip-equivalent"),
            Some(field) => match classify::encode_difference(ctx, i, &j, field) {
                Some(cat) => s.count(format!("encode.roundtrip.{cat}")),
                None => s.fail(
                    "encode.roundtrip",
                    format!("{}:{field}", i.mnemonic),
                    format!("{} -> {} -> {}", describe(i), hex(&bytes), describe(&j)),
                ),
            },
        },
        r => s.fail(
            "encode.roundtrip",
            format!("{}:undecodable", i.mnemonic),
            format!("{} -> {} -> {}", describe(i), hex(&bytes), outcome(&r)),
        ),
    }
    if ctx.family == Family::X86 {
        // Construction from the form ID, modifiers and operands only.
        match x86::from_code(p, i.code, i.modifiers, i.operands()) {
            Ok(c) => match varcha::encode(&c, i.ip, &mut out) {
                Ok(m) if out[..m] == bytes[..] => s.count("construct.same-bytes"),
                Ok(m) => match varcha::step(p, &out[..m], i.ip, State::default(), true) {
                    Ok((j, _)) if j.bytes.len() == m && semantic_difference(i, &j).is_none() => {
                        s.count("construct.equivalent")
                    }
                    r => s.fail(
                        "construct.differs",
                        i.mnemonic,
                        format!("{} -> {} -> {}", describe(i), hex(&out[..m]), outcome(&r)),
                    ),
                },
                Err(e) => s.fail(
                    "construct.encode",
                    i.mnemonic,
                    format!("{} -> {e:?}", describe(i)),
                ),
            },
            Err(e) => match classify::construct_refusal(i, e) {
                Some(cat) => s.count(format!("construct.refused.{cat}")),
                None => s.fail(
                    "construct.refused",
                    format!("{}:{e:?}", i.mnemonic),
                    format!("{} -> {e:?}", describe(i)),
                ),
            },
        }
    }
}

/// Compare the first instruction with each reference decoder. Returns
/// LLVM's length when LLVM accepted.
fn differential(
    ctx: &Ctx,
    bytes: &[u8],
    ip: u64,
    r1: &varcha::Result<(Instruction<'_>, State)>,
    generator: &'static str,
    seed: u64,
    s: &mut Sink,
) -> Option<usize> {
    let v = match r1 {
        Ok((i, _)) => Verdict::Len(i.bytes.len()),
        Err(Error::Truncated) => Verdict::Short,
        Err(_) => Verdict::Reject,
    };
    let llvm = ctx.llvm.decode(bytes, ip);
    let llvm_v = llvm
        .as_ref()
        .map_or(Verdict::Reject, |(n, _)| Verdict::Len(*n));
    let mut facts = Facts {
        family: ctx.family,
        profile: ctx.profile,
        mode: ctx.mode,
        bytes,
        ip,
        varcha: r1.as_ref().ok().map(|(i, _)| i),
        varcha_error: r1.as_ref().err().copied(),
        v,
        llvm: llvm_v,
        llvm_text: llvm.as_ref().map(|x| x.1.as_str()),
        iced: None,
        iced_nic: None,
        yaxpeax: None,
        xed: None,
        xed_engine: ctx.xed.as_ref(),
        disasm: &ctx.llvm,
    };
    // XED's listing is formatted at the listing address, as in the static
    // operand comparison and the listing round trip.
    let xed = ctx.xed.as_ref().map(|x| {
        x.decode(
            bytes,
            facts.varcha.is_some().then_some(crate::xedcheck::XED_IP),
        )
    });
    facts.xed = xed.as_ref();
    match ctx.family {
        Family::X86 => {
            facts.iced = Some(oracle::iced(ctx.mode, bytes, ip, oracle::ICED_DEFAULT));
            facts.iced_nic = Some(oracle::iced(
                ctx.mode,
                bytes,
                ip,
                oracle::ICED_NO_INVALID_CHECK,
            ));
            // yaxpeax votes in every mode but is compared (and its own
            // differences classified) only in 64-bit mode.
            facts.yaxpeax = Some(oracle::yaxpeax(ctx.mode, bytes).0);
            compare(&facts, "iced", facts.iced.unwrap(), s);
            compare(&facts, "llvm", llvm_v, s);
            if ctx.mode == 64 {
                compare(&facts, "yaxpeax", facts.yaxpeax.unwrap(), s);
            }
            if let Some(x) = &xed {
                compare(&facts, "xed", x.verdict, s);
                if let (Some(i), Verdict::Len(n)) = (facts.varcha, x.verdict)
                    && n == i.bytes.len()
                {
                    crate::xedcheck::compare(ctx, &facts, i, x, s);
                }
            }
        }
        Family::A64 => {
            if !agree(v, llvm_v)
                && facts.varcha.is_some_and(|i| i.available)
                && classify::difference(&facts, "llvm").is_none()
            {
                // Resolved in the batched SoftFail check (main.rs).
                s.softfail.push(SoftItem {
                    bytes: bytes.to_vec(),
                    ip,
                    signature: classify::signature(&facts, "llvm"),
                    detail: classify::evidence(&facts),
                    case_seed: seed,
                    generator,
                });
            } else {
                compare(&facts, "llvm", llvm_v, s)
            }
        }
        Family::A32 | Family::T32 => unreachable!("A32/T32 uses check_arm32"),
        Family::Riscv32 | Family::Riscv64 => unreachable!("RISC-V uses check_riscv"),
    }
    llvm_v.accepted()
}

fn agree(a: Verdict, b: Verdict) -> bool {
    match (a, b) {
        (Verdict::Len(x), Verdict::Len(y)) => x == y,
        (Verdict::Len(_), _) | (_, Verdict::Len(_)) => false,
        _ => true,
    }
}

/// Majority categories record that one decoder dissents from two others.
/// XED's verdict on the same input is counted beside them as an
/// independent vote (`xed-vote.ORACLE.CATEGORY.SIDE`). A vote against
/// Varcha is also a `diff.xed` difference, which is classified on its own.
fn xed_vote(f: &Facts<'_>, oracle_name: &str, o: Verdict, cat: &str, s: &mut Sink) {
    const MAJORITY: &[&str] = &[
        "llvm-rejects.iced-agrees",
        "llvm-rejects.iced-dialect-option-agrees",
        "yaxpeax-rejects.iced-agrees",
        "yaxpeax-rejects.iced-dialect-option-agrees",
        "iced-rejects.others-agree",
        "llvm-only-accepts",
        "yaxpeax-only-accepts",
        "llvm-length.iced-agrees",
        "yaxpeax-length.iced-agrees",
    ];
    let Some(x) = f.xed else {
        return;
    };
    if oracle_name == "xed" || !MAJORITY.contains(&cat) {
        return;
    }
    let side = if agree(f.v, x.verdict) {
        "varcha"
    } else if agree(o, x.verdict) {
        oracle_name
    } else {
        "neither"
    };
    s.count(format!("xed-vote.{oracle_name}.{cat}.{side}"));
}

fn compare(f: &Facts<'_>, oracle_name: &'static str, o: Verdict, s: &mut Sink) {
    if agree(f.v, o) {
        s.count(format!("agree.{oracle_name}"));
        return;
    }
    match classify::difference(f, oracle_name) {
        Some(cat) => {
            s.count(format!("diff.{oracle_name}.{cat}"));
            xed_vote(f, oracle_name, o, cat, s);
        }
        None => s.fail(
            format!("diff.{oracle_name}"),
            classify::signature(f, oracle_name),
            classify::evidence(f),
        ),
    }
}
