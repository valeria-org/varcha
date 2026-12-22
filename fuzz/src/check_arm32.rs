//! Per-input checks for A32 and T32 (Armv8-A, Armv8-R, Armv8-M, MVE, CDE, loops).
use crate::check;
use crate::llvm::{Disasm, Llvm};
use crate::sink::{AsmItem, Sink, hex};
use varcha::{
    Checkpoint, Error, Instruction, NativeDecoder, NativeRecord, NativeView, Profile, State,
    Summary, Syntax, arm,
};

pub struct Arm32Ctx {
    pub thumb: bool,
    pub reassemble: bool,
    pub primary: Profile,
    pub secondary: Vec<(&'static str, Profile)>,
    pub llvm: Disasm,
    pub primary_compact: arm::CompactDecoder,
    pub primary_native: NativeDecoder,
    pub secondary_compact: Vec<arm::CompactDecoder>,
    pub secondary_native: Vec<NativeDecoder>,
}

impl Arm32Ctx {
    pub fn new(thumb: bool, reassemble: bool) -> Result<Self, String> {
        let (primary, llvm_kind, secondary) = if thumb {
            let m_base = arm::THUMB
                .with_options(arm::M_PROFILE)
                .with_extensions_1(arm::thumb16::BASELINE);
            let m_main = arm::THUMB
                .with_options(arm::M_PROFILE | arm::DSP | arm::M_FP | arm::M_FP64 | arm::FP16)
                .with_extensions_1(arm::mve::MAIN | arm::status::SECURITY | arm::status::PACBTI);
            let mve = arm::THUMB
                .with_options(arm::M_PROFILE | arm::MVE | arm::M_FP | arm::M_FP64 | arm::FP16)
                .with_extensions_1(
                    arm::mve::FLOAT
                        | arm::mve::MAIN
                        | arm::status::SECURITY
                        | arm::status::PACBTI
                        | arm::cde::MASK,
                );
            (
                arm::THUMB,
                Llvm::Thumb32,
                vec![
                    ("t32-be", arm::THUMB.with_options(arm::BIG_ENDIAN)),
                    ("t32-r", arm::THUMB_R),
                    ("t32-m-base", m_base),
                    ("t32-m-main", m_main),
                    ("t32-mve", mve),
                ],
            )
        } else {
            (
                arm::A32,
                Llvm::Arm32,
                vec![
                    ("a32-be", arm::A32.with_options(arm::BIG_ENDIAN)),
                    ("a32-r", arm::A32_R),
                ],
            )
        };
        arm::check_profile(primary).map_err(|e| format!("primary profile invalid: {e:?}"))?;
        let mut secondary_compact = Vec::with_capacity(secondary.len());
        let mut secondary_native = Vec::with_capacity(secondary.len());
        for (name, p) in &secondary {
            arm::check_profile(*p).map_err(|e| format!("profile {name} invalid: {e:?}"))?;
            secondary_compact.push(arm::CompactDecoder::new(*p).map_err(|e| format!("{e:?}"))?);
            secondary_native.push(NativeDecoder::new(*p).map_err(|e| format!("{e:?}"))?);
        }
        Ok(Self {
            thumb,
            reassemble,
            primary,
            secondary,
            llvm: Disasm::new(llvm_kind)?,
            primary_compact: arm::CompactDecoder::new(primary).map_err(|e| format!("{e:?}"))?,
            primary_native: NativeDecoder::new(primary).map_err(|e| format!("{e:?}"))?,
            secondary_compact,
            secondary_native,
        })
    }

    pub fn secondary_index(&self, seed: u64) -> usize {
        (seed as usize) % self.secondary.len()
    }
}

pub fn check_case(
    ctx: &Arm32Ctx,
    bytes: &[u8],
    ip: u64,
    generator: &'static str,
    seed: u64,
    s: &mut Sink,
) {
    let state = State::default();
    let label = if ctx.thumb { "t32" } else { "a32" };
    check_one(
        ctx.thumb,
        ctx.reassemble,
        label,
        ctx.primary,
        &ctx.primary_compact,
        &ctx.primary_native,
        Some(&ctx.llvm),
        bytes,
        ip,
        state,
        generator,
        seed,
        s,
    );
    let idx = ctx.secondary_index(seed);
    let (sname, sp) = ctx.secondary[idx];
    check_one(
        ctx.thumb,
        false,
        sname,
        sp,
        &ctx.secondary_compact[idx],
        &ctx.secondary_native[idx],
        None,
        bytes,
        ip,
        state,
        generator,
        seed,
        s,
    );
}

#[allow(clippy::too_many_arguments)]
fn check_one(
    thumb: bool,
    reassemble: bool,
    label: &str,
    p: Profile,
    compact: &arm::CompactDecoder,
    native: &NativeDecoder,
    llvm: Option<&Disasm>,
    bytes: &[u8],
    ip: u64,
    state: State,
    generator: &'static str,
    seed: u64,
    s: &mut Sink,
) {
    let r1 = varcha::step(p, bytes, ip, state, true);
    let r2 = varcha::step(p, bytes, ip, state, true);
    if r1 != r2 {
        s.fail(
            "api.nondeterministic",
            label,
            format!(
                "bytes {} ip {ip:#x}: {} vs {}",
                hex(bytes),
                check::outcome(&r1),
                check::outcome(&r2)
            ),
        );
    }
    match &r1 {
        Ok((i, out)) => {
            s.count(format!("{label}.accepted"));
            if !i.available {
                s.count(format!("{label}.unavailable"));
            }
            if !thumb && *out != state {
                s.fail(
                    "api.a32-state",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} outgoing state {out:?}", hex(bytes)),
                );
            }
            if i.bytes.is_empty()
                || i.bytes.len() > bytes.len()
                || i.bytes != &bytes[..i.bytes.len()]
            {
                s.fail(
                    "api.span",
                    label,
                    format!("bytes {} {}", hex(bytes), check::describe(i)),
                );
            }
            let len_ok = if thumb {
                matches!(i.bytes.len(), 2 | 4)
            } else {
                i.bytes.len() == 4
            };
            if !len_ok {
                s.fail(
                    "api.arm32-length",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} len {}", hex(bytes), i.bytes.len()),
                );
            }
        }
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("{label}.error.{ek}"));
        }
    }
    check::nonfinal_profile(p, bytes, ip, state, &r1, s);
    check::diagnose_profile(p, bytes, ip, state, &r1, None, s);
    check_compact_and_native(label, p, compact, native, bytes, ip, state, &r1, s);
    if let Ok((i, _)) = &r1 {
        check::formatting(i, s);
        queries(i);
        check_replay(label, p, i, s);
        check_encode(label, p, i, s);
    }
    let llvm_len = if let Some(llvm) = llvm
        && state == State::default()
    {
        check_llvm(label, llvm, bytes, ip, &r1, s)
    } else {
        None
    };
    if let Ok((i, _)) = &r1
        && llvm.is_some()
        && state == State::default()
        && reassemble
        && i.available
        && llvm_len == Some(i.bytes.len())
        // Standalone Thumb-16 IT predicates subsequent lines across labels in
        // an llvm-mc batch.
        && !(thumb && i.code == 0xbf01)
    {
        s.asm.push(AsmItem {
            bytes: i.bytes.to_vec(),
            ip,
            syntax: Syntax::Default,
            case_seed: seed,
            generator,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn check_compact_and_native(
    label: &str,
    p: Profile,
    compact: &arm::CompactDecoder,
    native: &NativeDecoder,
    bytes: &[u8],
    ip: u64,
    state: State,
    r1: &varcha::Result<(Instruction<'_>, State)>,
    s: &mut Sink,
) {
    let view = compact.read(bytes, ip, state, true);
    match (r1, &view) {
        (Ok((i, st)), Ok((v, vs))) => {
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
                    format!("{label}:{}", bad.join(",")),
                    format!(
                        "bytes {} ip {ip:#x} {} vs expand {}",
                        hex(bytes),
                        check::describe(i),
                        check::describe(&v.expand())
                    ),
                );
            }
        }
        (Err(a), Err(b)) if a == b => {}
        _ => s.fail(
            "api.compact-view",
            format!("{label}:result"),
            format!(
                "bytes {} ip {ip:#x} {} vs {:?}",
                hex(bytes),
                check::outcome(r1),
                view.as_ref().map(|v| check::describe(&v.0.expand()))
            ),
        ),
    }

    let scan = compact.scan(bytes, ip, state, 9, true);
    let expect_scan = r1
        .as_ref()
        .map(|(i, st)| (Summary::from_instruction(i, 9), *st))
        .map_err(|e| *e);
    if scan != expect_scan {
        s.fail(
            "api.summary",
            format!("{label}:scan"),
            format!(
                "bytes {} ip {ip:#x} {scan:?} vs {expect_scan:?}",
                hex(bytes)
            ),
        );
    }

    if state == State::default() {
        let di = compact.decode_inst(bytes, ip, true);
        match (r1, &di) {
            (Ok((i, _)), Ok(inst)) => check_inst(label, p, i, inst, s),
            (Err(a), Err(b)) if a == b => {}
            _ => s.fail(
                "api.decode-inst",
                format!("{label}:result"),
                format!(
                    "bytes {} ip {ip:#x} {} vs {di:?}",
                    hex(bytes),
                    check::outcome(r1)
                ),
            ),
        }
    }

    let at = Checkpoint {
        position: 3,
        ip,
        state,
    };
    let nv = varcha::CompactReader::read_at(native, bytes, at, true);
    match (r1, &nv) {
        (Ok((i, st)), Ok((NativeView::Arm(v), vs))) => {
            if v.expand() != *i
                || vs != st
                || NativeView::Arm(*v).opcode_offset() != i.opcode_offset
            {
                s.fail(
                    "api.native-view",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} opcode_offset mismatch", hex(bytes)),
                );
            }
        }
        (Err(a), Err(b)) if a == b => {}
        _ => s.fail(
            "api.native-view",
            format!("{label}:result"),
            format!(
                "bytes {} ip {ip:#x} {} vs {:?}",
                hex(bytes),
                check::outcome(r1),
                nv.as_ref().err()
            ),
        ),
    }

    let nr = varcha::RecordReader::record_at(native, bytes, at, true);
    match (r1, &nr) {
        (Ok((i, st)), Ok((NativeRecord::Arm(inst), len, adv, vs))) => {
            if *len != i.bytes.len() || *adv != i.advance || vs != st {
                s.fail(
                    "api.native-record",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} len={len} adv={adv}", hex(bytes)),
                );
            }
            check_inst(label, p, i, inst, s);
        }
        (Err(a), Err(b)) if a == b => {}
        _ => s.fail(
            "api.native-record",
            format!("{label}:result"),
            format!(
                "bytes {} ip {ip:#x} {} vs {:?}",
                hex(bytes),
                check::outcome(r1),
                nr.as_ref().err()
            ),
        ),
    }
}

fn check_inst(label: &str, p: Profile, i: &Instruction<'_>, inst: &arm::Inst, s: &mut Sink) {
    let bits = inst.to_bits();
    if arm::Inst::from_bits(bits) != Some(*inst) {
        s.fail(
            "api.inst-bits",
            format!("{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} bits round-trip failed",
                hex(i.bytes),
                i.ip
            ),
        );
    }
    if inst.mode() != p.mode
        || inst.len() != i.bytes.len()
        || inst.mnemonic() != i.mnemonic
        || inst.operands() != i.operands
        || inst.code() != i.code
        || inst.modifiers() != i.modifiers
        || inst.is_available() != i.available
        || inst.flow() != i.flow
        || inst.to_instruction(p, i.bytes) != *i
    {
        s.fail(
            "api.inst-fields",
            format!("{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} inst={inst:?} full={}",
                hex(i.bytes),
                i.ip,
                check::describe(i)
            ),
        );
    }
    let eff = varcha::arm_effects(p, inst);
    if eff != Ok(i.effects) {
        s.fail(
            "api.arm-effects",
            format!("{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} {eff:?} vs {:?}",
                hex(i.bytes),
                i.ip,
                i.effects
            ),
        );
    }
    let mut txt = String::new();
    let ft = arm::format_inst(inst, p, &mut txt);
    let fo = varcha::format_owned(i, Syntax::Default);
    match (ft, fo) {
        (Ok(()), Ok(exp)) if txt == exp => {}
        (_, exp) => s.fail(
            "api.format-inst",
            format!("{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} inst={txt:?} full={exp:?}",
                hex(i.bytes),
                i.ip
            ),
        ),
    }
    match arm::Inst::from_instruction(i) {
        Ok(rebuilt) if rebuilt == *inst => {}
        other => s.fail(
            "api.inst-from-instruction",
            format!("{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} {other:?} vs {inst:?}",
                hex(i.bytes),
                i.ip
            ),
        ),
    }
}

fn queries(i: &Instruction<'_>) {
    let _ = arm::transfer::info(i);
    let _ = arm::transfer::table_target(i, 0);
    let _ = arm::transfer::table_target(i, 255);
    let _ = arm::vfp::effects(i);
    let _ = arm::vfp::writeback(i);
    let _ = arm::neon::undefined_registers(i);
    let _ = arm::mve::starts_group(i);
    let _ = arm::mve::info(i);
    let _ = arm::cde::info(i);
    let _ = arm::mcp::info(i);
    let _ = arm::mstate::info(i);
    let _ = arm::loops::info(i);
    let _ = arm::status::Op::of(i);
    let _ = arm::structure::info(i);
    let _ = arm::control32::Op::of(i);
    let _ = arm::prefetch::info(i);
    let _ = arm::thumb_mem::info(i);
    let _ = arm::predication::info(i);
    let _ = arm::branch32::Op::of(i);
    let _ = arm::thumb16::Op::of(i);
    let _ = arm::thumb_imm::Op::of(i);
    let _ = arm::thumb_shift::Op::of(i);
    let _ = arm::media::Op::of(i);
    let _ = arm::coprocessor::Op::of(i);
    let _ = arm::r_profile::barrier(i, 1, 0, true);
    let _ = arm::simd::effects(i);
    let _ = arm::condition(i);
    let _ = arm::vector_then(i);
    let _ = arm::predicate_state(i);
    let _ = arm::check_move(i);
}

fn check_replay(label: &str, p: Profile, i: &Instruction<'_>, s: &mut Sink) {
    let state = arm::predicate_state(i);
    if state != State::default() {
        return;
    }
    let mut d = match varcha::Decoder::with_ip(p, i.bytes, i.ip) {
        Ok(d) => d,
        Err(e) => return s.fail("api.replay", format!("{label}:decoder"), format!("{e:?}")),
    };
    let decoded = match d.try_decode() {
        Ok(Some(x)) => x,
        other => {
            return s.fail(
                "api.replay",
                format!("{label}:redecode"),
                format!(
                    "bytes {} ip {:#x} -> {:?}",
                    hex(i.bytes),
                    i.ip,
                    other.map(|o| o.map(|x| check::describe(&x)))
                ),
            );
        }
    };
    if *decoded != *i {
        s.fail(
            "api.replay",
            format!("{label}:mismatch"),
            format!(
                "bytes {} ip {:#x} {} vs {}",
                hex(i.bytes),
                i.ip,
                check::describe(i),
                check::describe(&decoded)
            ),
        );
    }
    let snap = match decoded.try_snapshot() {
        Ok(sn) => sn,
        Err(e) => {
            return s.fail(
                "api.replay",
                format!("{label}:try-snapshot"),
                format!("bytes {} ip {:#x} -> {e:?}", hex(i.bytes), i.ip),
            );
        }
    };
    let mut out = [0u8; 16];
    if snap.view().map(|v| *v == *i) != Ok(true)
        || snap.replay(i.ip, &mut out).map(|n| &out[..n] == i.bytes) != Ok(true)
    {
        s.fail(
            "api.replay",
            format!("{label}:snapshot-replay"),
            format!("bytes {} ip {:#x}", hex(i.bytes), i.ip),
        );
    } else {
        s.count(format!("{label}.replay.exact"));
    }
}

fn check_encode(label: &str, p: Profile, i: &Instruction<'_>, s: &mut Sink) {
    let mut out = [0u8; 16];
    let r = varcha::encode(i, i.ip, &mut out);
    if !i.available {
        match r {
            Err(_) => s.count(format!("{label}.encode.refused-unavailable")),
            Ok(n) => s.fail(
                "encode.accepted-structural",
                format!("{label}:{}", i.mnemonic),
                format!(
                    "bytes {} ip {:#x} -> {}",
                    hex(i.bytes),
                    i.ip,
                    hex(&out[..n])
                ),
            ),
        }
        return;
    }
    let n = match r {
        Ok(n) => n,
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("{label}.encode.refused.{ek}"));
            return;
        }
    };
    s.count(format!("{label}.encode.ok"));
    let bytes = out[..n].to_vec();
    let mut short = vec![0u8; n - 1];
    if varcha::encode(i, i.ip, &mut short) != Err(Error::Capacity(n)) {
        s.fail(
            "encode.capacity",
            format!("{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} len={n}", hex(i.bytes), i.ip),
        );
    }
    if let Ok(inst) = arm::Inst::from_instruction(i) {
        let mut out2 = [0u8; 16];
        match arm::encode_inst(&inst, p, i.ip, &mut out2) {
            Ok(m) if out2[..m] == bytes[..] => s.count(format!("{label}.encode-inst.ok")),
            other => s.fail(
                "encode.inst-mismatch",
                format!("{label}:{}", i.mnemonic),
                format!(
                    "bytes {} ip {:#x} {other:?} vs {}",
                    hex(i.bytes),
                    i.ip,
                    hex(&bytes)
                ),
            ),
        }
    }
    let state = arm::predicate_state(i);
    match varcha::step(p, &bytes, i.ip, state, true) {
        Ok((j, _)) if j.bytes.len() == n => match check::semantic_difference(i, &j) {
            None => s.count(format!("{label}.encode.roundtrip-ok")),
            Some(field) => s.fail(
                "encode.roundtrip",
                format!("{label}:{}:{field}", i.mnemonic),
                format!(
                    "bytes {} ip {:#x} -> {} -> {}",
                    hex(i.bytes),
                    i.ip,
                    hex(&bytes),
                    check::describe(&j)
                ),
            ),
        },
        other => s.fail(
            "encode.roundtrip",
            format!("{label}:{}:undecodable", i.mnemonic),
            format!(
                "bytes {} ip {:#x} -> {} -> {}",
                hex(i.bytes),
                i.ip,
                hex(&bytes),
                check::outcome(&other)
            ),
        ),
    }
    if bytes == i.bytes {
        s.count(format!("{label}.encode.identical"));
    }
}

fn check_llvm(
    label: &str,
    llvm: &Disasm,
    bytes: &[u8],
    ip: u64,
    r1: &varcha::Result<(Instruction<'_>, State)>,
    s: &mut Sink,
) -> Option<usize> {
    let lv = llvm.decode(bytes, ip);
    match (r1, &lv) {
        (Ok((i, _)), Some((ln, text))) => {
            if i.available && *ln != i.bytes.len() {
                s.fail(
                    "diff.llvm.length-mismatch",
                    format!("{label}:{}#{:x}/{}/{ln}", i.mnemonic, i.code, i.bytes.len()),
                    format!(
                        "bytes {} ip {ip:#x} varcha={} ({}) llvm={ln} ({text})",
                        hex(bytes),
                        i.bytes.len(),
                        check::describe(i)
                    ),
                );
            } else if i.available {
                s.count(format!("{label}.llvm.agree-accept"));
            } else {
                s.count(format!("{label}.llvm.varcha-unavail-llvm-accept"));
            }
        }
        (Ok((i, _)), None) => {
            if i.available {
                s.count(format!("{label}.llvm.varcha-only"));
            } else {
                s.count(format!("{label}.llvm.agree-unavail-reject"));
            }
        }
        (Err(_), Some(_)) => s.count(format!("{label}.llvm.llvm-only")),
        (Err(_), None) => s.count(format!("{label}.llvm.agree-reject")),
    }
    lv.map(|(ln, _)| ln)
}
