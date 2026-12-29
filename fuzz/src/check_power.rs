//! Per-input, boundary, Inst, LLVM-C 21.1.8, and batched llvm-mc checks for Power.
use crate::check;
use crate::llvm::{Assembled, Assembler, Disasm, Llvm, label_symbol};
use crate::sink::{Finding, Sink, hex};
use varcha::printing::{Options, Printer, Reference, ReferenceKind, Symbol};
use varcha::{
    Checkpoint, Error, Instruction, NativeDecoder, NativeRecord, NativeView, Profile, State,
    Summary, Syntax, Target, power,
};

pub struct PowerAsmItem {
    pub profile_idx: usize,
    pub bytes: Vec<u8>,
    pub case_seed: u64,
    pub generator: &'static str,
}

pub struct PowerProfile {
    pub name: String,
    pub profile: Profile,
    pub llvm_kind: Option<Llvm>,
}

pub fn build_profiles() -> Vec<PowerProfile> {
    let mut out = Vec::new();
    for &(base_name, base_prof) in varcha::presets(Target::Power) {
        if base_prof.options & power::VLE != 0 {
            // VLE is big-endian 32-bit only; LLVM 21.1.8 has no VLE support.
            out.push(PowerProfile {
                name: base_name.to_string(),
                profile: base_prof,
                llvm_kind: None,
            });
            continue;
        }
        for (suf, le) in [("-be", 0u64), ("-le", power::LITTLE_ENDIAN)] {
            let p = base_prof.with_options(base_prof.options | le);
            let llvm_kind = llvm_for(p);
            out.push(PowerProfile {
                name: format!("{base_name}{suf}"),
                profile: p,
                llvm_kind,
            });
        }
    }
    out
}

fn llvm_for(p: Profile) -> Option<Llvm> {
    if p.options & (power::VLE | power::VMX128) != 0 {
        return None;
    }
    let le = p.options & power::LITTLE_ENDIAN != 0;
    let p10 = p.options & (power::POWER8 | power::POWER9 | power::POWER10) != 0;
    Some(match (p.mode == 64, p10, le) {
        (false, _, false) => Llvm::Ppc32Be,
        (false, _, true) => Llvm::Ppc32Le,
        (true, false, false) => Llvm::Ppc64Be,
        (true, false, true) => Llvm::Ppc64Le,
        (true, true, false) => Llvm::Power10Be,
        (true, true, true) => Llvm::Power10Le,
    })
}

pub struct PowerCtx {
    pub profiles: Vec<PowerProfile>,
    pub compacts: Vec<power::CompactDecoder>,
    pub natives: Vec<NativeDecoder>,
    pub llvms: Vec<Option<Disasm>>,
    pub reassemble: bool,
    pub asm_queue: Vec<PowerAsmItem>,
}

impl PowerCtx {
    pub fn new(reassemble: bool) -> Result<Self, String> {
        let profiles = build_profiles();
        let mut compacts = Vec::with_capacity(profiles.len());
        let mut natives = Vec::with_capacity(profiles.len());
        let mut llvms = Vec::with_capacity(profiles.len());
        for pp in &profiles {
            power::check_profile(pp.profile)
                .map_err(|e| format!("power profile {}: {e:?}", pp.name))?;
            compacts.push(power::CompactDecoder::new(pp.profile).map_err(|e| format!("{e:?}"))?);
            natives.push(NativeDecoder::new(pp.profile).map_err(|e| format!("{e:?}"))?);
            let dis = match pp.llvm_kind {
                Some(k) => Some(Disasm::new(k)?),
                None => None,
            };
            llvms.push(dis);
        }
        Ok(Self {
            profiles,
            compacts,
            natives,
            llvms,
            reassemble,
            asm_queue: Vec::new(),
        })
    }

    pub fn pick_index(&self, seed: u64) -> usize {
        (seed as usize) % self.profiles.len()
    }
}

pub fn case_ip(p: Profile, rng_val: u64, bucket: u64) -> u64 {
    let width_mask = if p.mode == 32 { 0xffff_ffff } else { u64::MAX };
    let align_mask = if p.options & power::VLE != 0 {
        !1u64
    } else {
        !3u64
    };
    let ip = match bucket {
        0 => 0x1000,
        // Intentionally land on 64-byte boundary byte 60 frequently!
        1 => (rng_val & !63) | 60,
        2 => width_mask.wrapping_sub(rng_val & 0x3f),
        _ => rng_val,
    };
    ip & width_mask & align_mask
}

pub fn check_case(
    ctx: &mut PowerCtx,
    idx: usize,
    bytes: &[u8],
    ip: u64,
    generator: &'static str,
    seed: u64,
    s: &mut Sink,
) {
    let pp = &ctx.profiles[idx];
    let p = pp.profile;
    let label = pp.name.as_str();
    let compact = &ctx.compacts[idx];
    let native = &ctx.natives[idx];
    let llvm = ctx.llvms[idx].as_ref();
    let state = State::default();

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
        Ok((i, out_state)) => {
            s.count(format!("{label}.accepted"));
            if !i.available {
                s.count(format!("{label}.unavailable"));
            }
            if *out_state != State::default() {
                s.fail(
                    "api.power-state",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} state {out_state:?}", hex(bytes)),
                );
            }
            let valid_len = if p.options & power::VLE != 0 {
                matches!(i.bytes.len(), 2 | 4)
            } else if p.options & power::POWER10 != 0 {
                matches!(i.bytes.len(), 4 | 8)
            } else {
                i.bytes.len() == 4
            };
            if !valid_len || i.bytes.len() > bytes.len() || i.bytes != &bytes[..i.bytes.len()] {
                s.fail(
                    "api.span",
                    label,
                    format!("bytes {} {}", hex(bytes), check::describe(i)),
                );
            }
            if i.advance != i.bytes.len() as u64 {
                s.fail(
                    "api.power-advance",
                    format!("{label}:{}", i.mnemonic),
                    format!(
                        "bytes {} len={} adv={}",
                        hex(bytes),
                        i.bytes.len(),
                        i.advance
                    ),
                );
            }
            // Prefixed 8-byte instruction must never decode starting at byte 60 of a 64-byte block.
            if i.bytes.len() == 8 && ip & 63 == 60 {
                s.fail(
                    "api.power-prefix-boundary",
                    format!("{label}:{}", i.mnemonic),
                    format!(
                        "bytes {} ip {ip:#x} decoded across 64-byte boundary",
                        hex(bytes)
                    ),
                );
            }
        }
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("{label}.error.{ek}"));
        }
    }

    // Periodic alignment / 32-bit range / nondefault State rejection (including error precedence!).
    if seed & 63 == 0 {
        check_error_boundaries(label, p, bytes, ip, s);
    }

    check::nonfinal_profile(p, bytes, ip, state, &r1, s);
    check::diagnose_profile(p, bytes, ip, state, &r1, Some(8), s);
    check_compact_and_native(label, p, compact, native, bytes, ip, state, &r1, s);

    if let Ok((i, _)) = &r1 {
        check::formatting(i, s);
        run_queries(i);
        check_exact_and_encode(label, p, i, s);
        // Explicitly test 64-byte boundary rejection for POWER10 prefixed instructions.
        if i.bytes.len() == 8 {
            let cross = (ip & !63) | 60;
            if varcha::step(p, i.bytes, cross, State::default(), true) != Err(Error::Alignment) {
                s.fail(
                    "api.power-cross64-decode",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} cross {cross:#x}", hex(i.bytes)),
                );
            }
            let mut tmp = [0u8; 8];
            if i.available && varcha::encode(i, cross, &mut tmp) != Err(Error::Alignment) {
                s.fail(
                    "api.power-cross64-encode",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} cross {cross:#x}", hex(i.bytes)),
                );
            }
        }
    }

    let llvm_len = llvm.and_then(|l| check_llvm(label, l, p, bytes, ip, &r1, s));
    if let Ok((i, _)) = &r1
        && ctx.reassemble
        && llvm.is_some()
        && i.available
        && llvm_len == Some(i.bytes.len())
        && (seed & 7 == 0)
    {
        ctx.asm_queue.push(PowerAsmItem {
            profile_idx: idx,
            bytes: i.bytes.to_vec(),
            case_seed: seed,
            generator,
        });
    }
}

fn check_error_boundaries(label: &str, p: Profile, bytes: &[u8], ip: u64, s: &mut Sink) {
    let bad_state = State { a: 1, b: 0x1234 };
    let bad_align = ip | 1;
    if bytes.is_empty() {
        // `varcha::step` checks `bytes.is_empty()` before delegating to backend.
        if varcha::step(p, bytes, bad_align, bad_state, true) != Err(Error::Truncated) {
            s.fail("api.power-empty-step", label, format!("ip {bad_align:#x}"));
        }
        if power::decode(p, bytes, bad_align, bad_state, true) != Err(Error::Alignment) {
            s.fail(
                "api.power-align-precedence",
                label,
                format!("ip {bad_align:#x} (empty)"),
            );
        }
        if p.mode == 32 {
            let bad_range = (ip & !3) | (1u64 << 32);
            if power::decode(p, bytes, bad_range, bad_state, true) != Err(Error::Range) {
                s.fail(
                    "api.power-range-precedence",
                    label,
                    format!("ip {bad_range:#x} (empty)"),
                );
            }
        }
        if power::decode(p, bytes, ip, bad_state, true) != Err(Error::Context) {
            s.fail(
                "api.power-nondefault-state",
                label,
                format!("ip {ip:#x} (empty)"),
            );
        }
        return;
    }
    // Alignment and Range must take precedence over nondefault State (Error::Context).
    if varcha::step(p, bytes, bad_align, bad_state, true) != Err(Error::Alignment) {
        s.fail(
            "api.power-align-precedence",
            label,
            format!("ip {bad_align:#x} bytes {}", hex(bytes)),
        );
    }
    if p.mode == 32 {
        let bad_range = (ip & !3) | (1u64 << 32);
        if varcha::step(p, bytes, bad_range, bad_state, true) != Err(Error::Range) {
            s.fail(
                "api.power-range-precedence",
                label,
                format!("ip {bad_range:#x} bytes {}", hex(bytes)),
            );
        }
    }
    if varcha::step(p, bytes, ip, bad_state, true) != Err(Error::Context) {
        s.fail(
            "api.power-nondefault-state",
            label,
            format!("ip {ip:#x} bytes {}", hex(bytes)),
        );
    }
    let mut cursor = Checkpoint {
        position: 0,
        ip,
        state: bad_state,
    };
    let r = varcha::visit(p, bytes, &mut cursor, true, 4, |_| Ok(()));
    if r != Err(Error::Context)
        || cursor.position != 0
        || cursor.ip != ip
        || cursor.state != bad_state
    {
        s.fail(
            "api.power-visit-context-advance",
            label,
            format!("r={r:?} cursor={cursor:?} ip={ip:#x}"),
        );
    }
}

fn run_queries(i: &Instruction<'_>) {
    let mut buf = String::new();
    let _ = power::format_aliases(i, false, &mut buf);
    let _ = power::integer::effects(i);
    let _ = power::integer::atomic_info(i);
    let _ = power::fp::effects(i);
    let _ = power::vector::effects(i);
    let _ = power::mma::info(i);
    let _ = power::extended::info(i);
    let _ = power::vle::context_transfer(i);
}

#[allow(clippy::too_many_arguments)]
fn check_compact_and_native(
    label: &str,
    p: Profile,
    compact: &power::CompactDecoder,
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
            if v.bytes() != i.bytes
                || v.code() != i.code
                || v.modifiers() != i.modifiers
                || v.is_available() != i.available
                || v.flow() != i.flow
                || v.mnemonic() != i.mnemonic
                || v.operands() != i.operands
                || v.expand() != *i
                || v.summary(5) != Summary::from_instruction(i, 5)
                || vs != st
            {
                s.fail(
                    "api.compact-view",
                    format!("{label}:{}", i.mnemonic),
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
                view.as_ref().err()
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

    let di = compact.decode_inst(bytes, ip, true);
    match (r1, &di) {
        (Ok((i, _)), Ok(inst)) => {
            check_inst(label, p, i, inst, s);
            if let Ok((v, _)) = &view
                && v.to_inst() != *inst
            {
                s.fail(
                    "api.compact-inst",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
        }
        (Err(a), Err(b)) if a == b => {}
        _ => s.fail(
            "api.decode-inst",
            format!("{label}:result"),
            format!(
                "bytes {} ip {ip:#x} {} vs {:?}",
                hex(bytes),
                check::outcome(r1),
                di.as_ref().err()
            ),
        ),
    }

    let at = Checkpoint {
        position: 3,
        ip,
        state,
    };
    let nv = varcha::CompactReader::read_at(native, bytes, at, true);
    match (r1, &nv) {
        (Ok((i, st)), Ok((NativeView::Power(v), vs))) => {
            if v.expand() != *i
                || vs != st
                || NativeView::Power(*v).opcode_offset() != i.opcode_offset
            {
                s.fail(
                    "api.native-view",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
            match NativeView::Power(*v).snapshot(at) {
                Ok(snap) if snap.bytes() == i.bytes => {
                    let mut out = [0u8; 8];
                    if snap.replay(ip, &mut out).ok().map(|n| &out[..n]) != Some(i.bytes) {
                        s.fail(
                            "api.native-snapshot-replay",
                            format!("{label}:{}", i.mnemonic),
                            format!("bytes {} ip {ip:#x}", hex(bytes)),
                        );
                    }
                }
                other => s.fail(
                    "api.native-snapshot",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} {other:?}", hex(bytes)),
                ),
            }
            let bad_at = Checkpoint {
                state: State { a: 1, b: 0 },
                ..at
            };
            if NativeView::Power(*v).snapshot(bad_at) != Err(Error::Context) {
                s.fail(
                    "api.native-snapshot-state",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} accepted nondefault state", hex(bytes)),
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
        (Ok((i, st)), Ok((NativeRecord::Power(ninst), len, adv, vs))) => {
            if *len != i.bytes.len() || *adv != i.advance || vs != st {
                s.fail(
                    "api.native-record",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} len={len} adv={adv}", hex(bytes)),
                );
            }
            if di.as_ref().ok() != Some(ninst) {
                s.fail(
                    "api.native-record",
                    format!("{label}:mismatch"),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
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

fn check_inst(label: &str, p: Profile, i: &Instruction<'_>, inst: &power::Inst, s: &mut Sink) {
    let bits = inst.to_bits();
    if power::Inst::from_bits(bits) != Some(*inst) {
        s.fail(
            "api.power-inst-bits",
            format!("{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} bits={bits:?}", hex(i.bytes), i.ip),
        );
    }
    // Forged / noncanonical bit rejections.
    let mut bad = bits;
    bad[3] = 1; // reserved != 0
    if power::Inst::from_bits(bad).is_some() {
        s.fail("api.power-inst-forged-rsvd", label, format!("bits={bad:?}"));
    }
    let mut bad = bits;
    bad[2] ^= 1u64 << 56; // corrupt CANONICAL_TAG
    if power::Inst::from_bits(bad).is_some() {
        s.fail("api.power-inst-forged-tag", label, format!("bits={bad:?}"));
    }
    let mut bad = bits;
    bad[2] |= 1u64 << 50; // META_RESERVED_MASK
    if power::Inst::from_bits(bad).is_some() {
        s.fail("api.power-inst-forged-meta", label, format!("bits={bad:?}"));
    }
    if inst.len() <= 4 {
        let mut bad = bits;
        bad[1] |= 1u64 << 32; // nonzero w1 when len <= 4
        if power::Inst::from_bits(bad).is_some() {
            s.fail("api.power-inst-forged-w1", label, format!("bits={bad:?}"));
        }
    }
    let mut bad = bits;
    bad[2] ^= 1; // corrupt code
    if power::Inst::from_bits(bad).is_some() {
        s.fail("api.power-inst-forged-code", label, format!("bits={bad:?}"));
    }
    let mut bad = bits;
    bad[2] ^= 1u64 << (32 + 14); // flip available flag
    if power::Inst::from_bits(bad).is_some() {
        s.fail(
            "api.power-inst-forged-avail",
            label,
            format!("bits={bad:?}"),
        );
    }

    match power::Inst::from_instruction(i) {
        Ok(rebuilt) if rebuilt == *inst => {}
        other => s.fail(
            "api.power-inst-from-instruction",
            format!("{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} {other:?} vs {inst:?}",
                hex(i.bytes),
                i.ip
            ),
        ),
    }
    let mut stale = *i;
    stale.mnemonic = "invalid_stale_mnemonic";
    if power::Inst::from_instruction(&stale).is_ok() {
        s.fail(
            "api.power-inst-stale-mnem",
            label,
            format!("bytes {}", hex(i.bytes)),
        );
    }
    let mut bad_off = *i;
    bad_off.opcode_offset = 1;
    if power::Inst::from_instruction(&bad_off).is_ok() {
        s.fail(
            "api.power-inst-bad-off",
            label,
            format!("bytes {}", hex(i.bytes)),
        );
    }

    let expanded = inst.expand();
    let mut expected_empty = *i;
    expected_empty.bytes = &[];
    if inst.len() != i.bytes.len()
        || inst.advance() != i.advance
        || inst.profile() != p
        || inst.ip() != i.ip
        || inst.next_ip() != p.next_ip(i.ip, i.advance)
        || inst.mnemonic() != i.mnemonic
        || inst.code() != i.code
        || inst.modifiers() != i.modifiers
        || inst.is_available() != i.available
        || inst.flow() != i.flow
        || inst.operand_count() != i.operands().len()
        || inst.operands() != i.operands
        || &inst.wire_bytes().0[..inst.wire_bytes().1] != i.bytes
        || expanded != expected_empty
    {
        s.fail(
            "api.power-inst-fields",
            format!("{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x}", hex(i.bytes), i.ip),
        );
    }

    let synth = power::Inst::from_instruction(&expanded);
    if let Ok(x) = synth
        && x != *inst
    {
        // VLE SCI8 all-zero/all-one payloads preserve original scale when decoded
        // with bytes, whereas fresh assembly from empty bytes selects scale 0
        // (backends/power/README.md). Semantic expansion must still match exactly.
        let is_vle_sci8 = p.options & power::VLE != 0
            && x.len() == 4
            && inst.len() == 4
            && (x.to_bits()[1] as u32 & 0xfc00_f800) == (inst.to_bits()[1] as u32 & 0xfc00_f800)
            && x.expand() == expanded;
        if is_vle_sci8 {
            s.count("power.inst-synth-sci8-canonicalized");
        } else {
            s.fail(
                "api.power-inst-synth-mismatch",
                format!("{label}:{}", i.mnemonic),
                format!(
                    "bytes {} ip {:#x} {synth:?} vs {inst:?}",
                    hex(i.bytes),
                    i.ip
                ),
            );
        }
    }

    if power::effects_inst(inst) != i.effects || varcha::power_effects(inst) != i.effects {
        s.fail(
            "api.power-effects",
            format!("{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x}", hex(i.bytes), i.ip),
        );
    }
    for syntax in [Syntax::Default, Syntax::Gas, Syntax::Intel] {
        let mut txt = String::new();
        let fi = power::format_inst(inst, &mut txt);
        let fo = varcha::format_owned(i, syntax);
        match (fi, fo) {
            (Ok(()), Ok(exp)) if txt == exp => {}
            (_, exp) => s.fail(
                "api.power-format-inst",
                format!("{label}:{}", i.mnemonic),
                format!(
                    "bytes {} ip {:#x} {syntax:?} inst={txt:?} full={exp:?}",
                    hex(i.bytes),
                    i.ip
                ),
            ),
        }
    }
    let mut b1 = [0u8; 8];
    let mut b2 = [0u8; 8];
    let mut b3 = [0u8; 8];
    let mut b4 = [0u8; 8];
    let e1 = power::encode_inst(inst, i.ip, &mut b1);
    let e2 = power::encode(i, i.ip, &mut b2);
    let e3 = varcha::encode(i, i.ip, &mut b3);
    let e4 = NativeRecord::Power(*inst).encode(p, i.ip, &mut b4);
    match (e1, e2) {
        (Ok(n1), Ok(n2)) if n1 == n2 && b1[..n1] == b2[..n2] => {}
        (r1, r2) if r1 == r2 => {}
        (r1, r2) => s.fail(
            "api.power-encode-inst",
            format!("{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} {r1:?} vs {r2:?}", hex(i.bytes), i.ip),
        ),
    }
    if !i.available {
        if e1 != Err(Error::Profile)
            || e2 != Err(Error::Profile)
            || e3 != Err(Error::Profile)
            || e4 != Err(Error::Profile)
        {
            s.fail(
                "api.power-facade-encode-unavail",
                format!("{label}:{}", i.mnemonic),
                format!(
                    "bytes {} inst={e1:?} enc={e2:?} facade={e3:?} record={e4:?}",
                    hex(i.bytes)
                ),
            );
        }
    } else if e3 != e2
        || e4 != e2
        || (e3.is_ok()
            && (b3[..e3.unwrap()] != b2[..e2.unwrap()] || b4[..e4.unwrap()] != b2[..e2.unwrap()]))
    {
        s.fail(
            "api.power-facade-encode",
            format!("{label}:{}", i.mnemonic),
            format!(
                "bytes {} encode={e3:?} record={e4:?} vs {e2:?}",
                hex(i.bytes)
            ),
        );
    }
    s.count("power.inst-ok");
}

fn check_exact_and_encode(label: &str, p: Profile, i: &Instruction<'_>, s: &mut Sink) {
    if !i.available {
        if power::exact(i) != Err(Error::Profile) {
            s.fail(
                "api.power-exact-unavail",
                format!("{label}:{}", i.mnemonic),
                format!("bytes {} ip {:#x}", hex(i.bytes), i.ip),
            );
        }
        return;
    }
    match power::exact(i) {
        Ok(ex) => {
            s.count("power.exact.ok");
            if check::semantic_difference(i, &ex).is_some() {
                s.fail(
                    "api.power-exact-diff",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {:#x}", hex(i.bytes), i.ip),
                );
            }
        }
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("power.exact.refused.{ek}"));
        }
    }
    let mut out = [0u8; 8];
    let n = match varcha::encode(i, i.ip, &mut out) {
        Ok(n) => n,
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("power.encode.refused.{ek}"));
            return;
        }
    };
    s.count("power.encode.ok");
    let bytes = &out[..n];
    let mut short = vec![0u8; n - 1];
    if varcha::encode(i, i.ip, &mut short) != Err(Error::Capacity(n)) {
        s.fail(
            "encode.capacity",
            format!("{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} len={n}", hex(i.bytes), i.ip),
        );
    }
    if bytes == i.bytes {
        s.count("power.encode.identical");
    }
    match varcha::step(p, bytes, i.ip, State::default(), true) {
        Ok((j, _)) if j.bytes.len() == n && check::semantic_difference(i, &j).is_none() => {
            s.count("power.encode.roundtrip-ok");
        }
        other => s.fail(
            "encode.roundtrip",
            format!("{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} -> {} -> {}",
                hex(i.bytes),
                i.ip,
                hex(bytes),
                check::outcome(&other)
            ),
        ),
    }
}

fn check_llvm(
    label: &str,
    llvm: &Disasm,
    p: Profile,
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
                s.count(if p.options & power::POWER10 != 0 {
                    "power.llvm.p10.agree-accept"
                } else {
                    "power.llvm.classic.agree-accept"
                });
            } else {
                s.count("power.llvm.varcha-unavail-llvm-accept");
            }
        }
        (Ok((i, _)), None) => {
            if i.available {
                s.count("power.llvm.varcha-only");
            } else {
                s.count("power.llvm.agree-unavail-reject");
            }
        }
        (Err(_), Some(_)) => s.count("power.llvm.llvm-only"),
        (Err(_), None) => s.count("power.llvm.agree-reject"),
    }
    lv.map(|(ln, _)| ln)
}

fn distance(mode: u32, from: u64, to: u64) -> i64 {
    let d = to.wrapping_sub(from);
    if mode == 32 {
        d as u32 as i32 as i64
    } else {
        d as i64
    }
}

/// Convert Varcha's PowerPC register names (`r3`, `f1`, `v0`, `vs32`, `acc0`, `cr0`, `pc`)
/// in operand positions into bare integer register numbers accepted by LLVM 21 `llvm-mc`.
fn strip_ppc_regs(s: &str) -> String {
    let Some((mnem, rest)) = s.split_once(' ') else {
        return s.to_string();
    };
    let mut out = String::with_capacity(s.len());
    out.push_str(mnem);
    out.push(' ');
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch.is_ascii_alphabetic() || ch == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let tok = &rest[start..i];
            let mapped = if tok == "pc" {
                Some("0")
            } else if let Some(n) = tok
                .strip_prefix("vs")
                .or_else(|| tok.strip_prefix("acc"))
                .or_else(|| tok.strip_prefix("cr"))
                .or_else(|| tok.strip_prefix('r'))
                .or_else(|| tok.strip_prefix('f'))
                .or_else(|| tok.strip_prefix('v'))
                && !n.is_empty()
                && n.bytes().all(|b| b.is_ascii_digit())
            {
                Some(n)
            } else {
                None
            };
            out.push_str(mapped.unwrap_or(tok));
        } else {
            let c = rest[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

fn ppc_listing_mode(i: &Instruction<'_>, index: usize, aliases: bool) -> Result<String, String> {
    let mut out = String::new();
    let label = label_symbol(index);
    let mode = i.profile.mode;
    let ip = i.ip;
    let absolute = i.modifiers & power::ABSOLUTE != 0;
    let is_addpcis = i.code == power::integer::alu::ADDPCIS;
    let mut resolve = |r: Reference| match r.kind {
        ReferenceKind::Target if !absolute && !is_addpcis => Some(Symbol {
            name: label.as_str(),
            addend: distance(mode, ip, r.address),
        }),
        ReferenceKind::Memory => Some(Symbol {
            name: label.as_str(),
            addend: distance(mode, ip, r.address),
        }),
        _ => None,
    };
    varcha::render(
        i,
        &mut Printer::new(
            &mut out,
            Options {
                syntax: Syntax::Default,
                no_aliases: !aliases,
                ..Default::default()
            },
            Some(&mut resolve),
            None,
        ),
    )
    .map_err(|_| "render failed".to_string())?;
    Ok(strip_ppc_regs(&out))
}

fn ppc_listing(i: &Instruction<'_>, index: usize) -> Result<String, String> {
    ppc_listing_mode(i, index, true)
}

/// Flush batched `llvm-mc` round-trips grouped by profile.
pub fn flush_asm(ctx: &mut PowerCtx, assembler: &mut Assembler, sink: &mut Sink) {
    if ctx.asm_queue.is_empty() {
        return;
    }
    let items = std::mem::take(&mut ctx.asm_queue);
    let mut by_prof: std::collections::BTreeMap<usize, Vec<PowerAsmItem>> =
        std::collections::BTreeMap::new();
    for it in items {
        by_prof.entry(it.profile_idx).or_default().push(it);
    }
    let preamble: [String; 0] = [];
    for (pidx, batch) in by_prof {
        let pp = &ctx.profiles[pidx];
        let Some(kind) = pp.llvm_kind else { continue };
        let Some(disasm) = ctx.llvms[pidx].as_ref() else {
            continue;
        };
        let mut lines = Vec::with_capacity(batch.len());
        let mut originals = Vec::with_capacity(batch.len());
        for (k, it) in batch.iter().enumerate() {
            match varcha::step(pp.profile, &it.bytes, 0, State::default(), true)
                .map_err(|e| format!("{e:?}"))
                .and_then(|(i, _)| ppc_listing(&i, k))
            {
                Ok(t) => {
                    lines.push(t.clone());
                    originals.push(Some(t));
                }
                Err(e) => {
                    sink.fail(
                        "asm.power.redecode",
                        pp.name.clone(),
                        format!("bytes {} : {e}", hex(&it.bytes)),
                    );
                    lines.push("nop".into());
                    originals.push(None);
                }
            }
        }
        let results = assembler.assemble_target(
            kind.triple(),
            kind.cpu(),
            kind.features(),
            &preamble,
            &lines,
        );
        let mut rejected: Vec<(usize, String, String)> = Vec::new();
        for (k, (it, res)) in batch.iter().zip(results).enumerate() {
            let Some(orig) = &originals[k] else { continue };
            match res {
                Assembled::Bytes(b) => {
                    if b == it.bytes {
                        sink.count("asm.power.same-bytes");
                    } else if let Ok((j, _)) =
                        varcha::step(pp.profile, &b, 0, State::default(), true)
                        && j.bytes.len() == b.len()
                        && ppc_listing(&j, k).ok().as_deref() == Some(orig.as_str())
                    {
                        sink.count("asm.power.same-text");
                    } else if let Some((n, lt)) = disasm.decode(&it.bytes, 0)
                        && n == it.bytes.len()
                        && lt.split_whitespace().next() == orig.split_whitespace().next()
                    {
                        sink.count("asm.power.text-differs.same-mnemonic");
                    } else {
                        sink.count("asm.power.text-differs.other");
                    }
                }
                Assembled::Relocated => sink.count("asm.power.relocated"),
                Assembled::Error(msg) => {
                    // Verified LLVM 21.1.8 quirk (backends/power/README.md): llvm-mc accepts
                    // only one-hot FXM masks on mfocrf/mtocrf.
                    let mut parts = orig.split_whitespace();
                    let mnem = parts.next().unwrap_or("");
                    let fxm_non_onehot = matches!(mnem, "mfocrf" | "mtocrf")
                        && varcha::step(pp.profile, &it.bytes, 0, State::default(), true)
                            .ok()
                            .is_some_and(|(i, _)| {
                                let fxm = if mnem == "mfocrf" {
                                    i.operands[1]
                                } else {
                                    i.operands[0]
                                };
                                matches!(fxm, varcha::Operand::Imm(v) if v.count_ones() != 1)
                            });
                    if fxm_non_onehot {
                        sink.count("asm.power.rejected.llvm-non-onehot-fxm");
                    } else {
                        rejected.push((k, orig.clone(), msg));
                    }
                }
            }
        }
        if !rejected.is_empty() {
            // Retry alias-rejected lines using base (no-aliases) spelling so LLVM 21
            // missing aliases (e.g. xxlnot, xxmr, dcbna, SPR aliases) are still verified!
            let mut base_lines = Vec::new();
            let mut base_slots = Vec::new();
            for (k, orig, _msg) in &rejected {
                let alt = varcha::step(pp.profile, &batch[*k].bytes, 0, State::default(), true)
                    .ok()
                    .and_then(|(i, _)| ppc_listing_mode(&i, *k, false).ok());
                if let Some(a) = alt
                    && a != *orig
                {
                    base_slots.push(Some((base_lines.len(), a.clone())));
                    base_lines.push(a);
                } else {
                    base_slots.push(None);
                }
            }
            let base_res = if base_lines.is_empty() {
                Vec::new()
            } else {
                assembler.assemble_target(
                    kind.triple(),
                    kind.cpu(),
                    kind.features(),
                    &preamble,
                    &base_lines,
                )
            };
            let mut still_rejected = Vec::new();
            for ((k, orig, msg), slot) in rejected.into_iter().zip(base_slots) {
                let it = &batch[k];
                if let Some((bidx, alt)) = slot {
                    match base_res.get(bidx) {
                        Some(Assembled::Bytes(b)) if *b == it.bytes => {
                            sink.count("asm.power.alias-fallback.same-bytes");
                            continue;
                        }
                        Some(Assembled::Bytes(b))
                            if varcha::step(pp.profile, b, 0, State::default(), true)
                                .ok()
                                .and_then(|(j, _)| ppc_listing_mode(&j, k, false).ok())
                                .as_deref()
                                == Some(alt.as_str()) =>
                        {
                            sink.count("asm.power.alias-fallback.same-text");
                            continue;
                        }
                        _ => {}
                    }
                }
                still_rejected.push((k, orig, msg));
            }
            let mut own_lines = Vec::new();
            let mut own_slots = Vec::new();
            for (k, _orig, _msg) in &still_rejected {
                if let Some((n, lt)) = disasm.decode(&batch[*k].bytes, 0)
                    && n == batch[*k].bytes.len()
                {
                    own_slots.push(Some(own_lines.len()));
                    own_lines.push(lt);
                } else {
                    own_slots.push(None);
                }
            }
            let own_res = if own_lines.is_empty() {
                Vec::new()
            } else {
                assembler.assemble_target(
                    kind.triple(),
                    kind.cpu(),
                    kind.features(),
                    &preamble,
                    &own_lines,
                )
            };
            for ((k, orig, msg), slot) in still_rejected.into_iter().zip(own_slots) {
                let it = &batch[k];
                let own_fails = match slot {
                    Some(idx) => matches!(own_res.get(idx), Some(Assembled::Error(_)) | None),
                    None => true,
                };
                if own_fails {
                    sink.count("asm.power.rejected.llvm-own-also-fails");
                } else {
                    sink.count("asm.power.rejected.check-needed");
                    sink.findings.push(Finding {
                        key: "asm.power.rejected".into(),
                        signature: format!(
                            "{}:{}",
                            pp.name,
                            orig.split_whitespace().next().unwrap_or("?")
                        ),
                        detail: format!(
                            "profile {} bytes {} listing {orig:?} llvm-mc {msg} seed {:#x} gen {}",
                            pp.name,
                            hex(&it.bytes),
                            it.case_seed,
                            it.generator
                        ),
                    });
                }
            }
        }
    }
}
