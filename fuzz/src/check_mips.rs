//! Per-input, delay-slot, Inst, LLVM-C 21.1.8, and batched llvm-mc checks for MIPS.
use crate::check;
use crate::llvm::{Assembled, Assembler, Disasm, Llvm, label_symbol};
use crate::sink::{Finding, Sink, hex};
use varcha::printing::{Options, Printer, Reference, ReferenceKind, Symbol};
use varcha::{
    Checkpoint, Error, Instruction, NativeDecoder, NativeRecord, NativeView, Profile, State,
    Summary, Syntax, Target, mips,
};

pub struct MipsAsmItem {
    pub profile_idx: usize,
    pub bytes: Vec<u8>,
    pub case_seed: u64,
    pub generator: &'static str,
}

pub struct MipsProfile {
    pub name: String,
    pub profile: Profile,
    pub llvm_kind: Option<Llvm>,
}

pub fn build_profiles() -> Vec<MipsProfile> {
    let mut out = Vec::new();
    for &(base_name, base_prof) in varcha::presets(Target::Mips) {
        for (suf, be) in [("-le", 0u64), ("-be", mips::BIG_ENDIAN)] {
            let p = base_prof.with_options(base_prof.options | be);
            let llvm_kind = llvm_for(p);
            out.push(MipsProfile {
                name: format!("{base_name}{suf}"),
                profile: p,
                llvm_kind,
            });
        }
    }
    // Additional option-bit profiles covering COP2, EVA, LLB, XPA, TLBINV, XNP, NO_FPU.
    let extras: &[(&str, Profile)] = &[
        (
            "mips32r2-ext-le",
            mips::MIPS32
                .with_options(mips::COP2 | mips::EVA | mips::LLB | mips::XPA | mips::TLBINV),
        ),
        (
            "mips32r2-ext-be",
            mips::MIPS32.with_options(
                mips::BIG_ENDIAN | mips::COP2 | mips::EVA | mips::LLB | mips::XPA | mips::TLBINV,
            ),
        ),
        (
            "mips32r6-xnp-nofpu-le",
            mips::MIPS32.with_options(mips::R6 | mips::XNP | mips::NO_FPU | mips::COP2 | mips::EVA),
        ),
        (
            "mips64r2-ps-ext-be",
            mips::MIPS64.with_options(
                mips::BIG_ENDIAN
                    | mips::PAIRED_SINGLE
                    | mips::COP2
                    | mips::EVA
                    | mips::LLB
                    | mips::XPA
                    | mips::TLBINV,
            ),
        ),
        (
            "mips64r6-xnp-ext-le",
            mips::MIPS64.with_options(mips::R6 | mips::XNP | mips::COP2 | mips::EVA | mips::XPA),
        ),
        (
            "micromips32-ext-le",
            mips::MIPS32
                .with_options(mips::MICROMIPS | mips::COP2 | mips::EVA | mips::LLB | mips::XPA),
        ),
        (
            "micromips32r6-ext-be",
            mips::MIPS32.with_options(
                mips::BIG_ENDIAN | mips::MICROMIPS | mips::R6 | mips::XNP | mips::COP2 | mips::EVA,
            ),
        ),
        (
            "mips32r2-ps-le",
            mips::MIPS32.with_options(mips::FP64 | mips::PAIRED_SINGLE | mips::EVA),
        ),
    ];
    for &(name, p) in extras {
        out.push(MipsProfile {
            name: name.to_string(),
            profile: p,
            llvm_kind: llvm_for(p),
        });
    }
    out
}

fn llvm_for(p: Profile) -> Option<Llvm> {
    let o = p.options;
    let be = o & mips::BIG_ENDIAN != 0;
    let r6 = o & mips::R6 != 0;
    let fp64 = o & mips::FP64 != 0;
    if o & mips::MIPS16 != 0 {
        // LLVM 21.1.8 rejects MIPS16 encodings in -disassemble and assembles MIPS16 as MIPS32.
        return None;
    }
    if o & mips::MICROMIPS != 0 {
        if p.mode == 64 {
            // LLVM 21.1.8 aborts with "microMIPS64[R6] is not supported".
            return None;
        }
        return Some(match (r6, fp64, be) {
            (true, _, false) => Llvm::MicroMips32R6Le,
            (true, _, true) => Llvm::MicroMips32R6Be,
            (false, true, false) => Llvm::MicroMips32Fp64Le,
            (false, true, true) => Llvm::MicroMips32Fp64Be,
            (false, false, false) => Llvm::MicroMips32Le,
            (false, false, true) => Llvm::MicroMips32Be,
        });
    }
    Some(match (p.mode == 64, r6, fp64, be) {
        (false, false, false, false) => Llvm::Mips32R2Le,
        (false, false, false, true) => Llvm::Mips32R2Be,
        (false, false, true, false) => Llvm::Mips32R2Fp64Le,
        (false, false, true, true) => Llvm::Mips32R2Fp64Be,
        (false, true, _, false) => Llvm::Mips32R6Le,
        (false, true, _, true) => Llvm::Mips32R6Be,
        (true, false, _, false) => Llvm::Mips64R2Le,
        (true, false, _, true) => Llvm::Mips64R2Be,
        (true, true, _, false) => Llvm::Mips64R6Le,
        (true, true, _, true) => Llvm::Mips64R6Be,
    })
}

pub struct MipsCtx {
    pub profiles: Vec<MipsProfile>,
    pub compacts: Vec<mips::CompactDecoder>,
    pub natives: Vec<NativeDecoder>,
    pub llvms: Vec<Option<Disasm>>,
    pub reassemble: bool,
    pub asm_queue: Vec<MipsAsmItem>,
}

impl MipsCtx {
    pub fn new(reassemble: bool) -> Result<Self, String> {
        let profiles = build_profiles();
        let mut compacts = Vec::with_capacity(profiles.len());
        let mut natives = Vec::with_capacity(profiles.len());
        let mut llvms = Vec::with_capacity(profiles.len());
        for mp in &profiles {
            mips::check_profile(mp.profile)
                .map_err(|e| format!("mips profile {}: {e:?}", mp.name))?;
            compacts.push(mips::CompactDecoder::new(mp.profile).map_err(|e| format!("{e:?}"))?);
            natives.push(NativeDecoder::new(mp.profile).map_err(|e| format!("{e:?}"))?);
            let dis = match mp.llvm_kind {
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
    let align_mask = if p.options & (mips::MIPS16 | mips::MICROMIPS) != 0 {
        !1u64
    } else {
        !3u64
    };
    let ip = match bucket {
        0 => 0x1000,
        1 => width_mask.wrapping_sub(rng_val & 0x1f),
        _ => rng_val,
    };
    ip & width_mask & align_mask
}

pub fn check_case(
    ctx: &mut MipsCtx,
    idx: usize,
    bytes: &[u8],
    ip: u64,
    generator: &'static str,
    seed: u64,
    s: &mut Sink,
) {
    let mp = &ctx.profiles[idx];
    let p = mp.profile;
    let label = mp.name.as_str();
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
        Ok((i, _)) => {
            s.count(format!("{label}.accepted"));
            if !i.available {
                s.count(format!("{label}.unavailable"));
            }
            let valid_len = if p.options & (mips::MIPS16 | mips::MICROMIPS) != 0 {
                matches!(i.bytes.len(), 2 | 4)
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
                    "api.mips-advance",
                    format!("{label}:{}", i.mnemonic),
                    format!(
                        "bytes {} len={} adv={}",
                        hex(bytes),
                        i.bytes.len(),
                        i.advance
                    ),
                );
            }
        }
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("{label}.error.{ek}"));
        }
    }

    // Periodic alignment / 32-bit range / bogus delay-state checks.
    if seed & 63 == 0 {
        check_error_boundaries(label, p, bytes, ip, s);
    }

    check::nonfinal_profile(p, bytes, ip, state, &r1, s);
    check::diagnose_profile(p, bytes, ip, state, &r1, Some(4), s);
    check_compact_and_native(label, p, compact, native, bytes, ip, state, &r1, s);

    if let Ok((i, out_state)) = &r1 {
        check::formatting(i, s);
        run_queries(i);
        check_exact_and_encode(label, p, i, state, s);

        // If this instruction opened a delay slot, validate the follower in `bytes[len..]`.
        if *out_state != State::default() {
            s.count("mips.delay-slot-opened");
            let rest = &bytes[i.bytes.len()..];
            let next_ip = p.next_ip(ip, i.advance);
            check_delay_follower(label, p, compact, native, i, rest, next_ip, *out_state, s);
        }
        if i.modifiers & mips::FORBIDDEN_NEXT != 0 {
            s.count("mips.forbidden-next");
            let pause_bytes = if p.options & mips::BIG_ENDIAN != 0 {
                0x0000_0140u32.to_be_bytes()
            } else {
                0x0000_0140u32.to_le_bytes()
            };
            if let Ok((pause, _)) = varcha::step(
                p,
                &pause_bytes,
                p.next_ip(ip, i.advance),
                State::default(),
                true,
            ) && mips::check_fallthrough(i, &pause) != Err(Error::Context)
            {
                s.fail(
                    "api.mips-fallthrough-pause",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
            if let Ok((nop, _)) = varcha::step(
                p,
                &[0, 0, 0, 0],
                p.next_ip(ip, i.advance),
                State::default(),
                true,
            ) && p.options & mips::MICROMIPS == 0
                && mips::check_fallthrough(i, &nop).is_err()
            {
                s.fail(
                    "api.mips-fallthrough-nop",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
        }
    }

    let llvm_len = llvm.and_then(|l| check_llvm(label, l, p, bytes, ip, &r1, s));
    if let Ok((i, out_state)) = &r1
        && ctx.reassemble
        && llvm.is_some()
        && i.available
        && *out_state == State::default()
        && i.modifiers & (mips::UNPREDICTABLE | mips::PAIR_UNPREDICTABLE) == 0
        && llvm_len == Some(i.bytes.len())
        && (seed & 7 == 0)
    {
        ctx.asm_queue.push(MipsAsmItem {
            profile_idx: idx,
            bytes: i.bytes.to_vec(),
            case_seed: seed,
            generator,
        });
    }
}

fn check_error_boundaries(label: &str, p: Profile, bytes: &[u8], ip: u64, s: &mut Sink) {
    let bad_align = ip | 1;
    let bad_state = State {
        a: u64::from(p.mode) << 8 | p.options | 0x2000_0000,
        b: ip.wrapping_sub(8),
    };
    if bytes.is_empty() {
        // `varcha::step` checks `bytes.is_empty()` before delegating to backend.
        if varcha::step(p, bytes, bad_align, State::default(), true) != Err(Error::Truncated) {
            s.fail("api.mips-empty-step", label, format!("ip {bad_align:#x}"));
        }
        if mips::decode(p, bytes, bad_align, State::default(), true) != Err(Error::Alignment) {
            s.fail(
                "api.mips-align",
                label,
                format!("ip {bad_align:#x} (empty)"),
            );
        }
        if p.mode == 32 {
            let bad_range = (ip & !3) | (1u64 << 32);
            if mips::decode(p, bytes, bad_range, State::default(), true) != Err(Error::Range) {
                s.fail(
                    "api.mips-range",
                    label,
                    format!("ip {bad_range:#x} (empty)"),
                );
            }
        }
        if mips::decode(p, bytes, ip, bad_state, true) != Err(Error::Context) {
            s.fail(
                "api.mips-bad-state",
                label,
                format!("ip {ip:#x} state {bad_state:?} (empty)"),
            );
        }
        return;
    }
    if varcha::step(p, bytes, bad_align, State::default(), true) != Err(Error::Alignment) {
        s.fail(
            "api.mips-align",
            label,
            format!("ip {bad_align:#x} bytes {}", hex(bytes)),
        );
    }
    if p.mode == 32 {
        let bad_range = (ip & !3) | (1u64 << 32);
        if varcha::step(p, bytes, bad_range, State::default(), true) != Err(Error::Range) {
            s.fail(
                "api.mips-range",
                label,
                format!("ip {bad_range:#x} bytes {}", hex(bytes)),
            );
        }
    }
    if varcha::step(p, bytes, ip, bad_state, true) != Err(Error::Context) {
        s.fail(
            "api.mips-bad-state",
            label,
            format!("ip {ip:#x} bytes {} state {bad_state:?}", hex(bytes)),
        );
    }
}

fn run_queries(i: &Instruction<'_>) {
    let _ = mips::delay_slot(i);
    let _ = mips::check_move(i);
    let _ = mips::fp_effects(i);
    if i.profile.options & mips::MIPS16 != 0 {
        let _ = mips::mips16::access(i);
        let _ = mips::mips16::e2::detail(i);
        let _ = mips::mips16::Frame::from_instruction(i);
    } else if i.profile.options & mips::MICROMIPS != 0 {
        let _ = mips::micro::effects(i);
    } else {
        let _ = mips::standard::effects(i);
    }
}

#[allow(clippy::too_many_arguments)]
fn check_delay_follower(
    label: &str,
    p: Profile,
    compact: &mips::CompactDecoder,
    native: &NativeDecoder,
    branch: &Instruction<'_>,
    rest: &[u8],
    next_ip: u64,
    in_state: State,
    s: &mut Sink,
) {
    let fr = varcha::step(p, rest, next_ip, in_state, true);
    check::nonfinal_profile(p, rest, next_ip, in_state, &fr, s);
    check::diagnose_profile(p, rest, next_ip, in_state, &fr, Some(4), s);
    check_compact_and_native(label, p, compact, native, rest, next_ip, in_state, &fr, s);
    let Ok((follower, fout)) = &fr else {
        return;
    };
    s.count("mips.delay-follower-ok");
    if *fout != State::default() {
        s.fail(
            "api.mips-nested-slot",
            format!("{label}:{}+{}", branch.mnemonic, follower.mnemonic),
            format!(
                "branch {} follower {}",
                hex(branch.bytes),
                hex(follower.bytes)
            ),
        );
    }
    if follower.modifiers & mips::SLOT == 0 {
        s.fail(
            "api.mips-slot-flag",
            format!("{label}:{}+{}", branch.mnemonic, follower.mnemonic),
            format!("mods {:#x}", follower.modifiers),
        );
    }
    if mips::check_move(follower) != Err(Error::Context) {
        s.fail(
            "api.mips-check-move-slot",
            format!("{label}:{}", follower.mnemonic),
            format!("ip {next_ip:#x}"),
        );
    }
    let Some(ds) = mips::delay_slot(follower) else {
        s.fail("api.mips-delay-slot-none", label, follower.mnemonic);
        return;
    };
    if ds.origin != branch.ip || ds.annul_on_false != (branch.modifiers & mips::LIKELY != 0) {
        s.fail(
            "api.mips-delay-slot-meta",
            format!("{label}:{}+{}", branch.mnemonic, follower.mnemonic),
            format!(
                "ds={ds:?} branch_ip={:#x} mods={:#x}",
                branch.ip, branch.modifiers
            ),
        );
    }
    check_exact_and_encode(label, p, follower, in_state, s);
    let mut pair_buf = [0u8; 8];
    let r_same = mips::encode_pair(branch, follower, branch.ip, &mut pair_buf);
    if let Ok(n) = r_same {
        s.count("mips.encode-pair.ok");
        let expected_len = branch.bytes.len() + follower.bytes.len();
        if n != expected_len {
            s.fail(
                "api.mips-encode-pair-len",
                format!("{label}:{}+{}", branch.mnemonic, follower.mnemonic),
                format!("got {n} expected {expected_len}"),
            );
        }
        match varcha::step(p, &pair_buf[..n], branch.ip, State::default(), true) {
            Ok((b2, st2)) => {
                match varcha::step(
                    p,
                    &pair_buf[b2.bytes.len()..n],
                    p.next_ip(branch.ip, b2.advance),
                    st2,
                    true,
                ) {
                    Ok((f2, st3))
                        if st3 == State::default()
                            && check::semantic_difference(branch, &b2).is_none()
                            && check::semantic_difference(follower, &f2).is_none() => {}
                    other => s.fail(
                        "api.mips-encode-pair-rt",
                        format!("{label}:{}+{}", branch.mnemonic, follower.mnemonic),
                        format!("follower mismatch: {}", check::outcome(&other)),
                    ),
                }
            }
            other => s.fail(
                "api.mips-encode-pair-rt",
                format!("{label}:{}+{}", branch.mnemonic, follower.mnemonic),
                format!("branch mismatch: {}", check::outcome(&other)),
            ),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_compact_and_native(
    label: &str,
    p: Profile,
    compact: &mips::CompactDecoder,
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
                || v.state() != state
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

    let di = compact.decode_inst_state(bytes, ip, state, true);
    match (r1, &di) {
        (Ok((i, st)), Ok((inst, dst))) => {
            if dst != st || inst.state() != state {
                s.fail(
                    "api.mips-inst-state",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} dst={dst:?} vs {st:?}", hex(bytes)),
                );
            }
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
            "api.decode-inst-state",
            format!("{label}:result"),
            format!(
                "bytes {} ip {ip:#x} {} vs {:?}",
                hex(bytes),
                check::outcome(r1),
                di.as_ref().err()
            ),
        ),
    }
    if state == State::default() {
        let d0 = compact.decode_inst(bytes, ip, true);
        if d0 != di.as_ref().map(|(x, _)| *x).map_err(|e| *e) {
            s.fail(
                "api.decode-inst",
                format!("{label}:mismatch"),
                format!("bytes {} ip {ip:#x}", hex(bytes)),
            );
        }
    }

    let at = Checkpoint {
        position: 3,
        ip,
        state,
    };
    let nv = varcha::CompactReader::read_at(native, bytes, at, true);
    match (r1, &nv) {
        (Ok((i, st)), Ok((NativeView::Mips(v), vs))) => {
            if v.expand() != *i
                || vs != st
                || v.state() != state
                || NativeView::Mips(*v).opcode_offset() != i.opcode_offset
            {
                s.fail(
                    "api.native-view",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
            // NativeView::snapshot must accept matching state and reject mismatched state.
            match NativeView::Mips(*v).snapshot(at) {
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
            let wrong_state = if state == State::default() {
                State { a: 1, b: ip }
            } else {
                State::default()
            };
            let bad_at = Checkpoint {
                state: wrong_state,
                ..at
            };
            if NativeView::Mips(*v).snapshot(bad_at) != Err(Error::Context) {
                s.fail(
                    "api.native-snapshot-state",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} accepted wrong state", hex(bytes)),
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
        (Ok((i, st)), Ok((NativeRecord::Mips(ninst), len, adv, vs))) => {
            if *len != i.bytes.len() || *adv != i.advance || vs != st {
                s.fail(
                    "api.native-record",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} len={len} adv={adv}", hex(bytes)),
                );
            }
            if di.as_ref().ok().map(|(x, _)| x) != Some(ninst) {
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

fn check_inst(label: &str, p: Profile, i: &Instruction<'_>, inst: &mips::Inst, s: &mut Sink) {
    let bits = inst.to_bits();
    if mips::Inst::from_bits(bits) != Some(*inst) {
        s.fail(
            "api.mips-inst-bits",
            format!("{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} bits={bits:?}", hex(i.bytes), i.ip),
        );
    }
    // Forged / noncanonical bit rejections.
    let mut bad = bits;
    bad[3] |= 1 << 31; // profile_slot >> 24 != 0
    if mips::Inst::from_bits(bad).is_some() {
        s.fail("api.mips-inst-forged-prof", label, format!("bits={bad:?}"));
    }
    let mut bad = bits;
    bad[3] |= 1u64 << 40; // flags >> 8 != 0
    if mips::Inst::from_bits(bad).is_some() {
        s.fail("api.mips-inst-forged-flags", label, format!("bits={bad:?}"));
    }
    let mut bad = bits;
    bad[1] |= 1u64 << 63; // modifiers reserved bit
    if mips::Inst::from_bits(bad).is_some() {
        s.fail("api.mips-inst-forged-mods", label, format!("bits={bad:?}"));
    }
    if inst.len() == 2 {
        let mut bad = bits;
        bad[2] |= 0x00ff_0000; // nonzero wire[2] on 2-byte inst
        if mips::Inst::from_bits(bad).is_some() {
            s.fail("api.mips-inst-forged-pad", label, format!("bits={bad:?}"));
        }
    }
    let mut bad = bits;
    bad[2] ^= 1u64 << 32; // corrupt code
    if mips::Inst::from_bits(bad).is_some() {
        s.fail("api.mips-inst-forged-code", label, format!("bits={bad:?}"));
    }
    let mut bad = bits;
    bad[3] ^= 1u64 << 35; // flip available flag
    if mips::Inst::from_bits(bad).is_some() {
        s.fail("api.mips-inst-forged-avail", label, format!("bits={bad:?}"));
    }

    match mips::Inst::from_instruction(i) {
        Ok(rebuilt) if rebuilt == *inst => {}
        other => s.fail(
            "api.mips-inst-from-instruction",
            format!("{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} {other:?} vs {inst:?}",
                hex(i.bytes),
                i.ip
            ),
        ),
    }
    // Stale mnemonic / opcode_offset must be rejected by from_instruction.
    let mut stale = *i;
    stale.mnemonic = "invalid_stale_mnemonic";
    if mips::Inst::from_instruction(&stale).is_ok() {
        s.fail(
            "api.mips-inst-stale-mnem",
            label,
            format!("bytes {}", hex(i.bytes)),
        );
    }
    let mut bad_off = *i;
    bad_off.opcode_offset = 1;
    if mips::Inst::from_instruction(&bad_off).is_ok() {
        s.fail(
            "api.mips-inst-bad-off",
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
            "api.mips-inst-fields",
            format!("{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x}", hex(i.bytes), i.ip),
        );
    }

    // Empty-bytes synthetic from_instruction must agree with encode_inst when available,
    // and reject unavailable instructions.
    let synth = mips::Inst::from_instruction(&expanded);
    if !i.available {
        if synth != Err(Error::Profile) {
            s.fail(
                "api.mips-inst-synth-unavail",
                format!("{label}:{}", i.mnemonic),
                format!("bytes {} ip {:#x} {synth:?}", hex(i.bytes), i.ip),
            );
        }
    } else if matches!(synth, Ok(x) if x != *inst) {
        s.fail(
            "api.mips-inst-synth-mismatch",
            format!("{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} {synth:?} vs {inst:?}",
                hex(i.bytes),
                i.ip
            ),
        );
    }

    if mips::effects_inst(inst) != i.effects || varcha::mips_effects(inst) != i.effects {
        s.fail(
            "api.mips-effects",
            format!("{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x}", hex(i.bytes), i.ip),
        );
    }
    for syntax in [Syntax::Default, Syntax::Gas, Syntax::Intel] {
        let mut txt = String::new();
        let fi = mips::format_inst(inst, &mut txt);
        let fo = varcha::format_owned(i, syntax);
        match (fi, fo) {
            (Ok(()), Ok(exp)) if txt == exp => {}
            (_, exp) => s.fail(
                "api.mips-format-inst",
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
    let e1 = mips::encode_inst(inst, i.ip, &mut b1);
    let e2 = varcha::encode(i, i.ip, &mut b2);
    if !i.available {
        if e1 != Err(Error::Profile) {
            s.fail(
                "api.mips-encode-inst-unavail",
                format!("{label}:{}", i.mnemonic),
                format!("bytes {} {e1:?}", hex(i.bytes)),
            );
        }
    } else {
        match (e1, e2) {
            (Ok(n1), Ok(n2)) if n1 == n2 && b1[..n1] == b2[..n2] => {}
            (r1, r2) if r1 == r2 => {}
            (r1, r2) => s.fail(
                "api.mips-encode-inst",
                format!("{label}:{}", i.mnemonic),
                format!("bytes {} ip {:#x} {r1:?} vs {r2:?}", hex(i.bytes), i.ip),
            ),
        }
    }
    s.count("mips.inst-ok");
}

fn check_exact_and_encode(
    label: &str,
    p: Profile,
    i: &Instruction<'_>,
    state: State,
    s: &mut Sink,
) {
    if !i.available {
        if mips::exact(i) != Err(Error::Profile) {
            s.fail(
                "api.mips-exact-unavail",
                format!("{label}:{}", i.mnemonic),
                format!("bytes {} ip {:#x}", hex(i.bytes), i.ip),
            );
        }
        return;
    }
    match mips::exact(i) {
        Ok(ex) => {
            s.count("mips.exact.ok");
            if check::semantic_difference(i, &ex).is_some() {
                s.fail(
                    "api.mips-exact-diff",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {:#x}", hex(i.bytes), i.ip),
                );
            }
        }
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("mips.exact.refused.{ek}"));
        }
    }
    let mut out = [0u8; 8];
    let n = match varcha::encode(i, i.ip, &mut out) {
        Ok(n) => n,
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("mips.encode.refused.{ek}"));
            return;
        }
    };
    s.count("mips.encode.ok");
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
        s.count("mips.encode.identical");
    }
    match varcha::step(p, bytes, i.ip, state, true) {
        Ok((j, _)) if j.bytes.len() == n && check::semantic_difference(i, &j).is_none() => {
            s.count("mips.encode.roundtrip-ok");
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
    // Check relocation rejection for delay-slot instructions.
    if state != State::default() {
        let moved_ip = p.next_ip(i.ip, 4);
        if moved_ip != i.ip && varcha::encode(i, moved_ip, &mut out) != Err(Error::Context) {
            s.fail(
                "api.mips-encode-slot-move",
                format!("{label}:{}", i.mnemonic),
                format!("bytes {} ip {:#x} -> {moved_ip:#x}", hex(i.bytes), i.ip),
            );
        }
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
                // Report genuine microMIPS/MIPS length mismatches!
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
                s.count(if p.options & mips::MICROMIPS != 0 {
                    "mips.llvm.micro.agree-accept"
                } else {
                    "mips.llvm.std.agree-accept"
                });
            } else {
                s.count("mips.llvm.varcha-unavail-llvm-accept");
            }
        }
        (Ok((i, _)), None) => {
            if i.available {
                s.count("mips.llvm.varcha-only");
            } else {
                s.count("mips.llvm.agree-unavail-reject");
            }
        }
        (Err(_), Some(_)) => s.count("mips.llvm.llvm-only"),
        (Err(_), None) => s.count("mips.llvm.agree-reject"),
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

fn mips_listing(i: &Instruction<'_>, index: usize) -> Result<String, String> {
    let mut out = String::new();
    let label = label_symbol(index);
    let mode = i.profile.mode;
    let ip = i.ip;
    // microMIPS ADDIUPC takes a signed byte offset; AUIPC/ALUIPC take a signed 16-bit upper immediate.
    if i.profile.options & mips::MICROMIPS != 0
        && i.mnemonic == "addiupc"
        && let (varcha::Operand::Reg(r), varcha::Operand::Target(t)) =
            (i.operands[0], i.operands[1])
    {
        return Ok(format!(
            "addiupc ${r}, {}",
            t.wrapping_sub(ip) as u32 as i32
        ));
    }
    if matches!(i.mnemonic, "auipc" | "aluipc")
        && let (varcha::Operand::Reg(r), varcha::Operand::Target(t)) =
            (i.operands[0], i.operands[1])
    {
        let hi = (t.wrapping_sub(ip) as i64 >> 16) as i16;
        return Ok(format!("{} ${r}, {hi}", i.mnemonic));
    }
    // J / JAL / JALX take region-absolute addresses rather than PC-relative offsets.
    let pseudo_direct = (i.profile.options & mips::MICROMIPS == 0
        && matches!(i.code >> 26, 2 | 3 | 29))
        || (i.profile.options & mips::MICROMIPS != 0
            && matches!(i.mnemonic, "j" | "jal" | "jals" | "jalx"));
    let mut resolve = |r: Reference| match r.kind {
        ReferenceKind::Target if !pseudo_direct => Some(Symbol {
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
                ..Default::default()
            },
            Some(&mut resolve),
            None,
        ),
    )
    .map_err(|_| "render failed".to_string())?;
    Ok(out)
}

/// Flush batched `llvm-mc` round-trips grouped by profile.
pub fn flush_asm(ctx: &mut MipsCtx, assembler: &mut Assembler, sink: &mut Sink) {
    if ctx.asm_queue.is_empty() {
        return;
    }
    let items = std::mem::take(&mut ctx.asm_queue);
    let mut by_prof: std::collections::BTreeMap<usize, Vec<MipsAsmItem>> =
        std::collections::BTreeMap::new();
    for it in items {
        by_prof.entry(it.profile_idx).or_default().push(it);
    }
    for (pidx, batch) in by_prof {
        let mp = &ctx.profiles[pidx];
        let Some(kind) = mp.llvm_kind else { continue };
        let Some(disasm) = ctx.llvms[pidx].as_ref() else {
            continue;
        };
        let mut preamble: Vec<String> = vec![
            ".set noreorder".into(),
            ".set noat".into(),
            ".set nomacro".into(),
        ];
        if mp.profile.options & mips::MICROMIPS != 0 {
            preamble.push(".set micromips".into());
        }
        let mut lines = Vec::with_capacity(batch.len());
        let mut originals = Vec::with_capacity(batch.len());
        for (k, it) in batch.iter().enumerate() {
            match varcha::step(mp.profile, &it.bytes, 0, State::default(), true)
                .map_err(|e| format!("{e:?}"))
                .and_then(|(i, _)| mips_listing(&i, k))
            {
                Ok(t) => {
                    lines.push(t.clone());
                    originals.push(Some(t));
                }
                Err(e) => {
                    sink.fail(
                        "asm.mips.redecode",
                        mp.name.clone(),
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
                        sink.count("asm.mips.same-bytes");
                    } else if let Ok((j, _)) =
                        varcha::step(mp.profile, &b, 0, State::default(), true)
                        && j.bytes.len() == b.len()
                        && mips_listing(&j, k).ok().as_deref() == Some(orig.as_str())
                    {
                        sink.count("asm.mips.same-text");
                    } else if let Some((n, lt)) = disasm.decode(&it.bytes, 0)
                        && n == it.bytes.len()
                        && lt.split_whitespace().next() == orig.split_whitespace().next()
                    {
                        sink.count("asm.mips.text-differs.same-mnemonic");
                    } else {
                        sink.count("asm.mips.text-differs.other");
                    }
                }
                Assembled::Relocated => sink.count("asm.mips.relocated"),
                Assembled::Error(msg) => {
                    // Known LLVM 21.1.8 quirks documented in backends/mips/README.md:
                    // - LLVM lacks standalone `jalr16`/`jalrc16` spellings.
                    // - LLVM treats microMIPS R6 PC21 compact branches as S1 instead of S2
                    //   when evaluating label fixups (`out of range PC21 fixup`).
                    let mnem = orig.split_whitespace().next().unwrap_or("");
                    if mp.profile.options & mips::MICROMIPS != 0
                        && matches!(mnem, "jalr16" | "jalrc16")
                    {
                        sink.count("asm.mips.rejected.llvm-lacks-jalr16-spelling");
                    } else if mp.profile.options & (mips::MICROMIPS | mips::R6)
                        == (mips::MICROMIPS | mips::R6)
                        && (msg.contains("out of range PC21 fixup")
                            || msg.contains("out of range PC7 fixup"))
                    {
                        sink.count("asm.mips.rejected.llvm-micromips-r6-pc-s1-fixup");
                    } else if orig == "wait 0" {
                        sink.count("asm.mips.rejected.llvm-wait-zero-operand");
                    } else if mnem == "break" && msg.contains("expected 10-bit unsigned immediate")
                    {
                        sink.count("asm.mips.rejected.llvm-break-20bit-code");
                    } else if mp.profile.options & mips::R6 == 0
                        && matches!(mnem, "div" | "divu" | "ddiv" | "ddivu")
                        && msg.contains("pseudo-instruction requires $at")
                    {
                        sink.count("asm.mips.rejected.llvm-div-two-op-macro");
                    } else if matches!(mnem, "llwp" | "scwp" | "lldp" | "scdp" | "llwpe" | "scwpe")
                    {
                        sink.count("asm.mips.rejected.llvm-lacks-paired-reservation");
                    } else {
                        rejected.push((k, orig.clone(), msg));
                    }
                }
            }
        }
        if !rejected.is_empty() {
            let mut own_lines = Vec::new();
            let mut own_slots = Vec::new();
            for (k, _orig, _msg) in &rejected {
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
            for ((k, orig, msg), slot) in rejected.into_iter().zip(own_slots) {
                let it = &batch[k];
                let own_fails = match slot {
                    Some(idx) => matches!(own_res.get(idx), Some(Assembled::Error(_)) | None),
                    None => true,
                };
                if own_fails {
                    sink.count("asm.mips.rejected.llvm-own-also-fails");
                } else {
                    sink.count("asm.mips.rejected.check-needed");
                    sink.findings.push(Finding {
                        key: "asm.mips.rejected".into(),
                        signature: format!(
                            "{}:{}",
                            mp.name,
                            orig.split_whitespace().next().unwrap_or("?")
                        ),
                        detail: format!(
                            "profile {} bytes {} listing {orig:?} llvm-mc {msg} seed {:#x} gen {}",
                            mp.name,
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
