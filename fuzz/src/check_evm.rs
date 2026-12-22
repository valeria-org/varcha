//! Per-input, stream, static-analysis, and EOF v1 checks for legacy EVM.
use crate::check;
use crate::gen_evm;
use crate::rng::Rng;
use crate::sink::{Sink, hex};
use crate::stream;
use varcha::{
    Checkpoint, Error, Instruction, NativeDecoder, NativeRecord, NativeView, Profile, State,
    Summary, Syntax, evm,
};

const MAX_SCRATCH: usize = 256 * 1024;

pub struct EvmCtx {
    pub profiles: Vec<(&'static str, Profile)>,
    pub compacts: Vec<evm::CompactDecoder>,
    pub natives: Vec<NativeDecoder>,
}

impl EvmCtx {
    pub fn new() -> Result<Self, String> {
        let profiles: Vec<(&'static str, Profile)> = evm::FORKS
            .iter()
            .map(|f| {
                let name = match f {
                    evm::Fork::Frontier => "frontier",
                    evm::Fork::Homestead => "homestead",
                    evm::Fork::Byzantium => "byzantium",
                    evm::Fork::Constantinople => "constantinople",
                    evm::Fork::Istanbul => "istanbul",
                    evm::Fork::London => "london",
                    evm::Fork::Paris => "paris",
                    evm::Fork::Shanghai => "shanghai",
                    evm::Fork::Cancun => "cancun",
                    evm::Fork::Prague => "prague",
                    evm::Fork::Osaka => "osaka",
                };
                (name, f.profile())
            })
            .collect();
        let mut compacts = Vec::with_capacity(profiles.len());
        let mut natives = Vec::with_capacity(profiles.len());
        for (name, p) in &profiles {
            evm::check_profile(*p).map_err(|e| format!("evm fork {name}: {e:?}"))?;
            compacts.push(evm::CompactDecoder::new(*p).map_err(|e| format!("{e:?}"))?);
            natives.push(NativeDecoder::new(*p).map_err(|e| format!("{e:?}"))?);
        }
        Ok(Self {
            profiles,
            compacts,
            natives,
        })
    }

    pub fn pick(&self, seed: u64) -> (&'static str, Profile, &evm::CompactDecoder, &NativeDecoder) {
        let idx = (seed as usize) % self.profiles.len();
        (
            self.profiles[idx].0,
            self.profiles[idx].1,
            &self.compacts[idx],
            &self.natives[idx],
        )
    }
}

/// Documented `Error::Unsupported` boundary for `evm::Inst`:
/// `PUSH17`..`PUSH32` whose zero-padded 256-bit value has any nonzero bit in the high 128 bits.
pub fn inst_unsupported(i: &Instruction<'_>) -> bool {
    if !i.available {
        return false;
    }
    let Some(width) = evm::push_width(i.code) else {
        return false;
    };
    if width <= 16 {
        return false;
    }
    let mut val = [0u8; 32];
    let raw = &i.bytes[1..];
    val[32 - width..][..raw.len()].copy_from_slice(raw);
    val[..16].iter().any(|&b| b != 0)
}

pub fn check_case(ctx: &EvmCtx, bytes: &[u8], ip: u64, seed: u64, s: &mut Sink) {
    let (label, p, compact, native) = ctx.pick(seed);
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
        Ok((i, out)) => {
            s.count(format!("evm.{label}.accepted"));
            if !i.available {
                s.count(format!("evm.{label}.unavailable"));
            }
            if *out != state {
                s.fail(
                    "api.evm-state",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} state {out:?}", hex(bytes)),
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
            let expected_adv = 1 + evm::push_width(i.code).unwrap_or(0) as u64;
            if i.advance != expected_adv {
                s.fail(
                    "api.evm-advance",
                    format!("{label}:{}", i.mnemonic),
                    format!(
                        "bytes {} ip {ip:#x} adv={} expected={expected_adv}",
                        hex(bytes),
                        i.advance
                    ),
                );
            }
            if i.bytes.len() as u64 != i.advance {
                s.count("evm.short-push-ok");
            }
        }
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("evm.{label}.error.{ek}"));
        }
    }
    check::nonfinal_profile(p, bytes, ip, state, &r1, s);
    check::diagnose_profile(p, bytes, ip, state, &r1, Some(33), s);
    check_compact_and_native(label, p, compact, native, bytes, ip, state, &r1, s);
    if let Ok((i, _)) = &r1 {
        check::formatting(i, s);
        check_encode(label, p, i, s);
    }
    // Exercise static analyzers on the input buffer (zero panics).
    check_analyze(label, p, bytes, s);
}

#[allow(clippy::too_many_arguments)]
fn check_compact_and_native(
    label: &str,
    p: Profile,
    compact: &evm::CompactDecoder,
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
                || v.flow() != i.flow
                || v.mnemonic() != i.mnemonic
                || v.operands() != i.operands
                || v.expand() != *i
                || v.summary(5) != Summary::from_instruction(i, 5)
                || vs != st
            {
                s.fail(
                    "api.compact-view",
                    format!("evm:{label}:{}", i.mnemonic),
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
            format!("evm:{label}:result"),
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
            format!("evm:{label}:scan"),
            format!("bytes {} ip {ip:#x} {scan:?} vs {expect_scan:?}", hex(bytes)),
        );
    }

    let at = Checkpoint {
        position: 3,
        ip,
        state,
    };
    let nv = varcha::CompactReader::read_at(native, bytes, at, true);
    match (r1, &nv) {
        (Ok((i, st)), Ok((NativeView::Evm(v), vs))) => {
            if v.expand() != *i
                || vs != st
                || NativeView::Evm(*v).opcode_offset() != i.opcode_offset
            {
                s.fail(
                    "api.native-view",
                    format!("evm:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
        }
        (Err(a), Err(b)) if a == b => {}
        _ => s.fail(
            "api.native-view",
            format!("evm:{label}:result"),
            format!(
                "bytes {} ip {ip:#x} {} vs {:?}",
                hex(bytes),
                check::outcome(r1),
                nv.as_ref().err()
            ),
        ),
    }

    let nr = varcha::RecordReader::record_at(native, bytes, at, true);
    let di = compact.decode_inst(bytes, ip, true);
    match (r1, &di, &nr) {
        (Ok((i, _)), Err(Error::Unsupported), Err(Error::Unsupported)) => {
            if !inst_unsupported(i) {
                s.fail(
                    "api.evm-inst-unexpected-unsupported",
                    format!("evm:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} {}", hex(bytes), check::describe(i)),
                );
            }
            if evm::Inst::from_instruction(i) != Err(Error::Unsupported) {
                s.fail(
                    "api.evm-inst-from-unsupported",
                    format!("evm:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
            s.count("evm.inst-unsupported-ok");
        }
        (Ok((i, st)), Ok(inst), Ok((NativeRecord::Evm(ninst), len, adv, vs))) => {
            if inst_unsupported(i) {
                s.fail(
                    "api.evm-inst-expected-unsupported",
                    format!("evm:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
            if ninst != inst || *len != i.bytes.len() || *adv != i.advance || vs != st {
                s.fail(
                    "api.native-record",
                    format!("evm:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} len={len} adv={adv}", hex(bytes)),
                );
            }
            check_inst(label, p, i, inst, s);
        }
        (Err(a), Err(b), Err(c)) if a == b && a == c => {}
        _ => s.fail(
            "api.native-record",
            format!("evm:{label}:result"),
            format!(
                "bytes {} ip {ip:#x} step={} di={:?} nr={:?}",
                hex(bytes),
                check::outcome(r1),
                di.as_ref().err(),
                nr.as_ref().err()
            ),
        ),
    }
}

fn check_inst(label: &str, p: Profile, i: &Instruction<'_>, inst: &evm::Inst, s: &mut Sink) {
    let bits = inst.to_bits();
    if evm::Inst::from_bits(bits) != Some(*inst) {
        s.fail(
            "api.evm-inst-bits",
            format!("evm:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} bits={bits:?}", hex(i.bytes), i.ip),
        );
    }
    match evm::Inst::from_instruction(i) {
        Ok(rebuilt) if rebuilt == *inst => {}
        other => s.fail(
            "api.evm-inst-from-instruction",
            format!("evm:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} {other:?} vs {inst:?}", hex(i.bytes), i.ip),
        ),
    }
    let expanded = inst.to_instruction(p, i.bytes);
    if inst.len() != i.bytes.len()
        || inst.advance() != i.advance
        || inst.mnemonic() != i.mnemonic
        || inst.code() != i.code
        || expanded != *i
    {
        s.fail(
            "api.evm-inst-fields",
            format!("evm:{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} len={}/{} adv={}/{}",
                hex(i.bytes),
                i.ip,
                inst.len(),
                i.bytes.len(),
                inst.advance(),
                i.advance
            ),
        );
    }
    let eff = varcha::evm_effects(inst);
    if eff != i.effects {
        s.fail(
            "api.evm-effects",
            format!("evm:{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} {eff:?} vs {:?}",
                hex(i.bytes),
                i.ip,
                i.effects
            ),
        );
    }
    let mut txt = String::new();
    let fi = evm::format_inst(inst, &mut txt);
    let fo = varcha::format_owned(i, Syntax::Default);
    match (fi, fo) {
        (Ok(()), Ok(exp)) if txt == exp => {}
        (_, exp) => s.fail(
            "api.evm-format-inst",
            format!("evm:{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} inst={txt:?} full={exp:?}",
                hex(i.bytes),
                i.ip
            ),
        ),
    }
    let mut b1 = [0u8; 64];
    let mut b2 = [0u8; 64];
    let e1 = evm::encode_inst(inst, i.ip, &mut b1);
    let e2 = varcha::encode(i, i.ip, &mut b2);
    match (e1, e2) {
        (Ok(n1), Ok(n2)) if n1 == n2 && b1[..n1] == b2[..n2] => {}
        (r1, r2) if r1 == r2 => {}
        (r1, r2) => s.fail(
            "api.evm-encode-inst",
            format!("evm:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} {r1:?} vs {r2:?}", hex(i.bytes), i.ip),
        ),
    }
    s.count("evm.inst-ok");
}

fn check_encode(label: &str, p: Profile, i: &Instruction<'_>, s: &mut Sink) {
    let ex = evm::exact(i);
    if !i.available {
        if ex != Err(Error::Profile) {
            s.fail(
                "api.evm-exact-unavailable",
                format!("evm:{label}:{}", i.mnemonic),
                format!("bytes {} ip {:#x} -> {ex:?}", hex(i.bytes), i.ip),
            );
        }
    } else if i.bytes.len() as u64 == i.advance
        && let Err(e) = ex
    {
        s.fail(
            "api.evm-exact",
            format!("evm:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} -> {e:?}", hex(i.bytes), i.ip),
        );
    }
    let mut out = [0u8; 64];
    let n = match varcha::encode(i, i.ip, &mut out) {
        Ok(n) => n,
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("evm.encode.refused.{ek}"));
            return;
        }
    };
    s.count("evm.encode.ok");
    let bytes = out[..n].to_vec();
    let mut short = vec![0u8; n - 1];
    if varcha::encode(i, i.ip, &mut short) != Err(Error::Capacity(n)) {
        s.fail(
            "encode.capacity",
            format!("evm:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} len={n}", hex(i.bytes), i.ip),
        );
    }
    if bytes == i.bytes {
        s.count("evm.encode.identical");
    }
    let short_push = i.bytes.len() as u64 != i.advance;
    match varcha::step(p, &bytes, i.ip, State::default(), true) {
        Ok((j, _))
            if j.bytes.len() == n
                && (!short_push
                    && check::semantic_difference(i, &j).is_none()
                    || short_push
                        && n as u64 == i.advance
                        && bytes.starts_with(i.bytes)
                        && bytes[i.bytes.len()..].iter().all(|&b| b == 0)
                        && j.code == i.code
                        && j.mnemonic == i.mnemonic
                        && j.flow == i.flow
                        && j.advance == i.advance) =>
        {
            s.count("evm.encode.roundtrip-ok");
        }
        other => s.fail(
            "encode.roundtrip",
            format!("evm:{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} -> {} -> {}",
                hex(i.bytes),
                i.ip,
                hex(&bytes),
                check::outcome(&other)
            ),
        ),
    }
}

fn check_analyze(label: &str, p: Profile, code: &[u8], s: &mut Sink) {
    let mut bmp = vec![0u8; evm::analyze::bitmap_len(code.len()).max(1)];
    let map = match evm::analyze::build_jumpdests(code, &mut bmp) {
        Ok(m) => m,
        Err(e) => {
            s.fail(
                "evm.analyze.jumpdests",
                label,
                format!("code {} err={e:?}", hex(code)),
            );
            return;
        }
    };
    for off in map.iter() {
        if !evm::is_jumpdest(code, off) {
            s.fail(
                "evm.analyze.jumpdest-mismatch",
                label,
                format!("code {} off={off}", hex(code)),
            );
            return;
        }
    }
    let mut jumps = vec![
        evm::analyze::StaticJump {
            push_offset: 0,
            jump_offset: 0,
            kind: evm::analyze::JumpKind::Jump,
            raw_target: [0; 32],
            target: None,
            status: evm::analyze::JumpStatus::InvalidDest,
        };
        code.len().max(1)
    ];
    let _ = evm::analyze::validate_jumps(p, code, &map, &mut jumps);

    let mut blocks = vec![
        evm::analyze::BasicBlock {
            start: 0,
            end: 0,
            inst_count: 0,
            min_stack: 0,
            max_growth: 0,
            delta: 0,
            end_flow: varcha::Flow::Next,
            fallthrough: None,
            static_target: None,
            dynamic_jump: false,
        };
        code.len().max(1)
    ];
    let _ = evm::analyze::build_blocks(p, code, &map, &mut blocks);
    let mut states = vec![
        evm::analyze::BlockStackState {
            start: 0,
            reachable: false,
            entry_min: u16::MAX,
            entry_max: 0,
            underflow: false,
            overflow: false,
            joined: false,
        };
        code.len().max(1)
    ];
    if let Err(e) = evm::analyze::analyze_stack(p, code, &map, &mut blocks, &mut states) {
        s.fail(
            "evm.analyze.stack",
            label,
            format!("code {} err={e:?}", hex(code)),
        );
    } else {
        s.count("evm.analyze.ok");
    }
}

pub fn check_stream(ctx: &EvmCtx, buf: &[u8], base: u64, seed: u64, s: &mut Sink) {
    let (_, p, _, _) = ctx.pick(seed);
    stream::check(p, buf, base, s);
}

pub fn check_eof(rng: &mut Rng, s: &mut Sink) {
    let blob = gen_evm::eof_blob(rng);
    s.count("evm.eof.checked");
    let c = match evm::eof::parse_eof(&blob) {
        Ok(c) => {
            s.count("evm.eof.parse-ok");
            c
        }
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("evm.eof.parse-err.{ek}"));
            return;
        }
    };
    let need = evm::eof::scratch_len(&c);
    if need > MAX_SCRATCH {
        s.count("evm.eof.scratch-skip");
        return;
    }
    let mut scratch = vec![0u16; need.max(1)];
    match evm::eof::validate_eof(&c, &mut scratch) {
        Ok(()) => s.count("evm.eof.validate-ok"),
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("evm.eof.validate-err.{ek}"));
        }
    }
    for i in 0..c.container_count() {
        if let Some(sub) = c.container_section(i)
            && let Ok(sc) = evm::eof::parse_eof(sub)
        {
            let sneed = evm::eof::scratch_len(&sc);
            if sneed <= MAX_SCRATCH {
                let mut sbuf = vec![0u16; sneed.max(1)];
                let _ = evm::eof::validate_eof(&sc, &mut sbuf);
            }
        }
    }
}
