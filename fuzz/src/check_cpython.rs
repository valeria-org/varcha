//! Per-input, stream, `.pyc` marshal v4, and stack-analysis checks for CPython.
use crate::check;
use crate::gen_cpython;
use crate::rng::Rng;
use crate::sink::{Sink, hex};
use crate::stream;
use varcha::{
    Checkpoint, Error, Instruction, NativeDecoder, NativeRecord, NativeView, Profile, State,
    Summary, Syntax, cpython,
};

const MAX_SCRATCH: usize = 256 * 1024;
const MAX_REFS: usize = 256;

pub struct CPythonCtx {
    pub profiles: Vec<(&'static str, Profile)>,
    pub compacts: Vec<cpython::CompactDecoder>,
    pub natives: Vec<NativeDecoder>,
}

impl CPythonCtx {
    pub fn new() -> Result<Self, String> {
        let profiles = vec![
            ("py311", cpython::PY311),
            ("py312", cpython::PY312),
            ("py311-adaptive", cpython::PY311_ADAPTIVE),
            ("py312-adaptive", cpython::PY312_ADAPTIVE),
            ("py312-monitored", cpython::PY312_MONITORED),
        ];
        let mut compacts = Vec::with_capacity(profiles.len());
        let mut natives = Vec::with_capacity(profiles.len());
        for (name, p) in &profiles {
            cpython::check_profile(*p).map_err(|e| format!("cpython {name}: {e:?}"))?;
            compacts.push(cpython::CompactDecoder::new(*p).map_err(|e| format!("{e:?}"))?);
            natives.push(NativeDecoder::new(*p).map_err(|e| format!("{e:?}"))?);
        }
        Ok(Self {
            profiles,
            compacts,
            natives,
        })
    }

    pub fn pick(&self, seed: u64) -> (&'static str, Profile, &cpython::CompactDecoder, &NativeDecoder) {
        let idx = (seed as usize) % self.profiles.len();
        (
            self.profiles[idx].0,
            self.profiles[idx].1,
            &self.compacts[idx],
            &self.natives[idx],
        )
    }
}

/// Documented `Error::Unsupported` boundary for `cpython::Inst`:
/// adaptive/monitored instructions with more than 6 inline cache words.
pub fn inst_unsupported(p: Profile, i: &Instruction<'_>) -> bool {
    if p.options & cpython::ADAPTIVE == 0 {
        return false;
    }
    let Ok(code) = u8::try_from(i.code) else {
        return false;
    };
    cpython::cache_words_for(p, code) > 6
}

pub fn check_case(ctx: &CPythonCtx, bytes: &[u8], ip: u64, seed: u64, s: &mut Sink) {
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
            s.count(format!("cpython.{label}.accepted"));
            if *out != state {
                s.fail(
                    "api.cpython-state",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} state {out:?}", hex(bytes)),
                );
            }
            if i.bytes.is_empty()
                || !i.bytes.len().is_multiple_of(2)
                || i.bytes.len() > bytes.len()
                || i.bytes != &bytes[..i.bytes.len()]
            {
                s.fail(
                    "api.span",
                    label,
                    format!("bytes {} {}", hex(bytes), check::describe(i)),
                );
            }
            if i.advance != i.bytes.len() as u64 {
                s.fail(
                    "api.cpython-advance",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} len={} adv={}", hex(bytes), i.bytes.len(), i.advance),
                );
            }
        }
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("cpython.{label}.error.{ek}"));
        }
    }
    check::nonfinal_profile(p, bytes, ip, state, &r1, s);
    check::diagnose_profile(p, bytes, ip, state, &r1, Some(28), s);
    check_compact_and_native(label, p, compact, native, bytes, ip, state, &r1, s);
    if let Ok((i, _)) = &r1 {
        check::formatting(i, s);
        check_queries(p, i);
        check_encode(label, p, i, s);
    }
}

#[allow(clippy::too_many_arguments)]
fn check_compact_and_native(
    label: &str,
    p: Profile,
    compact: &cpython::CompactDecoder,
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
                || v.opcode_offset() != i.opcode_offset
                || v.flow() != i.flow
                || v.mnemonic() != i.mnemonic
                || v.operands() != i.operands
                || v.expand() != *i
                || v.summary(5) != Summary::from_instruction(i, 5)
                || vs != st
            {
                s.fail(
                    "api.compact-view",
                    format!("cpython:{label}:{}", i.mnemonic),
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
            format!("cpython:{label}:result"),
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
            format!("cpython:{label}:scan"),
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
        (Ok((i, st)), Ok((NativeView::CPython(v), vs))) => {
            if v.expand() != *i
                || vs != st
                || NativeView::CPython(*v).opcode_offset() != i.opcode_offset
            {
                s.fail(
                    "api.native-view",
                    format!("cpython:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
        }
        (Err(a), Err(b)) if a == b => {}
        _ => s.fail(
            "api.native-view",
            format!("cpython:{label}:result"),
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
            if !inst_unsupported(p, i) {
                s.fail(
                    "api.cpython-inst-unexpected-unsupported",
                    format!("cpython:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} {}", hex(bytes), check::describe(i)),
                );
            }
            if cpython::Inst::from_instruction(i) != Err(Error::Unsupported) {
                s.fail(
                    "api.cpython-inst-from-unsupported",
                    format!("cpython:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
            s.count("cpython.inst-unsupported-ok");
        }
        (Ok((i, st)), Ok(inst), Ok((NativeRecord::CPython(ninst), len, adv, vs))) => {
            if inst_unsupported(p, i) {
                s.fail(
                    "api.cpython-inst-expected-unsupported",
                    format!("cpython:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
            if ninst != inst || *len != i.bytes.len() || *adv != i.advance || vs != st {
                s.fail(
                    "api.native-record",
                    format!("cpython:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} len={len} adv={adv}", hex(bytes)),
                );
            }
            check_inst(label, p, i, inst, s);
        }
        (Err(a), Err(b), Err(c)) if a == b && a == c => {}
        _ => s.fail(
            "api.native-record",
            format!("cpython:{label}:result"),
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

fn check_inst(label: &str, p: Profile, i: &Instruction<'_>, inst: &cpython::Inst, s: &mut Sink) {
    let bits = inst.to_bits();
    if cpython::Inst::from_bits(bits) != Some(*inst) {
        s.fail(
            "api.cpython-inst-bits",
            format!("cpython:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} bits={bits:?}", hex(i.bytes), i.ip),
        );
    }
    match cpython::Inst::from_instruction(i) {
        Ok(rebuilt) if rebuilt == *inst => {}
        other => s.fail(
            "api.cpython-inst-from-instruction",
            format!("cpython:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} {other:?} vs {inst:?}", hex(i.bytes), i.ip),
        ),
    }
    let expanded = inst.to_instruction(p, i.bytes);
    if inst.len() != i.bytes.len()
        || inst.advance() != i.advance
        || inst.opcode_offset() != i.opcode_offset
        || inst.mnemonic() != i.mnemonic
        || inst.code() != i.code
        || inst.operands() != i.operands
        || expanded != *i
    {
        s.fail(
            "api.cpython-inst-fields",
            format!("cpython:{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} len={}/{} adv={}/{} off={}/{}",
                hex(i.bytes),
                i.ip,
                inst.len(),
                i.bytes.len(),
                inst.advance(),
                i.advance,
                inst.opcode_offset(),
                i.opcode_offset
            ),
        );
    }
    let eff = varcha::cpython_effects(inst);
    if eff != i.effects {
        s.fail(
            "api.cpython-effects",
            format!("cpython:{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} {eff:?} vs {:?}",
                hex(i.bytes),
                i.ip,
                i.effects
            ),
        );
    }
    let mut txt = String::new();
    let fi = cpython::format_inst(inst, &mut txt);
    let fo = varcha::format_owned(i, Syntax::Default);
    match (fi, fo) {
        (Ok(()), Ok(exp)) if txt == exp => {}
        (_, exp) => s.fail(
            "api.cpython-format-inst",
            format!("cpython:{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} inst={txt:?} full={exp:?}",
                hex(i.bytes),
                i.ip
            ),
        ),
    }
    let mut b1 = [0u8; 64];
    let mut b2 = [0u8; 64];
    let e1 = cpython::encode_inst(inst, i.ip, &mut b1);
    let e2 = varcha::encode(i, i.ip, &mut b2);
    match (e1, e2) {
        (Ok(n1), Ok(n2)) if n1 == n2 && b1[..n1] == b2[..n2] => {}
        (r1, r2) if r1 == r2 => {}
        (r1, r2) => s.fail(
            "api.cpython-encode-inst",
            format!("cpython:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} {r1:?} vs {r2:?}", hex(i.bytes), i.ip),
        ),
    }
    s.count("cpython.inst-ok");
}

fn check_queries(p: Profile, i: &Instruction<'_>) {
    if let Ok(code) = u8::try_from(i.code) {
        let _ = cpython::baseline_opcode(p, code);
        let _ = cpython::cache_layout(p, code);
        let _ = cpython::operand_spec(p, code);
        let arg = i.bytes.get(i.opcode_offset + 1).copied().unwrap_or(0);
        let _ = cpython::monitoring_event(p, code, arg);
    }
    let _ = cpython::word_for(p, i.bytes, true);
}

fn check_encode(label: &str, p: Profile, i: &Instruction<'_>, s: &mut Sink) {
    let ex = cpython::exact(i);
    if p.options & cpython::ADAPTIVE != 0 {
        if ex != Err(Error::Context) {
            s.fail(
                "api.cpython-exact-adaptive",
                format!("cpython:{label}:{}", i.mnemonic),
                format!("bytes {} ip {:#x} -> {ex:?}", hex(i.bytes), i.ip),
            );
        }
    } else if let Err(e) = ex {
        let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
        s.count(format!("cpython.exact.refused.{ek}"));
    } else {
        s.count("cpython.exact.ok");
    }
    let mut out = [0u8; 64];
    let n = match varcha::encode(i, i.ip, &mut out) {
        Ok(n) => n,
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("cpython.encode.refused.{ek}"));
            return;
        }
    };
    s.count("cpython.encode.ok");
    let bytes = out[..n].to_vec();
    let mut short = vec![0u8; n - 1];
    if varcha::encode(i, i.ip, &mut short) != Err(Error::Capacity(n)) {
        s.fail(
            "encode.capacity",
            format!("cpython:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} len={n}", hex(i.bytes), i.ip),
        );
    }
    if bytes == i.bytes {
        s.count("cpython.encode.identical");
    }
    match varcha::step(p, &bytes, i.ip, State::default(), true) {
        Ok((j, _)) if j.bytes.len() == n && check::semantic_difference(i, &j).is_none() => {
            s.count("cpython.encode.roundtrip-ok");
        }
        other => s.fail(
            "encode.roundtrip",
            format!("cpython:{label}:{}", i.mnemonic),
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

pub fn check_stream(ctx: &CPythonCtx, buf: &[u8], base: u64, seed: u64, s: &mut Sink) {
    let (_, p, _, _) = ctx.pick(seed);
    stream::check(p, buf, base, s);
}

pub fn check_pyc_and_stack(rng: &mut Rng, s: &mut Sink) {
    let blob = gen_cpython::pyc_blob(rng);
    s.count("cpython.pyc.checked");
    let _ = cpython::pyc::parse_header(&blob);
    let mut refs = vec![cpython::pyc::RefEntry::default(); MAX_REFS];
    match cpython::pyc::parse(&blob, &mut refs) {
        Ok(pyc) => {
            s.count("cpython.pyc.parse-ok");
            if let Ok(root) = pyc.root()
                && let Ok(need) = cpython::metadata::stack_scratch(root.code.len())
                && need <= MAX_SCRATCH
            {
                let mut sc = vec![0u8; need.max(1)];
                match cpython::metadata::analyze_stack(
                    root.profile,
                    root.code,
                    Some(root.exceptiontable),
                    root.stacksize,
                    &mut sc,
                ) {
                    Ok(_) => s.count("cpython.stack.ok"),
                    Err(e) => {
                        let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
                        s.count(format!("cpython.stack.err.{ek}"));
                    }
                }
            }
            let _ = pyc.visit_codes(|co| {
                let _ = cpython::metadata::exceptions(Some(co.exceptiontable), co.code.len() as u64);
                let _ = cpython::metadata::locations(
                    Some(co.linetable),
                    co.code.len() as u64,
                    co.firstlineno,
                );
                Ok(())
            });
        }
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("cpython.pyc.parse-err.{ek}"));
        }
    }
}
