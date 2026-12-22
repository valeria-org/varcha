//! Per-input, stream, and module validation checks for WebAssembly.
use crate::check;
use crate::gen_wasm;
use crate::rng::Rng;
use crate::sink::{Sink, hex};
use crate::stream;
use varcha::{
    Checkpoint, Error, Instruction, NativeDecoder, NativeRecord, NativeView, Operand, Profile,
    State, Summary, Syntax, Target, wasm,
};

const MAX_SCRATCH: usize = 1024 * 1024;
const MAX_FRAMES: usize = 256;

pub struct WasmCtx {
    pub profiles: Vec<(&'static str, Profile)>,
    pub compacts: Vec<wasm::CompactDecoder>,
    pub natives: Vec<NativeDecoder>,
}

impl WasmCtx {
    pub fn new() -> Result<Self, String> {
        let all_opt = wasm::opt::MASK;
        let profiles = vec![
            ("mvp", wasm::MVP),
            ("default", wasm::DEFAULT),
            ("mem64-multi", wasm::DEFAULT.with_options(wasm::MEMORY64 | wasm::MULTI_MEMORY)),
            (
                "simd-threads-tail",
                wasm::DEFAULT.with_options(wasm::RELAXED_SIMD | wasm::THREADS | wasm::TAIL_CALL),
            ),
            (
                "exn-funcref-extconst",
                wasm::DEFAULT.with_options(
                    wasm::EXCEPTIONS | wasm::FUNCTION_REFERENCES | wasm::EXTENDED_CONST,
                ),
            ),
            ("all", wasm::DEFAULT.with_options(all_opt)),
        ];
        let mut compacts = Vec::with_capacity(profiles.len());
        let mut natives = Vec::with_capacity(profiles.len());
        for (name, p) in &profiles {
            wasm::check_profile(*p).map_err(|e| format!("wasm profile {name}: {e:?}"))?;
            compacts.push(wasm::CompactDecoder::new(*p).map_err(|e| format!("{e:?}"))?);
            natives.push(NativeDecoder::new(*p).map_err(|e| format!("{e:?}"))?);
        }
        Ok(Self {
            profiles,
            compacts,
            natives,
        })
    }

    pub fn pick(&self, seed: u64) -> (&'static str, Profile, &wasm::CompactDecoder, &NativeDecoder) {
        let idx = (seed as usize) % self.profiles.len();
        (
            self.profiles[idx].0,
            self.profiles[idx].1,
            &self.compacts[idx],
            &self.natives[idx],
        )
    }
}

/// Documented `Error::Unsupported` boundary for `wasm::Inst`.
pub fn inst_unsupported(i: &Instruction<'_>) -> bool {
    if matches!(i.code, 0x0e | 0x1f) {
        return true;
    }
    if matches!(i.code, 2..=4)
        && matches!(i.operands[0], Operand::Bytes(b) if b.len() > 6)
    {
        return true;
    }
    if i.code == 0x1c
        && let Operand::Bytes(b) = i.operands[0]
    {
        if b.len() > 6 {
            return true;
        }
        // Count types in select vector (1 byte for scalar valtype, 2+ for reftype).
        let mut pos = 0usize;
        let mut count = 0usize;
        while pos < b.len() {
            if matches!(b[pos], 0x63 | 0x64) {
                pos += 1;
                // Skip heap type (s33 LEB128).
                let mut ok = false;
                while pos < b.len() {
                    let byte = b[pos];
                    pos += 1;
                    if byte & 0x80 == 0 {
                        ok = true;
                        break;
                    }
                }
                if !ok {
                    return true;
                }
            } else {
                pos += 1;
            }
            count += 1;
        }
        return count != 1;
    }
    false
}

pub fn check_case(ctx: &WasmCtx, bytes: &[u8], ip: u64, seed: u64, s: &mut Sink) {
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
            s.count(format!("wasm.{label}.accepted"));
            if !i.available {
                s.count(format!("wasm.{label}.unavailable"));
            }
            if *out != state {
                s.fail(
                    "api.wasm-state",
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
            if i.advance != i.bytes.len() as u64 {
                s.fail(
                    "api.wasm-advance",
                    format!("{label}:{}", i.mnemonic),
                    format!(
                        "bytes {} ip {ip:#x} len={} advance={}",
                        hex(bytes),
                        i.bytes.len(),
                        i.advance
                    ),
                );
            }
        }
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("wasm.{label}.error.{ek}"));
        }
    }
    check::nonfinal_profile(p, bytes, ip, state, &r1, s);
    check::diagnose_profile(p, bytes, ip, state, &r1, Some(32), s);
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
    compact: &wasm::CompactDecoder,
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
                || v.effects() != i.effects
                || vs != st
            {
                s.fail(
                    "api.compact-view",
                    format!("wasm:{label}:{}", i.mnemonic),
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
            format!("wasm:{label}:result"),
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
            format!("wasm:{label}:scan"),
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
        (Ok((i, st)), Ok((NativeView::Wasm(v), vs))) => {
            if v.expand() != *i
                || vs != st
                || NativeView::Wasm(*v).opcode_offset() != i.opcode_offset
            {
                s.fail(
                    "api.native-view",
                    format!("wasm:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
        }
        (Err(a), Err(b)) if a == b => {}
        _ => s.fail(
            "api.native-view",
            format!("wasm:{label}:result"),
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
                    "api.wasm-inst-unexpected-unsupported",
                    format!("wasm:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} {}", hex(bytes), check::describe(i)),
                );
            }
            if wasm::Inst::from_instruction(i) != Err(Error::Unsupported) {
                s.fail(
                    "api.wasm-inst-from-unsupported",
                    format!("wasm:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
            s.count("wasm.inst-unsupported-ok");
        }
        (Ok((i, st)), Ok(inst), Ok((NativeRecord::Wasm(ninst), len, adv, vs))) => {
            if inst_unsupported(i) {
                s.fail(
                    "api.wasm-inst-expected-unsupported",
                    format!("wasm:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
            if ninst != inst || *len != i.bytes.len() || *adv != i.advance || vs != st {
                s.fail(
                    "api.native-record",
                    format!("wasm:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} len={len} adv={adv}", hex(bytes)),
                );
            }
            check_inst(label, p, i, inst, s);
        }
        (Err(a), Err(b), Err(c)) if a == b && a == c => {}
        _ => s.fail(
            "api.native-record",
            format!("wasm:{label}:result"),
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

fn check_inst(label: &str, p: Profile, i: &Instruction<'_>, inst: &wasm::Inst, s: &mut Sink) {
    // Wire lengths > 27 bytes (e.g., heavily padded non-canonical LEBs) record len == 0.
    let bits = inst.to_bits();
    if wasm::Inst::from_bits(bits) != Some(*inst) {
        s.fail(
            "api.wasm-inst-bits",
            format!("wasm:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} bits={bits:?}", hex(i.bytes), i.ip),
        );
    }
    match wasm::Inst::from_instruction(i) {
        Ok(rebuilt) if rebuilt == *inst => {}
        other => s.fail(
            "api.wasm-inst-from-instruction",
            format!("wasm:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} {other:?} vs {inst:?}", hex(i.bytes), i.ip),
        ),
    }
    let to_inst = inst.to_instruction(p, i.bytes);
    if inst.len() != i.bytes.len()
        || inst.advance() != i.advance
        || inst.mnemonic() != i.mnemonic
        || inst.code() != i.code
        || inst.operands() != i.operands
        || to_inst != *i
    {
        s.fail(
            "api.wasm-inst-fields",
            format!("wasm:{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} len={}/{} adv={}/{} inst={inst:?}",
                hex(i.bytes),
                i.ip,
                inst.len(),
                i.bytes.len(),
                inst.advance(),
                i.advance
            ),
        );
    }
    let eff = varcha::wasm_effects(inst);
    if eff != i.effects {
        s.fail(
            "api.wasm-effects",
            format!("wasm:{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} {eff:?} vs {:?}",
                hex(i.bytes),
                i.ip,
                i.effects
            ),
        );
    }
    let mut txt = String::new();
    let fi = wasm::format_inst(inst, &mut txt);
    let fo = varcha::format_owned(i, Syntax::Default);
    match (fi, fo) {
        (Ok(()), Ok(exp)) if txt == exp => {}
        (_, exp) => s.fail(
            "api.wasm-format-inst",
            format!("wasm:{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} inst={txt:?} full={exp:?}",
                hex(i.bytes),
                i.ip
            ),
        ),
    }
    let mut b1 = vec![0u8; i.bytes.len().saturating_add(16).max(64)];
    let mut b2 = vec![0u8; b1.len()];
    let e1 = wasm::encode_inst(inst, i.ip, &mut b1);
    let e2 = varcha::encode(i, i.ip, &mut b2);
    match (e1, e2) {
        (Ok(n1), Ok(n2)) if n1 == n2 && b1[..n1] == b2[..n2] => {}
        (r1, r2) if r1 == r2 => {}
        (r1, r2) => s.fail(
            "api.wasm-encode-inst",
            format!("wasm:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} {r1:?} vs {r2:?}", hex(i.bytes), i.ip),
        ),
    }
    s.count("wasm.inst-ok");
}

fn check_queries(p: Profile, i: &Instruction<'_>) {
    let _ = wasm::operator(p, i.code);
    let _ = wasm::name(i.code);
    if i.code == 0x0e {
        let _ = wasm::branch_depths(i);
    }
}

fn check_encode(label: &str, p: Profile, i: &Instruction<'_>, s: &mut Sink) {
    let ex = wasm::exact(i);
    if !i.available {
        if ex != Err(Error::Profile) {
            s.fail(
                "api.wasm-exact-unavailable",
                format!("wasm:{label}:{}", i.mnemonic),
                format!("bytes {} ip {:#x} -> {ex:?}", hex(i.bytes), i.ip),
            );
        }
    } else if let Err(e) = ex {
        let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
        s.count(format!("wasm.exact.refused.{ek}"));
    } else {
        s.count("wasm.exact.ok");
    }

    let mut out = vec![0u8; i.bytes.len().saturating_add(32).max(64)];
    let n = match varcha::encode(i, i.ip, &mut out) {
        Ok(n) => n,
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("wasm.encode.refused.{ek}"));
            return;
        }
    };
    s.count("wasm.encode.ok");
    let bytes = out[..n].to_vec();
    let mut short = vec![0u8; n.saturating_sub(1)];
    if varcha::encode(i, i.ip, &mut short) != Err(Error::Capacity(n)) {
        s.fail(
            "encode.capacity",
            format!("wasm:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} len={n}", hex(i.bytes), i.ip),
        );
    }
    if bytes == i.bytes {
        s.count("wasm.encode.identical");
    }
    match varcha::step(p, &bytes, i.ip, State::default(), true) {
        Ok((j, _)) if j.bytes.len() == n && check::semantic_difference(i, &j).is_none() => {
            s.count("wasm.encode.roundtrip-ok");
        }
        other => s.fail(
            "encode.roundtrip",
            format!("wasm:{label}:{}", i.mnemonic),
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

pub fn check_stream(ctx: &WasmCtx, buf: &[u8], base: u64, seed: u64, s: &mut Sink) {
    let (_, p, _, _) = ctx.pick(seed);
    stream::check(p, buf, base, s);
}

pub fn check_module(ctx: &WasmCtx, rng: &mut Rng, s: &mut Sink) {
    let (label, p, _, _) = ctx.pick(rng.next_u64());
    let (blob, expect_valid) = gen_wasm::module_blob(rng, p);
    s.count("wasm.module.checked");
    let m = match wasm::module::Module::parse(&blob, p) {
        Ok(m) => {
            s.count("wasm.module.parse-ok");
            m
        }
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("wasm.module.parse-err.{ek}"));
            if expect_valid {
                s.fail(
                    "wasm.module.valid-rejected",
                    label,
                    format!("bytes {} err={e:?}", hex(&blob)),
                );
            }
            return;
        }
    };
    let _ = m.sections().count();
    let _ = m.tag_types();
    let body_count = m.bodies().count();
    let mut frames = vec![wasm::Frame::default(); MAX_FRAMES];
    if body_count > 0 {
        let _ = m.check_body(0, &mut frames);
    }
    let need = match m.validation_scratch(0) {
        Ok(n) if n <= MAX_SCRATCH => n,
        Ok(_) => {
            s.count("wasm.module.scratch-skip");
            return;
        }
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("wasm.module.scratch-err.{ek}"));
            return;
        }
    };
    let mut scratch = vec![0u8; need.max(64)];
    match m.validate(&mut scratch) {
        Ok(()) => {
            s.count("wasm.module.validate-ok");
            if body_count > 0 {
                // Round-trip body 0 through replace_checked with its own expression.
                if let Ok(b0) = m.body(0)
                    && let Ok(need2) = m.validation_scratch(b0.expression.len())
                    && need2 <= MAX_SCRATCH
                {
                    let mut sc2 = vec![0u8; need2.max(64)];
                    let mut out = vec![0u8; blob.len() + 64];
                    match m.replace_checked(0, b0.expression, &mut sc2, &mut out) {
                        Ok(n) => {
                            let m2 = match wasm::module::Module::parse(&out[..n], p) {
                                Ok(x) => x,
                                Err(e) => {
                                    s.fail(
                                        "wasm.module.roundtrip-parse",
                                        label,
                                        format!("orig {} out {} err={e:?}", hex(&blob), hex(&out[..n])),
                                    );
                                    return;
                                }
                            };
                            let mut sc3 = vec![0u8; need2.max(64)];
                            if let Err(d) = m2.validate(&mut sc3) {
                                s.fail(
                                    "wasm.module.roundtrip-validate",
                                    label,
                                    format!("orig {} out {} diag={d:?}", hex(&blob), hex(&out[..n])),
                                );
                            } else {
                                s.count("wasm.module.roundtrip-ok");
                            }
                        }
                        Err(d) => {
                            s.fail(
                                "wasm.module.replace-checked",
                                label,
                                format!("orig {} diag={d:?}", hex(&blob)),
                            );
                        }
                    }
                }
            }
        }
        Err(d) => {
            let ek = format!("{:?}", d.error).replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("wasm.module.validate-err.{ek}"));
            if expect_valid {
                s.fail(
                    "wasm.module.valid-failed-validate",
                    label,
                    format!("bytes {} diag={d:?}", hex(&blob)),
                );
            }
        }
    }
    let _ = Target::Wasm;
}
