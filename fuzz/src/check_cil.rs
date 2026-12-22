//! Per-input, stream, signature, MethodBody, and container/verifier checks for CIL & Mono.
use crate::check;
use crate::gen_cil;
use crate::rng::Rng;
use crate::sink::{Sink, hex};
use varcha::cil::container::{Metadata, PeImage};
use varcha::cil::method::{MethodBody, VerifyMode};
use varcha::printing::{Options, Part, Printer, Radix, Reference, ReferenceKind, Symbol};
use varcha::{Checkpoint, Error, Instruction, Profile, State, Summary, Syntax, Target, cil};

const MAX_SCRATCH: usize = 4 * 1024 * 1024;

pub struct CilCtx {
    pub presets: Vec<(&'static str, Profile)>,
    pub compacts: Vec<cil::CompactDecoder>,
}

impl CilCtx {
    pub fn new() -> Result<Self, String> {
        let presets: Vec<(&'static str, Profile)> = varcha::presets(Target::Cil).to_vec();
        if presets.is_empty() {
            return Err("no CIL presets available".into());
        }
        let mut compacts = Vec::with_capacity(presets.len());
        for (name, p) in &presets {
            compacts.push(
                cil::CompactDecoder::new(*p)
                    .map_err(|e| format!("CIL preset {name} compact decoder: {e:?}"))?,
            );
        }
        Ok(Self { presets, compacts })
    }

    pub fn pick(&self, seed: u64) -> (&'static str, Profile, &cil::CompactDecoder) {
        let idx = (seed as usize) % self.presets.len();
        (
            self.presets[idx].0,
            self.presets[idx].1,
            &self.compacts[idx],
        )
    }
}

pub fn check_case(ctx: &CilCtx, bytes: &[u8], ip: u64, seed: u64, s: &mut Sink) {
    let (label, p, compact) = ctx.pick(seed);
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
            s.count(format!("cil.{label}.accepted"));
            if *out != state {
                s.fail(
                    "api.cil-state",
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
        }
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("cil.{label}.error.{ek}"));
        }
    }
    check::nonfinal_profile(p, bytes, ip, state, &r1, s);
    check::diagnose_profile(p, bytes, ip, state, &r1, Some(32), s);
    check_compact(label, p, compact, bytes, ip, state, &r1, s);
    if let Ok((i, _)) = &r1 {
        check_inst(label, p, compact, i, s);
        check_snapshot(label, p, i, s);
        check_formatting(label, i, s);
        check_queries(i);
        check_encode(label, p, i, s);
    }
}

#[allow(clippy::too_many_arguments)]
fn check_compact(
    label: &str,
    p: Profile,
    compact: &cil::CompactDecoder,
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
                    format!("cil:{label}:{}", i.mnemonic),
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
            format!("cil:{label}:result"),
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
            format!("cil:{label}:scan"),
            format!(
                "bytes {} ip {ip:#x} {scan:?} vs {expect_scan:?}",
                hex(bytes)
            ),
        );
    }

    let mut cur = Checkpoint {
        position: 0,
        ip,
        state,
    };
    let mut sum_count = 0usize;
    let vs = varcha::visit_summaries(p, bytes, &mut cur, true, 1, |entry| {
        sum_count += 1;
        if let Ok((i, _)) = r1
            && entry != Summary::from_instruction(i, 0)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    });
    match (r1, vs) {
        (Ok(_), Ok(1)) if sum_count == 1 => {}
        (Err(_), Ok(0)) if bytes.is_empty() && sum_count == 0 => {}
        (Err(e), Err(e2)) if *e == e2 => {}
        other => s.fail(
            "api.visit-summaries",
            format!("cil:{label}"),
            format!(
                "bytes {} ip {ip:#x} {} vs {other:?}",
                hex(bytes),
                check::outcome(r1)
            ),
        ),
    }
}

fn check_inst(
    label: &str,
    p: Profile,
    compact: &cil::CompactDecoder,
    i: &Instruction<'_>,
    s: &mut Sink,
) {
    if i.code == 0x45 {
        if cil::Inst::from_instruction(i) != Err(Error::Unsupported) {
            s.fail(
                "api.cil-switch-inst",
                format!("cil:{label}:from-instruction"),
                format!("bytes {} ip {:#x}", hex(i.bytes), i.ip),
            );
        }
        if compact.decode_inst(i.bytes, i.ip, true) != Err(Error::Unsupported) {
            s.fail(
                "api.cil-switch-inst",
                format!("cil:{label}:decode-inst"),
                format!("bytes {} ip {:#x}", hex(i.bytes), i.ip),
            );
        }
        s.count("cil.switch-unsupported-ok");
        return;
    }
    if !i.available {
        return;
    }
    let inst = match cil::Inst::from_instruction(i) {
        Ok(x) => x,
        Err(e) => {
            s.fail(
                "api.cil-inst",
                format!("cil:{label}:{}:{e:?}", i.mnemonic),
                format!(
                    "bytes {} ip {:#x} len={} off={}",
                    hex(i.bytes),
                    i.ip,
                    i.bytes.len(),
                    i.opcode_offset
                ),
            );
            return;
        }
    };
    if compact.decode_inst(i.bytes, i.ip, true) != Ok(inst) {
        s.fail(
            "api.cil-decode-inst",
            format!("cil:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x}", hex(i.bytes), i.ip),
        );
    }
    let bits = inst.to_bits();
    if cil::Inst::from_bits(bits) != Some(inst) {
        s.fail(
            "api.cil-inst-bits",
            format!("cil:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x}", hex(i.bytes), i.ip),
        );
    }
    let mut pre = [0u8; 20];
    let pn = inst.prefix_bytes(&mut pre);
    let expanded = inst.to_instruction(p, i.bytes);
    if inst.len() != i.bytes.len()
        || inst.advance() != i.advance
        || inst.opcode_offset() != i.opcode_offset
        || inst.mnemonic() != i.mnemonic
        || pre[..pn] != i.bytes[..i.opcode_offset]
        || (i.opcode_offset == 0 && inst.operands() != i.operands)
        || expanded != *i
    {
        s.fail(
            "api.cil-inst-fields",
            format!("cil:{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} len={}/{} off={}/{} pn={pn}",
                hex(i.bytes),
                i.ip,
                inst.len(),
                i.bytes.len(),
                inst.opcode_offset(),
                i.opcode_offset
            ),
        );
    }
    let mut txt = String::new();
    let fi = cil::format_inst(&inst, &mut txt);
    let fo = varcha::format_owned(i, Syntax::Default);
    match (fi, fo) {
        (Ok(()), Ok(exp)) if txt == exp => {}
        (_, exp) => s.fail(
            "api.cil-format-inst",
            format!("cil:{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} inst={txt:?} full={exp:?}",
                hex(i.bytes),
                i.ip
            ),
        ),
    }
    let mut b1 = [0u8; 64];
    let mut b2 = [0u8; 64];
    let e1 = cil::encode_inst(&inst, i.ip, &mut b1);
    let e2 = varcha::encode(i, i.ip, &mut b2);
    match (e1, e2) {
        (Ok(n1), Ok(n2)) if n1 == n2 && b1[..n1] == b2[..n2] => {}
        (r1, r2) if r1 == r2 => {}
        (r1, r2) => s.fail(
            "api.cil-encode-inst",
            format!("cil:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} {r1:?} vs {r2:?}", hex(i.bytes), i.ip),
        ),
    }
    // Owner 1 is updating `cil_effects` for grouped prefixes in parallel:
    // always invoke under catch_unwind, and assert equality when opcode_offset == 0.
    let eff = varcha::cil_effects(&inst);
    if i.opcode_offset == 0 && eff != i.effects {
        s.fail(
            "api.cil-effects",
            format!("cil:{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} {eff:?} vs {:?}",
                hex(i.bytes),
                i.ip,
                i.effects
            ),
        );
    }
    s.count("cil.inst-ok");
}

fn check_snapshot(label: &str, p: Profile, i: &Instruction<'_>, s: &mut Sink) {
    let mut d = match varcha::Decoder::with_ip(p, i.bytes, i.ip) {
        Ok(d) => d,
        Err(e) => {
            return s.fail(
                "api.replay",
                format!("cil:{label}:decoder"),
                format!("{e:?}"),
            );
        }
    };
    let decoded = match d.try_decode() {
        Ok(Some(x)) => x,
        other => {
            return s.fail(
                "api.replay",
                format!("cil:{label}:redecode"),
                format!(
                    "bytes {} ip {:#x} -> {:?}",
                    hex(i.bytes),
                    i.ip,
                    other.map(|o| o.map(|x| check::describe(&x)))
                ),
            );
        }
    };
    let snap_res = decoded.try_snapshot();
    if i.bytes.len() <= 15 {
        match snap_res {
            Ok(sn) => {
                let mut out = [0u8; 16];
                if sn.view().map(|v| *v == *i) != Ok(true)
                    || sn.replay(i.ip, &mut out).map(|n| &out[..n] == i.bytes) != Ok(true)
                {
                    s.fail(
                        "api.replay",
                        format!("cil:{label}:snapshot-replay"),
                        format!("bytes {} ip {:#x}", hex(i.bytes), i.ip),
                    );
                } else {
                    s.count("cil.snapshot.ok");
                }
            }
            Err(e) => s.fail(
                "api.replay",
                format!("cil:{label}:snapshot-short"),
                format!(
                    "bytes {} ip {:#x} len={} -> {e:?}",
                    hex(i.bytes),
                    i.ip,
                    i.bytes.len()
                ),
            ),
        }
    } else if snap_res != Err(Error::Unsupported) {
        s.fail(
            "api.replay",
            format!("cil:{label}:snapshot-long"),
            format!(
                "bytes {} ip {:#x} len={} -> {snap_res:?}",
                hex(i.bytes),
                i.ip,
                i.bytes.len()
            ),
        );
    } else {
        s.count("cil.snapshot.long-refused-ok");
    }
}

fn check_formatting(label: &str, i: &Instruction<'_>, s: &mut Sink) {
    check::formatting(i, s);
    let mut parts: Vec<Part> = Vec::new();
    let mut out = String::new();
    let mut observe = |p: Part| parts.push(p);
    let mut resolve_addr = |r: Reference| match r.kind {
        ReferenceKind::Target | ReferenceKind::Switch => Some(Symbol::new("tgt")),
        _ => None,
    };
    let r = cil::render_with_tokens(
        i,
        &mut Printer::new(
            &mut out,
            Options {
                syntax: Syntax::Default,
                radix: Radix::Hex,
                ..Default::default()
            },
            Some(&mut resolve_addr),
            Some(&mut observe),
        ),
        |_| Some("Tok"),
    );
    if r.is_err() || out.is_empty() {
        s.fail(
            "format.cil-tokens",
            format!("cil:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} -> {r:?}", hex(i.bytes), i.ip),
        );
    }
}

fn check_queries(i: &Instruction<'_>) {
    let _ = cil::tokens(i);
    let _ = cil::token_sites(i);
    let _ = cil::switch_targets(i);
    let _ = cil::effects_with(i, None, None, |_| Ok(None));
    let _ = cil::effects_with(
        i,
        Some(cil::Signature {
            parameters: 2,
            has_this: false,
            explicit_this: false,
            returns_value: true,
        }),
        Some(4),
        |_| {
            Ok(Some(cil::Signature {
                parameters: 1,
                has_this: false,
                explicit_this: false,
                returns_value: true,
            }))
        },
    );
}

fn check_encode(label: &str, p: Profile, i: &Instruction<'_>, s: &mut Sink) {
    let _ = cil::exact(i);
    let mut out = vec![0u8; i.bytes.len().saturating_add(16).max(32)];
    let n = match varcha::encode(i, i.ip, &mut out) {
        Ok(n) => n,
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("cil.encode.refused.{ek}"));
            return;
        }
    };
    s.count("cil.encode.ok");
    let bytes = out[..n].to_vec();
    let mut short = vec![0u8; n - 1];
    if varcha::encode(i, i.ip, &mut short) != Err(Error::Capacity(n)) {
        s.fail(
            "encode.capacity",
            format!("cil:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} len={n}", hex(i.bytes), i.ip),
        );
    }
    if bytes == i.bytes {
        s.count("cil.encode.identical");
    }
    match varcha::step(p, &bytes, i.ip, State::default(), true) {
        Ok((j, _)) if j.bytes.len() == n && check::semantic_difference(i, &j).is_none() => {
            s.count("cil.encode.roundtrip-ok");
        }
        other => s.fail(
            "encode.roundtrip",
            format!("cil:{label}:{}", i.mnemonic),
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

#[derive(Clone, Debug, PartialEq, Eq)]
struct CilRec {
    at: Checkpoint,
    len: usize,
    code: u32,
    summary: Summary,
    full: Option<String>,
}

fn cil_same(a: &CilRec, b: &CilRec) -> bool {
    a.at.position == b.at.position
        && a.at.ip == b.at.ip
        && a.len == b.len
        && a.summary == b.summary
        && (a.full.is_none() || b.full.is_none() || a.full == b.full)
}

#[derive(Clone, Copy, Debug)]
enum CilVisitor {
    Full,
    Compact,
    Summaries,
    Records,
}

fn cil_visit(
    which: CilVisitor,
    p: Profile,
    compact: &cil::CompactDecoder,
    bytes: &[u8],
    cursor: &mut Checkpoint,
    final_input: bool,
    recs: &mut Vec<CilRec>,
) -> Result<usize, Error> {
    match which {
        CilVisitor::Full => varcha::visit(p, bytes, cursor, final_input, usize::MAX, |d| {
            recs.push(CilRec {
                at: d.origin(),
                len: d.bytes.len(),
                code: d.code,
                summary: d.summary(),
                full: Some(format!("{:?}", d.edit())),
            });
            Ok(())
        }),
        CilVisitor::Compact => {
            varcha::visit_compact(compact, bytes, cursor, final_input, usize::MAX, |at, v| {
                let e = v.expand();
                recs.push(CilRec {
                    at,
                    len: v.bytes().len(),
                    code: v.code(),
                    summary: v.summary(at.position),
                    full: Some(format!("{e:?}")),
                });
                Ok(())
            })
        }
        CilVisitor::Summaries => {
            varcha::visit_summaries(p, bytes, cursor, final_input, usize::MAX, |e| {
                recs.push(CilRec {
                    at: Checkpoint {
                        position: e.position,
                        ip: e.ip,
                        state: State::default(),
                    },
                    len: e.len,
                    code: e.code,
                    summary: e,
                    full: None,
                });
                Ok(())
            })
        }
        CilVisitor::Records => {
            let start_pos = cursor.position;
            varcha::visit_records(compact, bytes, cursor, final_input, usize::MAX, |at, r| {
                let len = r.len();
                let off = at.position - start_pos;
                let src = &bytes[off..off + len];
                let e = r.to_instruction(p, src);
                recs.push(CilRec {
                    at,
                    len,
                    code: r.code(),
                    summary: Summary::from_instruction(&e, at.position),
                    full: Some(format!("{e:?}")),
                });
                Ok(())
            })
        }
    }
}

pub fn check_stream(ctx: &CilCtx, buf: &[u8], base: u64, seed: u64, s: &mut Sink) {
    let (_, p, compact) = ctx.pick(seed);
    let start = Checkpoint {
        position: 0,
        ip: base,
        state: State::default(),
    };
    let fail = |s: &mut Sink, what: &str, detail: String| {
        s.fail(
            format!("stream.cil.{what}"),
            what.to_string(),
            format!(
                "bytes {} base {base:#x} mode {}\n  {detail}",
                hex(buf),
                p.mode
            ),
        )
    };
    s.count("stream.sequences");
    s.add("stream.bytes", buf.len() as u64);

    let mut ref_cur = start;
    let mut reference = Vec::new();
    let ref_res = cil_visit(
        CilVisitor::Full,
        p,
        compact,
        buf,
        &mut ref_cur,
        true,
        &mut reference,
    );
    s.add("stream.instructions", reference.len() as u64);

    for which in [CilVisitor::Compact, CilVisitor::Summaries] {
        let mut cur = start;
        let mut recs = Vec::new();
        let res = cil_visit(which, p, compact, buf, &mut cur, true, &mut recs);
        if res != ref_res
            || cur != ref_cur
            || recs.len() != reference.len()
            || !recs.iter().zip(&reference).all(|(a, b)| cil_same(a, b))
        {
            fail(
                s,
                "visitor-mismatch",
                format!("{which:?} {res:?} at {cur:?} vs {ref_res:?} at {ref_cur:?}"),
            );
            return;
        }
    }

    // `visit_records` agrees with the reference up to the first `switch` (0x45).
    let first_switch = reference.iter().position(|r| r.code == 0x45);
    let expected_rec_len = first_switch.unwrap_or(reference.len());
    {
        let mut cur = start;
        let mut recs = Vec::new();
        let res = cil_visit(
            CilVisitor::Records,
            p,
            compact,
            buf,
            &mut cur,
            true,
            &mut recs,
        );
        let ok = recs.len() == expected_rec_len
            && recs.iter().zip(&reference).all(|(a, b)| cil_same(a, b))
            && match first_switch {
                Some(_) => res == Err(Error::Unsupported),
                None => res == ref_res && cur == ref_cur,
            };
        if !ok {
            fail(
                s,
                "records-mismatch",
                format!(
                    "recs={} expected={} res={res:?} ref_res={ref_res:?} first_switch={first_switch:?}",
                    recs.len(),
                    expected_rec_len
                ),
            );
            return;
        }
    }

    if let Ok(mut d) = varcha::Decoder::with_ip(p, buf, base) {
        let mut n = 0usize;
        let mut fault = None;
        for item in d.by_ref() {
            match item {
                Ok(_) => n += 1,
                Err(f) => fault = Some(f),
            }
        }
        let expect = ref_res.err().map(|e| varcha::Fault {
            at: ref_cur,
            error: e,
        });
        if n != reference.len() || fault != expect {
            fail(
                s,
                "decoder-iterator",
                format!("{n} then {fault:?}, expected {expect:?}"),
            );
        }
    }

    let ends: Vec<usize> = reference.iter().map(|r| r.at.position + r.len).collect();
    for k in 0..=buf.len() {
        s.count("stream.splits");
        let containing = reference
            .iter()
            .position(|r| r.at.position < k && k < r.at.position + r.len);
        for which in [CilVisitor::Full, CilVisitor::Compact, CilVisitor::Summaries] {
            let mut cur = start;
            let mut recs = Vec::new();
            let r = cil_visit(which, p, compact, &buf[..k], &mut cur, false, &mut recs);
            let m = recs.len();
            if m > reference.len() || !recs.iter().zip(&reference).all(|(a, b)| cil_same(a, b)) {
                fail(s, "nonfinal-records", format!("{which:?} split {k}"));
                continue;
            }
            let expected_cursor = if m == 0 { 0 } else { ends[m - 1] };
            if cur.position != expected_cursor {
                fail(
                    s,
                    "nonfinal-cursor",
                    format!("{which:?} split {k}: {} vs {expected_cursor}", cur.position),
                );
                continue;
            }
            let have = k - cur.position;
            match r {
                Ok(c) if c == m && cur.position == k && k > 0 => {}
                Err(Error::NeedMore(n)) => {
                    if n == 0 {
                        fail(s, "need-more-zero", format!("{which:?} split {k}"));
                    }
                    if let Some(ref_rec) =
                        reference.get(m).filter(|r| r.at.position == cur.position)
                    {
                        if have >= ref_rec.len {
                            fail(
                                s,
                                "need-more-complete",
                                format!("{which:?} split {k}: have={have} len={}", ref_rec.len),
                            );
                        } else if have + n > ref_rec.len {
                            fail(
                                s,
                                "need-more-overshoot",
                                format!(
                                    "{which:?} split {k}: have={have} need={n} len={}",
                                    ref_rec.len
                                ),
                            );
                        }
                    }
                }
                Err(e) => {
                    if ref_res != Err(e) || ref_cur.position != cur.position {
                        fail(
                            s,
                            "nonfinal-error",
                            format!(
                                "{which:?} split {k}: {e:?} at {} vs {ref_res:?} at {}",
                                cur.position, ref_cur.position
                            ),
                        );
                    }
                    continue;
                }
                Ok(c) => {
                    fail(s, "nonfinal-ok", format!("{which:?} split {k}: Ok({c})"));
                    continue;
                }
            }
            let mut cur2 = cur;
            let r2 = cil_visit(
                which,
                p,
                compact,
                &buf[cur.position..],
                &mut cur2,
                true,
                &mut recs,
            );
            let total_ok = recs.len() == reference.len()
                && recs.iter().zip(&reference).all(|(a, b)| cil_same(a, b));
            let res_ok = matches!((r2, ref_res), (Ok(_), Ok(_))) || r2.err() == ref_res.err();
            if !total_ok || !res_ok || cur2 != ref_cur {
                fail(
                    s,
                    "resume",
                    format!("{which:?} split {k}: {r2:?} vs {ref_res:?}"),
                );
            }
        }

        // checkpoint_at(k) on complete buffer.
        let got = varcha::checkpoint_at(p, buf, base, k, true);
        let boundary = k == 0 || ends.contains(&k);
        let expect: Result<Checkpoint, (Checkpoint, Error)> = if let Some(c) = containing {
            Err((reference[c].at, Error::Alignment))
        } else if boundary && (k <= ref_cur.position || ref_res.is_ok()) {
            if k == 0 {
                Ok(start)
            } else {
                let n = ends.iter().position(|&e| e == k).unwrap();
                let mut at = reference[n].at;
                at.position = k;
                at.ip = p.next_ip(reference[n].at.ip, reference[n].summary.advance);
                at.state = State::default();
                Ok(at)
            }
        } else {
            Err((ref_cur, ref_res.err().unwrap_or(Error::Alignment)))
        };
        let got_cmp = got.map_err(|f| (f.at, f.error));
        if got_cmp != expect {
            fail(
                s,
                "checkpoint-at",
                format!("pos {k}: {got_cmp:?} expected {expect:?}"),
            );
        }
    }
}

/// Exercise signatures, MethodBody APIs, PE/Metadata parsing, and verifier soundness.
pub fn check_container(rng: &mut Rng, s: &mut Sink) {
    s.count("cil.container.runs");

    // 1. Signature parsers.
    let kind = rng.below(5) as u8;
    let blob = gen_cil::signature_blob(rng, kind);
    let _ = cil::Signature::parse(&blob);
    let _ = cil::LocalSignature::parse(&blob);
    let _ = cil::validate_field_signature(&blob);
    let _ = cil::validate_type_spec(&blob);
    let _ = cil::parse_method_spec_arity(&blob);
    s.count("cil.signatures.checked");

    // 2. MethodBody APIs.
    let body_bytes = gen_cil::method_body_blob(rng);
    let p = if rng.chance(1, 5) {
        cil::DEFAULT.with_options(cil::STATIC_VIRTUAL)
    } else {
        cil::DEFAULT
    };
    if let Ok(body) = MethodBody::parse(&body_bytes) {
        s.count("cil.method-body.parsed");
        let _ = body.visit_tokens(p, |_| Ok(()));
        let mut tokens = Vec::new();
        let _ = body.visit_token_sites(p, |site| {
            if tokens.len() < 64 {
                tokens.push(site.token.value);
            }
            Ok(())
        });
        match body.stack_scratch() {
            Ok(need) if need <= MAX_SCRATCH => {
                let mut scratch = vec![0u8; need];
                let _ = body.validate(p, &mut scratch);
                let mut out = vec![0u8; body.bytes().len()];
                let _ = body.replace_tokens(p, &tokens, &mut scratch, &mut out);
                let sig = cil::Signature {
                    parameters: 0,
                    has_this: false,
                    explicit_this: false,
                    returns_value: false,
                };
                let _ = body.analyze_stack_with_locals(p, sig, None, |_| Ok(None), &mut scratch);
                s.count("cil.method-body.analyzed");
            }
            Ok(_) => s.count("cil.scratch-skipped"),
            Err(_) => {}
        }
    }

    // 3. Metadata / PeImage / Verifier soundness invariant.
    let (pe_bytes, preferred_rid) = gen_cil::mutated_pe(rng);
    let _ = Metadata::parse(&pe_bytes);
    let Ok(pe) = PeImage::parse(&pe_bytes) else {
        return;
    };
    s.count("cil.pe.parsed");
    let rows = pe.metadata().table_rows(0x06);
    if rows == 0 {
        return;
    }
    let mut rids = [preferred_rid.clamp(1, rows), 1, rows];
    rids.sort_unstable();
    let mut prev = 0u32;
    for rid in rids {
        if rid == prev {
            continue;
        }
        prev = rid;
        let Ok(Some(body)) = pe.method_def_body(rid) else {
            continue;
        };
        let (Ok(need_v), Ok(need_s)) = (body.verify_scratch(), body.stack_scratch()) else {
            continue;
        };
        if need_v > MAX_SCRATCH || need_s > MAX_SCRATCH {
            s.count("cil.scratch-skipped");
            continue;
        }
        let code_len = body.code().len();
        let mut s1 = vec![0u8; need_v];
        let mut s2 = vec![0u8; need_v];
        let mut s3 = vec![0u8; need_s];

        let r_verif = pe.verify_method(p, rid, VerifyMode::Verifiable, &mut s1);
        let r_valid = pe.verify_method(p, rid, VerifyMode::Valid, &mut s2);
        let r_anal = pe.analyze_method(p, rid, &mut s3);

        if matches!(r_verif, Ok(Some(_))) {
            s.count("cil.verifiable-ok");
        }
        if matches!(r_valid, Ok(Some(_))) {
            s.count("cil.valid-ok");
        }
        if matches!(r_anal, Ok(Some(_))) {
            s.count("cil.analyze-ok");
        }

        if let Ok(Some(mv)) = r_verif {
            s.count("cil.soundness-checked");
            let mdef_sig = pe.metadata().method_def(rid).ok().map(|m| m.signature);
            let ok_valid = match &r_valid {
                Ok(Some(mo)) => {
                    mv.maximum == mo.maximum
                        && mv.reachable == mo.reachable
                        && (0..code_len).all(|off| mv.height(off as u32) == mo.height(off as u32))
                }
                _ => false,
            };
            if !ok_valid {
                s.fail(
                    "cil.verifier-soundness",
                    "verifiable-vs-valid",
                    format!(
                        "rid={rid} p_opts={:#x} sig={} body={} mv=({},{}) valid={:?}",
                        p.options,
                        hex(mdef_sig.unwrap_or(&[])),
                        hex(body.bytes()),
                        mv.maximum,
                        mv.reachable,
                        r_valid
                            .as_ref()
                            .map(|o| o.as_ref().map(|m| (m.maximum, m.reachable)))
                    ),
                );
            }
            let ok_anal = match &r_anal {
                Ok(Some(ma)) => {
                    mv.maximum == ma.maximum
                        && mv.reachable == ma.reachable
                        && (0..code_len).all(|off| mv.height(off as u32) == ma.height(off as u32))
                }
                _ => false,
            };
            if !ok_anal {
                s.fail(
                    "cil.verifier-soundness",
                    "verifiable-vs-analyze",
                    format!(
                        "rid={rid} p_opts={:#x} sig={} body={} mv=({},{}) analyze={:?}",
                        p.options,
                        hex(mdef_sig.unwrap_or(&[])),
                        hex(body.bytes()),
                        mv.maximum,
                        mv.reachable,
                        r_anal
                            .as_ref()
                            .map(|o| o.as_ref().map(|m| (m.maximum, m.reachable)))
                    ),
                );
            }
        }
    }
}
