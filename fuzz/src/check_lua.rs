//! Per-input, stream, and PUC/LuaJIT chunk validation checks for Lua.
use crate::check;
use crate::gen_lua;
use crate::rng::Rng;
use crate::sink::{Sink, hex};
use crate::stream;
use varcha::{
    Checkpoint, Error, Instruction, NativeDecoder, NativeRecord, NativeView, Profile, State,
    Summary, Syntax, lua,
};

pub struct LuaCtx {
    pub profiles: Vec<(String, Profile)>,
    pub compacts: Vec<lua::CompactDecoder>,
    pub natives: Vec<NativeDecoder>,
}

impl LuaCtx {
    pub fn new() -> Result<Self, String> {
        let mut profiles = Vec::new();
        for d in lua::DIALECTS {
            for opt in [0u64, lua::BIG_ENDIAN, lua::RAW_WORDS, lua::BIG_ENDIAN | lua::RAW_WORDS] {
                let p = d.profile().with_options(opt);
                lua::check_profile(p).map_err(|e| format!("lua profile {p:?}: {e:?}"))?;
                let tag = format!(
                    "{}{}{}",
                    d as u32,
                    if opt & lua::BIG_ENDIAN != 0 { "-be" } else { "" },
                    if opt & lua::RAW_WORDS != 0 { "-raw" } else { "" }
                );
                profiles.push((tag, p));
            }
        }
        let mut compacts = Vec::with_capacity(profiles.len());
        let mut natives = Vec::with_capacity(profiles.len());
        for (name, p) in &profiles {
            compacts.push(lua::CompactDecoder::new(*p).map_err(|e| format!("{name}: {e:?}"))?);
            natives.push(NativeDecoder::new(*p).map_err(|e| format!("{name}: {e:?}"))?);
        }
        Ok(Self {
            profiles,
            compacts,
            natives,
        })
    }

    pub fn pick(&self, seed: u64) -> (&str, Profile, &lua::CompactDecoder, &NativeDecoder) {
        let idx = (seed as usize) % self.profiles.len();
        (
            &self.profiles[idx].0,
            self.profiles[idx].1,
            &self.compacts[idx],
            &self.natives[idx],
        )
    }
}

/// Documented `Error::Unsupported` boundary for `lua::Inst`:
/// grouped Lua 5.1 `CLOSURE` (opcode 36) with more than 4 capture binding words.
pub fn inst_unsupported(p: Profile, i: &Instruction<'_>) -> bool {
    p.mode == 51
        && p.options & lua::RAW_WORDS == 0
        && (i.code & 0xff) == 36
        && i.bytes.len() > 20
}

pub fn check_case(ctx: &LuaCtx, bytes: &[u8], ip: u64, seed: u64, s: &mut Sink) {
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
            s.count(format!("lua.{label}.accepted"));
            if *out != state {
                s.fail(
                    "api.lua-state",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} state {out:?}", hex(bytes)),
                );
            }
            if i.bytes.is_empty()
                || !i.bytes.len().is_multiple_of(4)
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
                    "api.lua-advance",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} len={} adv={}", hex(bytes), i.bytes.len(), i.advance),
                );
            }
        }
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("lua.{label}.error.{ek}"));
        }
    }
    check::nonfinal_profile(p, bytes, ip, state, &r1, s);
    check::diagnose_profile(p, bytes, ip, state, &r1, None, s);
    check_compact_and_native(label, p, compact, native, bytes, ip, state, &r1, s);
    if let Ok((i, _)) = &r1 {
        check::formatting(i, s);
        check_encode(label, p, i, s);
    }
}

#[allow(clippy::too_many_arguments)]
fn check_compact_and_native(
    label: &str,
    p: Profile,
    compact: &lua::CompactDecoder,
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
                    format!("lua:{label}:{}", i.mnemonic),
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
            format!("lua:{label}:result"),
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
            format!("lua:{label}:scan"),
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
        (Ok((i, st)), Ok((NativeView::Lua(v), vs))) => {
            if v.expand() != *i
                || vs != st
                || NativeView::Lua(*v).opcode_offset() != i.opcode_offset
            {
                s.fail(
                    "api.native-view",
                    format!("lua:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
        }
        (Err(a), Err(b)) if a == b => {}
        _ => s.fail(
            "api.native-view",
            format!("lua:{label}:result"),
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
                    "api.lua-inst-unexpected-unsupported",
                    format!("lua:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} {}", hex(bytes), check::describe(i)),
                );
            }
            if lua::Inst::from_instruction(i) != Err(Error::Unsupported) {
                s.fail(
                    "api.lua-inst-from-unsupported",
                    format!("lua:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
            s.count("lua.inst-unsupported-ok");
        }
        (Ok((i, st)), Ok(inst), Ok((NativeRecord::Lua(ninst), len, adv, vs))) => {
            if inst_unsupported(p, i) {
                s.fail(
                    "api.lua-inst-expected-unsupported",
                    format!("lua:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
                );
            }
            if ninst != inst || *len != i.bytes.len() || *adv != i.advance || vs != st {
                s.fail(
                    "api.native-record",
                    format!("lua:{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} len={len} adv={adv}", hex(bytes)),
                );
            }
            check_inst(label, p, i, inst, s);
        }
        (Err(a), Err(b), Err(c)) if a == b && a == c => {}
        _ => s.fail(
            "api.native-record",
            format!("lua:{label}:result"),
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

fn check_inst(label: &str, p: Profile, i: &Instruction<'_>, inst: &lua::Inst, s: &mut Sink) {
    let bits = inst.to_bits();
    if lua::Inst::from_bits(bits) != Some(*inst) {
        s.fail(
            "api.lua-inst-bits",
            format!("lua:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} bits={bits:?}", hex(i.bytes), i.ip),
        );
    }
    match lua::Inst::from_instruction(i) {
        Ok(rebuilt) if rebuilt == *inst => {}
        other => s.fail(
            "api.lua-inst-from-instruction",
            format!("lua:{label}:{}", i.mnemonic),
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
            "api.lua-inst-fields",
            format!("lua:{label}:{}", i.mnemonic),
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
    let eff = varcha::lua_effects(inst);
    if eff != i.effects {
        s.fail(
            "api.lua-effects",
            format!("lua:{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} {eff:?} vs {:?}",
                hex(i.bytes),
                i.ip,
                i.effects
            ),
        );
    }
    let mut txt = String::new();
    let fi = lua::format_inst(inst, &mut txt);
    let fo = varcha::format_owned(i, Syntax::Default);
    match (fi, fo) {
        (Ok(()), Ok(exp)) if txt == exp => {}
        (_, exp) => s.fail(
            "api.lua-format-inst",
            format!("lua:{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} inst={txt:?} full={exp:?}",
                hex(i.bytes),
                i.ip
            ),
        ),
    }
    let mut b1 = vec![0u8; i.bytes.len().saturating_add(16).max(64)];
    let mut b2 = vec![0u8; b1.len()];
    let e1 = lua::encode_inst(inst, i.ip, &mut b1);
    let e2 = varcha::encode(i, i.ip, &mut b2);
    match (e1, e2) {
        (Ok(n1), Ok(n2)) if n1 == n2 && b1[..n1] == b2[..n2] => {}
        (r1, r2) if r1 == r2 => {}
        (r1, r2) => s.fail(
            "api.lua-encode-inst",
            format!("lua:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} {r1:?} vs {r2:?}", hex(i.bytes), i.ip),
        ),
    }
    s.count("lua.inst-ok");
}

fn check_encode(label: &str, p: Profile, i: &Instruction<'_>, s: &mut Sink) {
    if let Err(e) = lua::exact(i) {
        let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
        s.count(format!("lua.exact.refused.{ek}"));
    } else {
        s.count("lua.exact.ok");
    }
    let mut out = vec![0u8; i.bytes.len().saturating_add(32).max(64)];
    let n = match varcha::encode(i, i.ip, &mut out) {
        Ok(n) => n,
        Err(e) => {
            let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
            s.count(format!("lua.encode.refused.{ek}"));
            return;
        }
    };
    s.count("lua.encode.ok");
    let bytes = out[..n].to_vec();
    let mut short = vec![0u8; n - 1];
    if varcha::encode(i, i.ip, &mut short) != Err(Error::Capacity(n)) {
        s.fail(
            "encode.capacity",
            format!("lua:{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} len={n}", hex(i.bytes), i.ip),
        );
    }
    if bytes == i.bytes {
        s.count("lua.encode.identical");
    }
    match varcha::step(p, &bytes, i.ip, State::default(), true) {
        Ok((j, _)) if j.bytes.len() == n && check::semantic_difference(i, &j).is_none() => {
            s.count("lua.encode.roundtrip-ok");
        }
        other => s.fail(
            "encode.roundtrip",
            format!("lua:{label}:{}", i.mnemonic),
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

pub fn check_stream(ctx: &LuaCtx, buf: &[u8], base: u64, seed: u64, s: &mut Sink) {
    let (_, p, _, _) = ctx.pick(seed);
    stream::check(p, buf, base, s);
}

pub fn check_chunks(rng: &mut Rng, s: &mut Sink) {
    // PUC Lua chunk parse + verify.
    let puc = gen_lua::puc_chunk(rng);
    s.count("lua.chunk.checked");
    if let Ok(c) = lua::chunk::Chunk::parse(&puc) {
        s.count("lua.chunk.parse-ok");
        for idx in 0..c.prototype_count() {
            if let Ok(proto) = c.prototype(idx) {
                match proto.verify() {
                    Ok(()) => s.count("lua.chunk.verify-ok"),
                    Err(e) => {
                        let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
                        s.count(format!("lua.chunk.verify-err.{ek}"));
                    }
                }
                let _ = proto.constants().count();
                let _ = proto.locals().count();
                let _ = proto.upvalue_names().count();
            }
        }
    }

    // LuaJIT chunk parse + verify.
    let jit = gen_lua::jit_chunk(rng);
    s.count("lua.jit.checked");
    if let Ok(c) = lua::jit::Chunk::parse(&jit) {
        s.count("lua.jit.parse-ok");
        for proto in c.prototypes().flatten() {
            match proto.verify() {
                Ok(()) => s.count("lua.jit.verify-ok"),
                Err(e) => {
                    let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
                    s.count(format!("lua.jit.verify-err.{ek}"));
                }
            }
        }
    }
}
