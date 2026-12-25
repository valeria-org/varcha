//! Per-input, stream, LLVM-C, and batched llvm-mc checks for RV32 and RV64.
use crate::check;
use crate::llvm::{Disasm, Llvm};
use crate::sink::{AsmItem, Sink, hex};
use varcha::{
    Checkpoint, Error, Instruction, NativeDecoder, NativeRecord, NativeView, Profile, State,
    Summary, Syntax, riscv,
};

pub struct RiscvCtx {
    pub rv64: bool,
    pub reassemble: bool,
    pub primary: Profile,
    pub secondary: Vec<(&'static str, Profile)>,
    pub llvm: Disasm,
    pub primary_compact: riscv::CompactDecoder,
    pub primary_native: NativeDecoder,
    pub secondary_compact: Vec<riscv::CompactDecoder>,
    pub secondary_native: Vec<NativeDecoder>,
}

pub fn all_profile(rv64: bool, options: u64) -> Profile {
    let base = if rv64 { riscv::RV64I } else { riscv::RV32I };
    let ext = if rv64 {
        riscv::ext::MASK & !riscv::ext::ZCF
    } else {
        riscv::ext::MASK
    };
    base.with_extensions(ext).with_options(options)
}

impl RiscvCtx {
    pub fn new(rv64: bool, reassemble: bool) -> Result<Self, String> {
        let primary = all_profile(rv64, 0);
        let llvm_kind = if rv64 { Llvm::Riscv64 } else { Llvm::Riscv32 };
        let secondary = vec![
            (
                if rv64 { "rv64-noalias" } else { "rv32-noalias" },
                all_profile(rv64, riscv::opt::NO_ALIASES),
            ),
            (
                if rv64 { "rv64-strict" } else { "rv32-strict" },
                all_profile(rv64, riscv::opt::STRICT),
            ),
            (
                if rv64 {
                    "rv64-strict-noalias"
                } else {
                    "rv32-strict-noalias"
                },
                all_profile(rv64, riscv::opt::STRICT | riscv::opt::NO_ALIASES),
            ),
            (
                if rv64 { "rv64-base-i" } else { "rv32-base-i" },
                if rv64 { riscv::RV64I } else { riscv::RV32I },
            ),
            (
                if rv64 { "rv64-gc" } else { "rv32-gc" },
                if rv64 { riscv::RV64 } else { riscv::RV32 },
            ),
        ];
        riscv::check_profile(primary).map_err(|e| format!("primary riscv profile: {e:?}"))?;
        let mut secondary_compact = Vec::with_capacity(secondary.len());
        let mut secondary_native = Vec::with_capacity(secondary.len());
        for (name, p) in &secondary {
            riscv::check_profile(*p).map_err(|e| format!("riscv profile {name}: {e:?}"))?;
            secondary_compact.push(riscv::CompactDecoder::new(*p).map_err(|e| format!("{e:?}"))?);
            secondary_native.push(NativeDecoder::new(*p).map_err(|e| format!("{e:?}"))?);
        }
        Ok(Self {
            rv64,
            reassemble,
            primary,
            secondary,
            llvm: Disasm::new(llvm_kind)?,
            primary_compact: riscv::CompactDecoder::new(primary).map_err(|e| format!("{e:?}"))?,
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
    ctx: &RiscvCtx,
    bytes: &[u8],
    ip: u64,
    generator: &'static str,
    seed: u64,
    s: &mut Sink,
) {
    let state = State::default();
    let label = if ctx.rv64 { "rv64" } else { "rv32" };
    check_one(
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
    // Exercise NO_ALIASES and STRICT profiles too. Reassemble NO_ALIASES separately via its syntax?
    // Primary runs Default (alias) mode; secondary exercises NO_ALIASES, STRICT, base-I, GC.
    check_one(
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
    reassemble: bool,
    label: &str,
    p: Profile,
    compact: &riscv::CompactDecoder,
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
            if *out != state {
                s.fail(
                    "api.riscv-state",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x} state {out:?}", hex(bytes)),
                );
            }
            if !matches!(i.bytes.len(), 2 | 4)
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
                    "api.riscv-advance",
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
    check::nonfinal_profile(p, bytes, ip, state, &r1, s);
    check::diagnose_profile(p, bytes, ip, state, &r1, None, s);
    check_compact_and_native(label, p, compact, native, bytes, ip, state, &r1, s);
    if let Ok((i, _)) = &r1 {
        check::formatting(i, s);
        let _ = riscv::effects(i);
        check_encode(label, p, i, s);
    }
    let llvm_len = if let Some(llvm) = llvm {
        check_llvm(label, llvm, bytes, ip, &r1, s)
    } else {
        None
    };
    if let Ok((i, _)) = &r1
        && llvm.is_some()
        && reassemble
        && i.available
        && llvm_len == Some(i.bytes.len())
    {
        // Reassemble default alias mode (Syntax::Default) AND NO_ALIASES mode
        // (encoded via Syntax::Intel slot? No, let's check Syntax::Default for
        // alias mode and use Syntax::Nasm? Better: check_riscv queues Default
        // and Fast? Wait — let's use Syntax::Default for alias mode and a
        // dedicated flag/Syntax::Nasm for no_aliases in asm.rs!).
        s.asm.push(AsmItem {
            bytes: i.bytes.to_vec(),
            ip,
            syntax: Syntax::Default,
            case_seed: seed,
            generator,
        });
        s.asm.push(AsmItem {
            bytes: i.bytes.to_vec(),
            ip,
            syntax: Syntax::Nasm,
            case_seed: seed,
            generator,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn check_compact_and_native(
    label: &str,
    p: Profile,
    compact: &riscv::CompactDecoder,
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
        (Ok((i, _)), Ok(inst)) => check_inst(label, p, i, inst, s),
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
        (Ok((i, st)), Ok((NativeView::Riscv(v), vs))) => {
            if v.expand() != *i
                || vs != st
                || NativeView::Riscv(*v).opcode_offset() != i.opcode_offset
            {
                s.fail(
                    "api.native-view",
                    format!("{label}:{}", i.mnemonic),
                    format!("bytes {} ip {ip:#x}", hex(bytes)),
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
        (Ok((i, st)), Ok((NativeRecord::Riscv(ninst), len, adv, vs))) => {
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

fn check_inst(label: &str, p: Profile, i: &Instruction<'_>, inst: &riscv::Inst, s: &mut Sink) {
    let bits = inst.to_bits();
    if riscv::Inst::from_bits(bits) != Some(*inst) {
        s.fail(
            "api.riscv-inst-bits",
            format!("{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} bits={bits:?}", hex(i.bytes), i.ip),
        );
    }
    match riscv::Inst::from_instruction(i) {
        Ok(rebuilt) if rebuilt == *inst => {}
        other => s.fail(
            "api.riscv-inst-from-instruction",
            format!("{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} {other:?} vs {inst:?}",
                hex(i.bytes),
                i.ip
            ),
        ),
    }
    let expanded = inst.to_instruction(p, i.bytes);
    if inst.len() != i.bytes.len()
        || inst.advance() != i.advance
        || inst.mnemonic() != i.mnemonic
        || inst.code() != i.code
        || inst.modifiers() != i.modifiers
        || inst.is_available() != i.available
        || inst.flow() != i.flow
        || inst.operands() != i.operands
        || expanded != *i
    {
        s.fail(
            "api.riscv-inst-fields",
            format!("{label}:{}", i.mnemonic),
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
    let eff_core = varcha::riscv_effects(inst);
    if eff_core != i.effects {
        s.fail(
            "api.riscv-effects-core",
            format!("{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} {eff_core:?} vs {:?}",
                hex(i.bytes),
                i.ip,
                i.effects
            ),
        );
    }
    let eff1 = riscv::effect_inst(inst);
    let eff2 = riscv::effects(i);
    if Ok(eff1) != eff2 {
        s.fail(
            "api.riscv-effects",
            format!("{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} {eff1:?} vs {eff2:?}", hex(i.bytes), i.ip),
        );
    }
    let mut txt = String::new();
    let fi = riscv::format_inst(inst, &mut txt);
    let fo = varcha::format_owned(i, Syntax::Default);
    match (fi, fo) {
        (Ok(()), Ok(exp)) if txt == exp => {}
        (_, exp) => s.fail(
            "api.riscv-format-inst",
            format!("{label}:{}", i.mnemonic),
            format!(
                "bytes {} ip {:#x} inst={txt:?} full={exp:?}",
                hex(i.bytes),
                i.ip
            ),
        ),
    }
    let mut b1 = [0u8; 16];
    let mut b2 = [0u8; 16];
    let e1 = riscv::encode_inst(inst, i.ip, &mut b1);
    let e2 = varcha::encode(i, i.ip, &mut b2);
    match (e1, e2) {
        (Ok(n1), Ok(n2)) if n1 == n2 && b1[..n1] == b2[..n2] => {}
        (r1, r2) if r1 == r2 => {}
        (r1, r2) => s.fail(
            "api.riscv-encode-inst",
            format!("{label}:{}", i.mnemonic),
            format!("bytes {} ip {:#x} {r1:?} vs {r2:?}", hex(i.bytes), i.ip),
        ),
    }
    s.count("riscv.inst-ok");
}

fn check_encode(label: &str, p: Profile, i: &Instruction<'_>, s: &mut Sink) {
    if let Err(e) = riscv::exact(i) {
        let ek = format!("{e:?}").replace(|c: char| c.is_ascii_digit(), "");
        s.count(format!("{label}.exact.refused.{ek}"));
    } else {
        s.count(format!("{label}.exact.ok"));
    }
    let mut out = [0u8; 16];
    let n = match varcha::encode(i, i.ip, &mut out) {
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
    if bytes == i.bytes {
        s.count(format!("{label}.encode.identical"));
    }
    match varcha::step(p, &bytes, i.ip, State::default(), true) {
        Ok((j, _)) if j.bytes.len() == n && check::semantic_difference(i, &j).is_none() => {
            s.count(format!("{label}.encode.roundtrip-ok"));
        }
        other => s.fail(
            "encode.roundtrip",
            format!("{label}:{}", i.mnemonic),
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
