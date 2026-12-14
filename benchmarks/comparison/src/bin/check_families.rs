//! Second complete inventories of the Knights Corner, PadLock, Cyrix, MPX,
//! 3DNow! and XOP families. See backends/x86/FAMILIES.md.
//!
//! iced to Varcha: every iced `Code` of a family is selected from iced's
//! own opcode metadata (`OpCodeInfo` encoding and `CpuidFeature`). For each
//! mode the code supports, one instance per operand shape is built from the
//! code's operand kinds, encoded by iced and decoded back by iced to the
//! same code. Varcha must decode the bytes under the family's dialect
//! profile with the same length, mnemonic and explicit operands, as an
//! available form of the same family. Each code must keep one Varcha form
//! per operand shape.
//!
//! Varcha to iced: every form ID of the family's dialect profiles is built
//! as a register and a memory representative, encoded by Varcha and decoded
//! by iced with the family's options. iced must return a code of the same
//! family with the same length, mnemonic and operands.
//!
//! XED: every XED witness of the 3DNow!, XOP, TBM, LWP, MPX and VIA PadLock
//! extensions in the pinned inventory decodes in both libraries to a member
//! of the family. XED has no Knights Corner or Cyrix extension.
//!
//! Every remaining difference has a reviewed category in
//! backends/x86/FAMILIES.psv with exactly the recorded count. Run from the
//! workspace root, optionally with the XED inventory directory:
//!
//! ```text
//! cargo run --offline --release --manifest-path benchmarks/comparison/Cargo.toml --features generation-check --bin check_families -- target/xed-inventory
//! ```
use iced::{
    Code, CpuidFeature as C, Decoder, DecoderOptions as D, Encoder, EncodingKind,
    OpCodeOperandKind as K, OpKind, Register as R,
};
use std::collections::{BTreeMap, BTreeSet};
use varcha::{Instruction, Operand, Profile, State, x86::*};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Family {
    Knc,
    PadLock,
    Cyrix,
    Mpx,
    D3Now,
    Xop,
}
use Family::*;
const FAMILIES: [Family; 6] = [Knc, PadLock, Cyrix, Mpx, D3Now, Xop];

impl Family {
    fn name(self) -> &'static str {
        match self {
            Knc => "knc",
            PadLock => "padlock",
            Cyrix => "cyrix",
            Mpx => "mpx",
            D3Now => "3dnow",
            Xop => "xop",
        }
    }
}

/// The family of an iced code from its encoding and CPUID features.
fn iced_family(code: Code) -> Option<Family> {
    let info = code.op_code();
    let f = code.cpuid_features();
    let any = |set: &[C]| f.iter().any(|x| set.contains(x));
    Some(if info.encoding() == EncodingKind::MVEX || any(&[C::KNC]) {
        Knc
    } else if any(&[
        C::PADLOCK_ACE,
        C::PADLOCK_PHE,
        C::PADLOCK_PMM,
        C::PADLOCK_RNG,
        C::PADLOCK_GMI,
        C::PADLOCK_UNDOC,
    ]) {
        PadLock
    } else if any(&[
        C::CYRIX_D3NOW,
        C::CYRIX_FPU,
        C::CYRIX_SMM,
        C::CYRIX_SMINT,
        C::CYRIX_SMINT_0F7E,
        C::CYRIX_SHR,
        C::CYRIX_DDI,
        C::CYRIX_EMMI,
        C::CYRIX_DMI,
    ]) {
        Cyrix
    } else if any(&[C::MPX]) {
        Mpx
    } else if any(&[C::D3NOW, C::D3NOWEXT]) {
        D3Now
    } else if info.encoding() == EncodingKind::XOP || any(&[C::XOP]) {
        Xop
    } else {
        return None;
    })
}

/// The family of a decoded Varcha instruction from its public queries.
fn varcha_family(i: &Instruction<'_>) -> Option<Family> {
    if knc_form(i).is_some() {
        Some(Knc)
    } else if padlock_info(i).is_some() {
        Some(PadLock)
    } else if cyrix_op(i).is_some()
        || matches!(d3now_op(i), Some(D3NowOp::Pfrcpv | D3NowOp::Pfrsqrtv))
    {
        Some(Cyrix)
    } else if mpx_op(i).is_some() {
        Some(Mpx)
    } else if d3now_op(i).is_some() || i.mnemonic == "femms" {
        Some(D3Now)
    } else if is_xop(i) || matches!(i.mnemonic, "vpermil2ps" | "vpermil2pd") {
        Some(Xop)
    } else {
        None
    }
}

/// The Varcha dialect profile matching iced's decoder options.
fn profile(family: Family, mode: u32, options: u32) -> Profile {
    if family == Knc {
        return KNIGHTS_CORNER;
    }
    let mut p = DEFAULT;
    p.mode = mode;
    let mut hi = p.extensions_hi;
    if family == Mpx || options & D::MPX != 0 {
        hi |= MPX;
    }
    if options & D::CYRIX != 0 {
        hi |= CYRIX;
    }
    if options & D::CYRIX_DMI != 0 {
        hi |= CYRIX_DMI;
    }
    if options & D::CYRIX_SMINT_0F7E != 0 {
        hi |= CYRIX_SMINT_0F7E;
    }
    p.with_extensions_hi(hi)
}

/// The Varcha profiles whose forms make up a family in one mode, with the
/// iced options that select the same dialect.
fn dialects(family: Family, mode: u32) -> Vec<(Profile, u32)> {
    let p = |options| (profile(family, mode, options), options);
    match family {
        Knc if mode == 64 => vec![(KNIGHTS_CORNER, D::KNC)],
        Knc => vec![],
        Cyrix if mode == 64 => vec![],
        Cyrix => vec![
            p(D::CYRIX),
            p(D::CYRIX | D::CYRIX_SMINT_0F7E),
            p(D::CYRIX_DMI),
            p(D::NONE),
        ],
        Mpx => vec![p(D::MPX)],
        _ => vec![p(D::NONE)],
    }
}

fn reg(r: R) -> u16 {
    match r {
        R::None | R::EIP | R::RIP => 0,
        _ if r.is_gpr() => Register::gpr(r.number() as u8, r.size() as u16 * 8)
            .unwrap()
            .id(),
        _ if r.is_mm() => Register::mm(r.number() as u8).unwrap().id(),
        _ if r.is_xmm() => Register::xmm(r.number() as u8).unwrap().id(),
        _ if r.is_ymm() => Register::ymm(r.number() as u8).unwrap().id(),
        _ if r.is_zmm() => Register::zmm(r.number() as u8).unwrap().id(),
        _ if r.is_k() => Register::opmask(r.number() as u8).unwrap().id(),
        _ if r.is_bnd() => Register::bnd(r.number() as u8).unwrap().id(),
        R::ES => Register::ES.id(),
        R::CS => Register::CS.id(),
        R::SS => Register::SS.id(),
        R::DS => Register::DS.id(),
        R::FS => Register::FS.id(),
        R::GS => Register::GS.id(),
        _ => u16::MAX,
    }
}

const NUMBERS: [u32; 5] = [1, 2, 3, 5, 6];

/// A register of the operand kind's class for operand `n`, if a register.
fn register(kind: K, n: usize) -> Option<R> {
    let k = NUMBERS[n];
    let base = match kind {
        K::r32_reg | K::r32_rm | K::r32_vvvv | K::r32_or_mem | K::r32_or_mem_mpx => R::EAX,
        K::r64_reg | K::r64_rm | K::r64_vvvv | K::r64_or_mem | K::r64_or_mem_mpx => R::RAX,
        K::mm_reg | K::mm_rm | K::mm_or_mem => R::MM0,
        K::xmm_reg | K::xmm_rm | K::xmm_vvvv | K::xmm_is4 | K::xmm_is5 | K::xmm_or_mem => R::XMM0,
        K::ymm_reg | K::ymm_rm | K::ymm_vvvv | K::ymm_is4 | K::ymm_is5 | K::ymm_or_mem => R::YMM0,
        K::zmm_reg | K::zmm_rm | K::zmm_vvvv | K::zmm_or_mem => R::ZMM0,
        K::k_reg | K::k_rm | K::k_vvvv => R::K0,
        K::bnd_reg | K::bnd_or_mem_mpx => R::BND0,
        K::seg_reg => return Some(R::DS),
        _ => return None,
    };
    let k = if base == R::BND0 { k % 4 } else { k };
    iced::Register::values().nth(base as usize + k as usize)
}

fn or_mem(kind: K) -> bool {
    matches!(
        kind,
        K::r32_or_mem
            | K::r64_or_mem
            | K::r32_or_mem_mpx
            | K::r64_or_mem_mpx
            | K::mm_or_mem
            | K::xmm_or_mem
            | K::ymm_or_mem
            | K::zmm_or_mem
            | K::bnd_or_mem_mpx
    )
}

fn memory_only(kind: K) -> bool {
    matches!(kind, K::mem | K::mem_mpx | K::mem_mib | K::mem_vsib32z)
}

/// Build one instance of `code` with registers, or with memory operands.
fn build(code: Code, mode: u32, memory: bool) -> Option<iced::Instruction> {
    let info = code.op_code();
    let kinds = info.op_kinds();
    let has_or_mem = kinds.iter().any(|&k| or_mem(k));
    let has_mem = kinds.iter().any(|&k| memory_only(k));
    // A register instance needs no memory-only operand, and a memory
    // instance needs at least one memory operand.
    if memory != (has_or_mem || has_mem) && (memory || has_mem) {
        return None;
    }
    let mut r = iced::Instruction::default();
    r.set_code(code);
    let mib = kinds.contains(&K::mem_mib);
    for (n, &kind) in kinds.iter().enumerate() {
        let n32 = n as u32;
        if memory && (or_mem(kind) || memory_only(kind)) {
            r.set_op_kind(n32, OpKind::Memory);
            let (base, index, scale) = match (mode, kind) {
                (_, K::mem_vsib32z) => (if mode == 64 { R::RBX } else { R::EBX }, R::ZMM3, 4),
                (16, _) if !mib && code.cpuid_features() != [C::MPX] => (R::BX, R::SI, 1),
                (16 | 32, _) => (R::EBX, R::ESI, if mib { 1 } else { 2 }),
                _ => (R::RBX, R::RSI, if mib { 1 } else { 2 }),
            };
            r.set_memory_base(base);
            r.set_memory_index(index);
            r.set_memory_index_scale(scale);
            r.set_memory_displacement64(0x12);
            r.set_memory_displ_size(1);
            continue;
        }
        if let Some(reg) = register(kind, n) {
            r.set_op_kind(n32, OpKind::Register);
            r.set_op_register(n32, reg);
            continue;
        }
        match kind {
            K::imm8 => {
                r.set_op_kind(n32, OpKind::Immediate8);
                r.set_immediate8(0x23);
            }
            K::imm4_m2z => {
                r.set_op_kind(n32, OpKind::Immediate8);
                r.set_immediate8(1);
            }
            K::imm32 => {
                r.set_op_kind(n32, OpKind::Immediate32);
                r.set_immediate32(0x1234);
            }
            K::br64_1 | K::br64_4 => {
                r.set_op_kind(n32, OpKind::NearBranch64);
                r.set_near_branch64(0x1040);
            }
            _ => return None,
        }
    }
    if info.require_op_mask_register() {
        r.set_op_mask(R::K1);
    }
    Some(r)
}

/// Compare Varcha's explicit operands with iced's.
fn operands(i: &Instruction<'_>, r: &iced::Instruction) -> Result<(), &'static str> {
    if i.operands().len() != r.op_count() as usize {
        return Err("operand-count");
    }
    for (n, operand) in i.operands().iter().enumerate() {
        let n = n as u32;
        match (operand, r.op_kind(n)) {
            (Operand::Reg(id), OpKind::Register) if *id == reg(r.op_register(n)) => {}
            (Operand::Reg(_), OpKind::Register) => return Err("register"),
            (Operand::Imm(v), OpKind::Immediate8 | OpKind::Immediate32) if *v == r.immediate(n) => {
            }
            (Operand::Signed(v), OpKind::Immediate8 | OpKind::Immediate32)
                if *v as u64 & 0xffff_ffff == r.immediate(n) & 0xffff_ffff => {}
            (Operand::Target(v), OpKind::NearBranch64) if *v == r.near_branch64() => {}
            (Operand::Mem(m), OpKind::Memory) => {
                if m.base != reg(r.memory_base()) {
                    return Err("base");
                }
                if m.index != reg(r.memory_index()) {
                    return Err("index");
                }
                if m.index != 0 && u32::from(m.scale) != r.memory_index_scale() {
                    return Err("scale");
                }
                let bits = address_bits(i.profile, i.modifiers);
                let mask = u64::MAX >> (64 - u32::from(bits));
                if m.displacement as u64 & mask != r.memory_displacement64() & mask {
                    return Err("displacement");
                }
            }
            _ => return Err("operand-kind"),
        }
    }
    Ok(())
}

fn mnemonic(r: &iced::Instruction) -> String {
    format!("{:?}", r.mnemonic()).to_ascii_lowercase()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Default)]
struct Tally {
    iced_codes: usize,
    instances: usize,
    matched: usize,
    form_ids: BTreeSet<u32>,
    varcha_forms: usize,
    representatives: usize,
    reverse_matched: usize,
    xed_witnesses: usize,
    xed_matched: usize,
}

/// Reviewed categories of a difference. FAMILIES.psv gives the reasons.
fn category(
    family: Family,
    direction: &str,
    what: &str,
    varcha: &str,
    iced: &str,
) -> Option<&'static str> {
    match (family, direction, what, varcha, iced) {
        (
            PadLock,
            "iced" | "varcha",
            "mnemonic",
            "xsha384" | "xrng2" | "sm3" | "sm4" | "montmul2" | "xmodexp",
            "xsha512_alt" | "xstore_alt" | "ccs_hash" | "ccs_encrypt" | "undoc",
        ) => Some("padlock-names"),
        (PadLock, "iced", "round-trip", "-", "invalid") => Some("iced-montmul-address"),
        (PadLock, "xed", "witness", "montmul", "invalid") => Some("xed-montmul-address"),
        (PadLock, "varcha", "no-code", "sm2", "-") => Some("zhaoxin-sm2"),
        _ => None,
    }
}

/// The reviewed counts. Rows of the XED pass apply only when it ran.
fn ledger(xed: bool) -> BTreeMap<String, usize> {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../backends/x86/FAMILIES.psv");
    let text = std::fs::read_to_string(path).expect("read FAMILIES.psv");
    text.lines()
        .skip(1)
        .map(|line| line.split('|').collect::<Vec<_>>())
        .filter(|cells| xed || cells[4] != "xed")
        .map(|cells| (cells[0].to_string(), cells[3].parse().expect("count")))
        .collect()
}

struct Run {
    tallies: BTreeMap<Family, Tally>,
    reviewed: BTreeMap<&'static str, usize>,
    unreviewed: Vec<String>,
    // iced code, mode and shape to Varcha form IDs, and back.
    forms_of: BTreeMap<(Code, u32, bool), BTreeSet<u32>>,
    codes_of: BTreeMap<(u32, u32), BTreeSet<Code>>,
    // Varcha forms enumerated by the reverse walk, by mode.
    walked: BTreeSet<(u32, u32)>,
    details: bool,
}

impl Run {
    fn differ(&mut self, family: Family, direction: &str, what: &str, line: String) {
        let mut cells = line.split('\t').skip(4);
        let varcha = cells.next().unwrap_or_default().to_string();
        let iced = cells.next().unwrap_or_default().to_string();
        match category(family, direction, what, &varcha, &iced) {
            Some(c) => *self.reviewed.entry(c).or_default() += 1,
            None => self
                .unreviewed
                .push(format!("{}\t{direction}\t{what}\t{line}", family.name())),
        }
    }

    /// iced to Varcha for one code in one mode and shape.
    fn forward(&mut self, family: Family, code: Code, mode: u32, memory: bool) {
        let Some(r) = build(code, mode, memory) else {
            return;
        };
        let t = self.tallies.entry(family).or_default();
        t.instances += 1;
        let info = code.op_code();
        let mut encoder = Encoder::new(mode);
        let line = |bytes: &[u8], varcha: &str, iced: &str| {
            format!(
                "{mode}\t{code:?}\t{}\t{}\t{varcha}\t{iced}",
                hex(bytes),
                u8::from(memory)
            )
        };
        if let Err(e) = encoder.encode(&r, 0x1000) {
            let text = line(&[], "-", &e.to_string());
            self.differ(family, "iced", "encode", text);
            return;
        }
        let bytes = encoder.take_buffer();
        let back = Decoder::with_ip(mode, &bytes, 0x1000, info.decoder_option()).decode();
        if back.code() != code || back.len() != bytes.len() {
            let text = line(&bytes, "-", &mnemonic(&back));
            self.differ(family, "iced", "round-trip", text);
            return;
        }
        let p = profile(family, mode, info.decoder_option());
        let i = match decode(p, &bytes, 0x1000, State::default(), true) {
            Ok((i, _)) => i,
            Err(e) => {
                let text = line(&bytes, &format!("{e:?}"), &mnemonic(&back));
                self.differ(family, "iced", "decode", text);
                return;
            }
        };
        let text = line(&bytes, i.mnemonic, &mnemonic(&back));
        if self.details {
            println!("FORWARD\t{}\t{text}\t{:#010x}", family.name(), i.code);
        }
        let check = if i.bytes.len() != bytes.len() {
            Err("length")
        } else if !i.available {
            Err("unavailable")
        } else if varcha_family(&i) != Some(family) {
            Err("family")
        } else if i.mnemonic != mnemonic(&back) {
            Err("mnemonic")
        } else {
            operands(&i, &back)
        };
        self.forms_of
            .entry((code, mode, memory))
            .or_default()
            .insert(i.code);
        self.codes_of
            .entry((i.code, mode))
            .or_default()
            .insert(code);
        match check {
            Ok(()) => self.tallies.get_mut(&family).unwrap().matched += 1,
            Err(what) => self.differ(family, "iced", what, text),
        }
    }

    /// Varcha to iced for one representative.
    fn reverse(
        &mut self,
        family: Family,
        p: Profile,
        options: u32,
        i: &Instruction<'_>,
        bytes: &[u8],
    ) {
        self.tallies.entry(family).or_default().representatives += 1;
        let mode = p.mode;
        let r = Decoder::with_ip(mode, bytes, 0, options).decode();
        let text = format!(
            "{mode}\t{:#010x}\t{}\t{}\t{}\t{}",
            i.code,
            hex(bytes),
            0,
            i.mnemonic,
            if r.is_invalid() {
                "-".to_string()
            } else {
                mnemonic(&r)
            }
        );
        if self.details {
            println!("REVERSE\t{}\t{text}\t{:?}", family.name(), r.code());
        }
        let check = if r.is_invalid() {
            Err("no-code")
        } else if r.len() != bytes.len() {
            Err("length")
        } else if iced_family(r.code()) != Some(family) {
            Err("family")
        } else if i.mnemonic != mnemonic(&r) {
            Err("mnemonic")
        } else {
            operands(i, &r)
        };
        match check {
            Ok(()) => self.tallies.get_mut(&family).unwrap().reverse_matched += 1,
            Err(what) => self.differ(family, "varcha", what, text),
        }
    }
}

/// XED witnesses of the family extensions: input bytes per mode.
fn xed_witnesses(dir: &std::path::Path) -> Vec<(Family, u32, Vec<u8>, String)> {
    let Ok(slots) = std::fs::read_to_string(dir.join("slots.tsv")) else {
        return Vec::new();
    };
    let mut families = BTreeMap::new();
    for line in slots.lines().skip(1) {
        let c: Vec<_> = line.split('\t').collect();
        let family = match c[5] {
            "3DNOW" => D3Now,
            "XOP" | "TBM" => Xop,
            "MPX" => Mpx,
            e if e.starts_with("VIA_PADLOCK") => PadLock,
            _ => continue,
        };
        families.insert((c[0].to_string(), c[1].to_string()), family);
    }
    let text = std::fs::read_to_string(dir.join("witnesses.tsv")).expect("witnesses.tsv");
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let c: Vec<_> = line.split('\t').collect();
        if let Some(&family) = families.get(&(c[0].to_string(), c[1].to_string())) {
            let bytes = (0..c[3].len())
                .step_by(2)
                .map(|k| u8::from_str_radix(&c[3][k..k + 2], 16).unwrap())
                .collect();
            out.push((family, c[0].parse().unwrap(), bytes, c[2].to_string()));
        }
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let details = args.iter().any(|a| a == "--details");
    let xed = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("target/xed-inventory"));
    let mut run = Run {
        tallies: BTreeMap::new(),
        reviewed: BTreeMap::new(),
        unreviewed: Vec::new(),
        forms_of: BTreeMap::new(),
        codes_of: BTreeMap::new(),
        walked: BTreeSet::new(),
        details,
    };
    // iced to Varcha.
    for code in Code::values() {
        let Some(family) = iced_family(code) else {
            continue;
        };
        run.tallies.entry(family).or_default().iced_codes += 1;
        let info = code.op_code();
        for mode in [16, 32, 64] {
            if !info.is_available_in_mode(mode) {
                continue;
            }
            for memory in [false, true] {
                run.forward(family, code, mode, memory);
            }
        }
    }
    // Varcha to iced.
    for family in FAMILIES {
        for mode in [16u32, 32, 64] {
            let mut seen = BTreeSet::new();
            for (p, options) in dialects(family, mode) {
                for code in forms(p) {
                    let mut last = Vec::new();
                    for shape in [OperandShape::Register, OperandShape::Memory] {
                        let Ok(rep) = representative(p, code, shape) else {
                            continue;
                        };
                        let mut buf = [0u8; 16];
                        // Representatives are built at address zero.
                        let n = encode(&rep, 0, &mut buf).expect("representative encodes");
                        let bytes = buf[..n].to_vec();
                        if bytes == last {
                            continue;
                        }
                        last = bytes.clone();
                        let (i, _) =
                            decode(p, &bytes, 0, State::default(), true).expect("decodes back");
                        if varcha_family(&i) != Some(family) || !seen.insert((code, shape as u8)) {
                            continue;
                        }
                        let t = run.tallies.entry(family).or_default();
                        t.form_ids.insert(code);
                        if seen.iter().filter(|(c, _)| *c == code).count() == 1 {
                            t.varcha_forms += 1;
                        }
                        run.walked.insert((i.code, mode));
                        run.reverse(family, p, options, &i, &bytes);
                    }
                }
            }
        }
    }
    // XED witnesses.
    let witnesses = xed_witnesses(&xed);
    let xed_ran = !witnesses.is_empty();
    for (family, mode, bytes, iform) in witnesses {
        let options = if family == Mpx { D::MPX } else { D::NONE };
        let p = profile(family, mode, options);
        let t = run.tallies.entry(family).or_default();
        t.xed_witnesses += 1;
        let ours = decode(p, &bytes, 0, State::default(), true);
        let theirs = Decoder::with_ip(mode, &bytes, 0, options).decode();
        let ok = matches!(&ours, Ok((i, _)) if varcha_family(i) == Some(family) && i.bytes.len() == bytes.len())
            && !theirs.is_invalid()
            && theirs.len() == bytes.len()
            && iced_family(theirs.code()) == Some(family);
        if ok {
            t.xed_matched += 1;
        } else {
            let varcha = ours
                .map(|(i, _)| i.mnemonic.to_string())
                .unwrap_or_else(|e| format!("{e:?}"));
            let text = format!(
                "{mode}\t{iform}\t{}\t0\t{varcha}\t{}",
                hex(&bytes),
                mnemonic(&theirs)
            );
            run.differ(family, "xed", "witness", text);
        }
    }
    println!(
        "family\ticed codes\tinstances\tmatched\tVarcha forms\tmode pairs\trepresentatives\tmatched\tXED witnesses\tmatched"
    );
    for (family, t) in &run.tallies {
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            family.name(),
            t.iced_codes,
            t.instances,
            t.matched,
            t.form_ids.len(),
            t.varcha_forms,
            t.representatives,
            t.reverse_matched,
            t.xed_witnesses,
            t.xed_matched
        );
    }
    // A code keeps one form per mode and operand shape. Several codes can
    // share a form where iced spells the same operation in two ways.
    let split: Vec<_> = run
        .forms_of
        .iter()
        .filter(|(_, ids)| ids.len() > 1)
        .collect();
    for ((code, mode, memory), ids) in &split {
        println!("SPLIT\t{code:?}\t{mode}\t{memory}\t{ids:x?}");
    }
    for ((id, mode), codes) in run.codes_of.iter().filter(|(_, c)| c.len() > 1) {
        println!("SHARED\t{id:#010x}\t{mode}\t{codes:?}");
    }
    // Forms that iced reaches but the walk of form IDs does not list.
    let mut unwalked = 0;
    for ((id, mode), codes) in &run.codes_of {
        if !run.walked.contains(&(*id, *mode)) {
            println!("UNWALKED\t{id:#010x}\t{mode}\t{codes:?}");
            unwalked += 1;
        }
    }
    println!("reviewed:");
    for (c, n) in &run.reviewed {
        println!("  {c}: {n}");
    }
    for line in &run.unreviewed {
        println!("UNREVIEWED\t{line}");
    }
    let found: BTreeMap<String, usize> = run
        .reviewed
        .iter()
        .map(|(k, v)| (k.to_string(), *v))
        .collect();
    assert!(
        run.unreviewed.is_empty(),
        "{} unreviewed differences",
        run.unreviewed.len()
    );
    assert!(
        split.is_empty() && unwalked == 0,
        "codes and forms do not correspond"
    );
    assert_eq!(
        found,
        ledger(xed_ran),
        "reviewed counts differ from FAMILIES.psv"
    );
}
