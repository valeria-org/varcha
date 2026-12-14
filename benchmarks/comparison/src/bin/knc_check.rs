//! Strict Knights Corner differential sweep. Each valid iced form supplies
//! one seed. Mutations are data for the two decoders and are never executed.
use iced::{
    Code, CpuidFeature as Cpu, Decoder, DecoderOptions, Encoder, MvexRegMemConv as Conv, OpKind,
    Register as R,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
};
use varcha::{Instruction, Operand, x86::*};

const IP: u64 = 0x7fff_ffff_ffff_0000;
const FORMS: usize = 255;

fn reference(raw: &[u8]) -> Decoder<'_> {
    Decoder::with_ip(64, raw, IP, DecoderOptions::KNC)
}

fn seeds() -> BTreeMap<Code, Vec<u8>> {
    let path = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../iced/src/UnitTests/Intel/Decoder/DecoderTest64.txt")
        });
    let mut seeds = BTreeMap::new();
    for row in fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{} {e}", path.display()))
        .lines()
    {
        if !row.contains("decopt=KNC") || row.contains("NoInvalidCheck") {
            continue;
        }
        let hex = row.split(',').next().unwrap().replace(' ', "");
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|k| u8::from_str_radix(&hex[k..k + 2], 16).unwrap())
            .collect();
        if !matches!(bytes[0], 0x62 | 0xc4 | 0xc5) {
            continue;
        }
        let r = reference(&bytes).decode();
        if r.is_invalid() {
            continue;
        }
        assert_eq!(r.len(), bytes.len());
        seeds.entry(r.code()).or_insert(bytes);
    }
    assert_eq!(seeds.len(), FORMS);
    seeds
}

fn reg(r: R) -> u16 {
    match r {
        R::None | R::EIP | R::RIP => 0,
        _ if r.is_gpr() => Register::gpr(r.number() as u8, r.size() as u16 * 8)
            .unwrap()
            .id(),
        _ if r.is_zmm() => Register::zmm(r.number() as u8).unwrap().id(),
        _ if r.is_k() => Register::opmask(r.number() as u8).unwrap().id(),
        _ => panic!("{r:?}"),
    }
}

type Check = Result<(), &'static str>;

fn operands(i: &Instruction<'_>, r: &iced::Instruction) -> Check {
    if i.operands().len() != r.op_count() as usize {
        return Err("operand count");
    }
    for (n, operand) in i.operands().iter().enumerate() {
        let n = n as u32;
        match (operand, r.op_kind(n)) {
            (Operand::Reg(id), OpKind::Register) if *id == reg(r.op_register(n)) => {}
            (Operand::Reg(_), OpKind::Register) => return Err("register"),
            (Operand::Imm(v), OpKind::Immediate8) if *v == r.immediate(n) => {}
            (Operand::Target(v), OpKind::NearBranch64) if *v == r.near_branch64() => {}
            (Operand::Mem(m), OpKind::Memory) => {
                let address = if i.bytes[0] == 0x67 { 32 } else { 64 };
                if address_bits(i.profile, i.modifiers) != address {
                    return Err("address width");
                }
                if m.width as usize != r.memory_size().size() * 8 {
                    return Err("memory width");
                }
                if m.base != reg(r.memory_base()) {
                    return Err("base");
                }
                if m.index != reg(r.memory_index()) || r.is_vsib32() != r.memory_index().is_zmm() {
                    return Err("index");
                }
                if m.index != 0 && u32::from(m.scale) != r.memory_index_scale() {
                    return Err("index scale");
                }
                if r.is_ip_rel_memory_operand() {
                    if m.target != Some(r.ip_rel_memory_address()) {
                        return Err("IP-relative address");
                    }
                } else {
                    let mask = u64::MAX >> (64 - address);
                    if m.target.is_some()
                        || m.displacement as u64 & mask != r.memory_displacement64() & mask
                    {
                        return Err("displacement");
                    }
                }
            }
            _ => return Err("operand kind or immediate"),
        }
    }
    Ok(())
}

fn modifiers(i: &Instruction<'_>, r: &iced::Instruction) -> Check {
    let Some(o) = mvex_options(i) else {
        return if r.encoding() == iced::EncodingKind::VEX {
            Ok(())
        } else {
            Err("prefix family")
        };
    };
    let mask = if r.has_op_mask() {
        r.op_mask().number() as u8
    } else {
        0
    };
    if mask != o.mask {
        return Err("mask");
    }
    if r.is_mvex_eviction_hint() != o.eviction {
        return Err("eviction");
    }
    let memory = i.operands().iter().any(|a| matches!(a, Operand::Mem(_)));
    let (conv, rc, sae) = match o.transform {
        MvexTransform::Identity if memory => (Conv::MemConvNone as u8, 0, false),
        MvexTransform::Identity => (Conv::RegSwizzleNone as u8, 0, false),
        MvexTransform::Register(s) => (Conv::RegSwizzleNone as u8 + s as u8, 0, false),
        MvexTransform::Memory(c) => (Conv::MemConvNone as u8 + c as u8, 0, false),
        MvexTransform::Control { rounding, sae } => {
            (Conv::None as u8, rounding.map_or(0, |v| v as u8 + 1), sae)
        }
    };
    if r.mvex_reg_mem_conv() as u8 != conv {
        return Err("conversion or swizzle");
    }
    if r.rounding_control() as u8 != rc || r.suppress_all_exceptions() != sae {
        return Err("rounding or SAE");
    }
    Ok(())
}

#[derive(Default)]
struct Canonical {
    branch_prefix: usize,
    shortened_disp: usize,
    rebuilt: usize,
}

fn compare(
    i: &Instruction<'_>,
    f: Fields,
    r: &iced::Instruction,
    off: iced::ConstantOffsets,
    totals: &mut Canonical,
) -> Check {
    if !i.available || knc_form(i).is_none() {
        return Err("not available as KNC");
    }
    if i.bytes.len() != r.len() {
        return Err("length");
    }
    let start = usize::from(i.bytes[0] == 0x67);
    let opcode = start
        + match i.bytes[start] {
            0x62 => 4,
            0xc4 => 3,
            0xc5 => 2,
            _ => return Err("prefix"),
        };
    let mr = (r.op1_kind() != OpKind::NearBranch64).then_some((opcode + 1) as u8);
    let sib = mr
        .filter(|&offset| {
            let b = i.bytes[offset as usize];
            b < 0xc0 && b & 7 == 4
        })
        .map(|offset| offset + 1);
    if i.opcode_offset != opcode || f.modrm != mr || f.sib != sib || f.immediate2.is_some() {
        return Err("opcode, ModRM or SIB position");
    }
    let span = |s: Option<Span>| {
        s.map(|s| (s.offset as usize, s.len as usize))
            .unwrap_or_default()
    };
    if span(f.displacement) != (off.displacement_offset(), off.displacement_size())
        || span(f.immediate) != (off.immediate_offset(), off.immediate_size())
    {
        return Err("field offsets");
    }
    operands(i, r)?;
    modifiers(i, r)?;
    let mut out = [0; 15];
    let (len, written) = encode_fields(i, IP, &mut out).map_err(|_| "encode")?;
    let (j, observed) =
        decode_fields(i.profile, &out[..len], IP, true).map_err(|_| "canonical re-decode")?;
    if j.code != i.code || written != observed {
        return Err("canonical form or fields");
    }
    let decoded = reference(&out[..len]).decode();
    if decoded.code() != r.code() || decoded.len() != len {
        return Err("canonical code or length");
    }
    operands(i, &decoded).map_err(|_| "canonical operands")?;
    modifiers(i, &decoded).map_err(|_| "canonical modifiers")?;
    // KncForm takes no address-size flag. Check the fully typed constructor
    // on every case without a legacy prefix, including all 255 seeds.
    if i.bytes[0] != 0x67 {
        let rebuilt = knc_form(i)
            .unwrap()
            .build(i.profile, i.operands(), mvex_options(i).unwrap_or_default())
            .map_err(|_| "typed assembly")?;
        let mut dst = [0; 15];
        if rebuilt.code != i.code
            || rebuilt.effects != i.effects
            || encode(&rebuilt, IP, &mut dst) != Ok(len)
            || out[..len] != dst[..len]
        {
            return Err("typed encoding");
        }
        totals.rebuilt += 1;
    }
    let mut enc = Encoder::new(64);
    enc.encode(r, IP).map_err(|_| "iced encode")?;
    let expected = enc.take_buffer();
    if expected == out[..len] {
        return Ok(());
    }
    // iced drops a redundant address override on branches. Varcha keeps
    // it and adjusts the relative field, so compare at the shifted origin.
    if r.op1_kind() == OpKind::NearBranch64 && i.bytes[0] == 0x67 && out[0] == 0x67 {
        enc.encode(r, IP + 1).map_err(|_| "branch prefix")?;
        if enc.take_buffer() != out[1..len] {
            return Err("branch prefix");
        }
        totals.branch_prefix += 1;
    } else if off.displacement_size() == 1
        && r.memory_displacement64() == 0
        && written.displacement.is_none()
    {
        // iced preserves an explicit zero disp8, Varcha minimizes the address.
        let mut minimal = *r;
        minimal.set_memory_displ_size(0);
        enc.encode(&minimal, IP).map_err(|_| "zero displacement")?;
        if enc.take_buffer() != out[..len] {
            return Err("zero displacement");
        }
        totals.shortened_disp += 1;
    } else {
        return Err("canonical bytes");
    }
    Ok(())
}

#[derive(Default)]
struct Sweep {
    cases: usize,
    agreed_invalid: usize,
    accepted: usize,
    other_avx512: usize,
    canonical: Canonical,
    names: BTreeMap<Code, (u32, String)>,
    faults: BTreeMap<&'static str, usize>,
    examples: BTreeMap<(&'static str, Code), Vec<u8>>,
}

impl Sweep {
    fn case(&mut self, raw: &[u8]) {
        self.cases += 1;
        let mut decoder = reference(raw);
        let r = decoder.decode();
        let profile = KNIGHTS_CORNER.with_options(KNIGHTS_CORNER.options | STRICT_ENCODING);
        let got = decode_fields(profile, raw, IP, true);
        let result = match &got {
            Err(_) if r.is_invalid() => {
                self.agreed_invalid += 1;
                return;
            }
            // iced enables AVX-512 opmask operations alongside KNC. A
            // W/L mutation can leave the KNC ISA even with its option set.
            Err(_)
                if r.cpuid_features()
                    .iter()
                    .any(|id| matches!(id, Cpu::AVX512F | Cpu::AVX512DQ | Cpu::AVX512BW))
                    && r.encoding() == iced::EncodingKind::VEX =>
            {
                self.other_avx512 += 1;
                return;
            }
            Err(_) => Err("Varcha rejected"),
            Ok(_) if r.is_invalid() => Err("iced rejected"),
            Ok((i, fields)) => {
                let (code, name) = self.names.entry(r.code()).or_insert_with(|| {
                    (i.code, format!("{:?}", r.mnemonic()).to_ascii_lowercase())
                });
                if *code != i.code || i.mnemonic != name {
                    Err("mnemonic or form identity")
                } else {
                    compare(
                        i,
                        *fields,
                        &r,
                        decoder.get_constant_offsets(&r),
                        &mut self.canonical,
                    )
                }
            }
        };
        if let Err(fault) = result {
            let count = self.faults.entry(fault).or_default();
            *count += 1;
            if *count <= 2 {
                eprintln!("{fault} {raw:02x?} iced {r:?} Varcha {got:?}");
            }
            self.examples
                .entry((fault, r.code()))
                .or_insert_with(|| raw.to_vec());
        } else {
            self.accepted += 1;
        }
    }

    fn mutate(&mut self, seed: &[u8]) {
        let mut raw = [0x81; 15];
        raw[..seed.len()].copy_from_slice(seed);
        let mvex = raw[0] == 0x62;
        // Exercise VEX2 directly before expanding it to expose all extension bits.
        if raw[0] == 0xc5 {
            for value in 0..64 {
                raw[1] = value << 2 | seed[1] & 3;
                self.case(&raw);
            }
            raw.copy_within(2..14, 3);
            raw[0] = 0xc4;
            raw[1] = seed[1] & 0x80 | 0x61;
            raw[2] = seed[1] & 0x7f;
        }
        let mr = if mvex { 5 } else { 4 };
        let original = raw;
        // The byte at mr is the low displacement for the four KNC jumps.
        // Other forms see all ModRM bytes. Keep the spare tail large enough
        // for a SIB, disp32 and immediate when switching addressing modes.
        for ext in 0..if mvex { 16 } else { 8 } {
            raw[1] = original[1] ^ (ext << if mvex { 4 } else { 5 });
            for variant in 0..4 {
                raw[2] = original[2] ^ ((variant & 1) << 7);
                if mvex {
                    raw[3] = original[3] ^ ((variant & 2) << 2);
                } else {
                    raw[2] ^= (variant & 2) << 1;
                }
                for byte in 0..=255 {
                    raw[mr] = byte;
                    self.case(&raw);
                }
            }
        }
        // Register, disp8 and SIB forms. All E/SSS/V'/aaa combinations
        // include embedded rounding, suppression and register swizzles.
        raw = original;
        for rm in [0xc6, 0x45, 0x44] {
            raw[mr] = (original[mr] & 0x38) | rm;
            raw[mr + 1] = 0x8c;
            for src in 0..16 {
                raw[2] = (original[2] & 0x87) | (src << 3);
                if mvex {
                    for d in 0..=255 {
                        raw[3] = d;
                        self.case(&raw);
                    }
                } else {
                    self.case(&raw);
                }
            }
        }
        // All SIB bytes, with and without displacement, high index bits
        // and 32-bit addressing. Include EIP/RIP-relative forms separately.
        raw = original;
        for x in [0, 0x40] {
            raw[1] = original[1] ^ x;
            for mode in [0, 0x40, 0x80] {
                raw[mr] = original[mr] & 0x38 | mode | 4;
                for sib in 0..=255 {
                    raw[mr + 1] = sib;
                    self.case(&raw);
                    self.address_override(&raw);
                }
            }
            raw[mr] = original[mr] & 0x38 | 5;
            self.address_override(&raw);
        }
        if reference(seed).decode().is_vsib32() {
            self.vsib(original);
        }
    }

    fn vsib(&mut self, mut raw: [u8; 15]) {
        // Each ZMM index is selected by V', X and SIB.index. Cross it
        // with R/R' and all E/SSS/aaa combinations. This includes aliasing
        // high registers, mandatory masks and a signed disp8 of -128.
        let map = raw[1] & 0x2f;
        raw[5] = raw[5] & 0x38 | 0x44;
        raw[7] = 0x80;
        for high in [0, 0x10, 0x80, 0x90] {
            for index in 0u8..32 {
                raw[1] = map | high | ((!index & 8) << 3);
                raw[6] = 0xc5 | ((index & 7) << 3);
                for control in 0..16 {
                    for mask in 0..8 {
                        raw[3] = (control << 4) | ((!index & 16) >> 1) | mask;
                        self.case(&raw);
                    }
                }
            }
        }
    }

    fn address_override(&mut self, raw: &[u8; 15]) {
        let mut b = [0x67; 15];
        b[1..].copy_from_slice(&raw[..14]);
        self.case(&b)
    }
}

fn main() {
    let seeds = seeds();
    let mut sweep = Sweep::default();
    for seed in seeds.values() {
        sweep.case(seed);
    }
    assert_eq!(sweep.accepted, FORMS);
    for seed in seeds.values() {
        sweep.mutate(seed);
    }
    println!(
        "{} cases, {} accepted, {} rejected, {} iced codes, {} discrepancies",
        sweep.cases,
        sweep.accepted,
        sweep.agreed_invalid,
        sweep.names.len(),
        sweep.faults.values().sum::<usize>()
    );
    println!(
        "{} other AVX-512 cases, {} typed rebuilds, {} retained branch prefixes, {} shorter displacements",
        sweep.other_avx512,
        sweep.canonical.rebuilt,
        sweep.canonical.branch_prefix,
        sweep.canonical.shortened_disp
    );
    for (reason, count) in &sweep.faults {
        println!("{reason} {count}");
    }
    for ((reason, code), raw) in &sweep.examples {
        println!("{reason} {code:?} {raw:02x?}");
    }
    assert!(sweep.faults.is_empty());
    assert_eq!(sweep.cases, 7_428_157);
    assert_eq!(sweep.accepted, 3_538_237);
    assert_eq!(sweep.agreed_invalid, 3_885_784);
    assert_eq!(sweep.other_avx512, 4_136);
    assert_eq!(sweep.canonical.rebuilt, 3_189_821);
    assert_eq!(sweep.names.len(), FORMS);
    assert_eq!(
        sweep
            .names
            .values()
            .map(|(id, _)| id)
            .collect::<BTreeSet<_>>()
            .len(),
        FORMS
    );
}
