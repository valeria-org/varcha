//! Encoder results for comparing two builds of the x86 encoder.
//! Usage: encode_digest INPUT_DIR XED_INPUTS.tsv OUT_FILE
//!
//! Every instruction of the four pinned streams and every XED witness input
//! is decoded under a set of profiles. Each decoded record is encoded as is
//! and in edited variants: other addresses and output sizes, a cleared source
//! span, changed mnemonic, availability, modifier bits, form-ID bits, operands
//! and profiles. Each result, including the exact error and the contents of
//! an undersized buffer, is hashed. OUT_FILE receives one line per decoded
//! record with the digest of all its variants. Standard output gives the
//! totals per section. Compare both with an earlier build.
//!
//! With `VARCHA_ENCODE_INST=1` every variant that packs into an `x86::Inst`
//! is also encoded through `x86::encode_inst` and compared, result and
//! buffer, with `x86::encode` of its `Inst::to_instruction` expansion. The
//! digests are unchanged; each section line then ends with the number of
//! packed variants and of differences, which must be zero.
use std::fmt::Write as _;
use std::io::Write as _;
use varcha::{Error, Flow, Instruction, Memory, Operand, Profile, State, Target, named_profile, x86};

struct Fnv(u64);
impl Fnv {
    fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
    fn bytes(&mut self, b: &[u8]) {
        for &x in b {
            self.0 = (self.0 ^ u64::from(x)).wrapping_mul(0x100_0000_01b3);
        }
    }
    fn u64(&mut self, v: u64) {
        self.bytes(&v.to_le_bytes())
    }
}

fn error_code(e: Error) -> u64 {
    match e {
        Error::NeedMore(n) => 0x1_0000 | n as u64,
        Error::Truncated => 2,
        Error::Invalid => 3,
        Error::Unsupported => 4,
        Error::Profile => 5,
        Error::Operand => 6,
        Error::Range => 7,
        Error::Capacity(n) => 0x8_0000 | n as u64,
        Error::Scratch(n) => 0x9_0000 | n as u64,
        Error::Context => 10,
        Error::Unbound => 11,
        Error::Overlap => 12,
        Error::Alignment => 13,
        Error::Overflow => 14,
    }
}

#[derive(Default)]
struct Tally {
    ok: u64,
    errors: [u64; 16],
    /// Compare packed records too.
    inst: bool,
    packed: u64,
    differ: u64,
}

/// `encode_inst` against the encoding of the expanded record.
fn packed(t: &mut Tally, i: &Instruction<'_>, ip: u64, cap: usize) {
    let Ok(inst) = x86::Inst::from_instruction(i) else {
        return;
    };
    let (mut a, mut b) = ([0xccu8; 16], [0xccu8; 16]);
    let x = x86::encode_inst(&inst, i.profile, ip, &mut a[..cap]);
    let y = x86::encode(&inst.to_instruction(i.profile, &[]), ip, &mut b[..cap]);
    t.packed += 1;
    if x != y || a != b {
        t.differ += 1;
        if t.differ <= 5 {
            eprintln!("packed difference: {inst:?} at {ip:#x} cap {cap}: {x:?} {y:?}");
        }
    }
}

/// Encode one variant into a canary-filled buffer and hash the result and buffer.
fn run(h: &mut Fnv, t: &mut Tally, i: &Instruction<'_>, ip: u64, cap: usize) {
    if t.inst {
        packed(t, i, ip, cap);
    }
    let mut buf = [0xccu8; 16];
    let r = x86::encode(i, ip, &mut buf[..cap]);
    match r {
        Ok(n) => {
            t.ok += 1;
            h.u64(n as u64);
        }
        Err(e) => {
            let kind = error_code(e);
            t.errors[if kind > 0xffff { (kind >> 16) as usize } else { kind as usize }] += 1;
            h.u64(1 << 40 | error_code(e));
        }
    }
    h.bytes(&buf);
}

fn operand_variants<'a>(op: Operand<'a>) -> Vec<Operand<'a>> {
    let mut v = vec![Operand::None, Operand::Reg(1), Operand::Imm(0), Operand::Signed(-1), Operand::Target(0x1000)];
    match op {
        Operand::Reg(r) => {
            v.extend([Operand::Reg(r.wrapping_add(1)), Operand::Reg(r.wrapping_sub(1)), Operand::Reg(r ^ 0x20), Operand::Reg(r ^ 0x40), Operand::Reg(r.wrapping_add(8))]);
            v.push(Operand::Mem(Memory { base: r, index: 0, scale: 1, displacement: 0, width: 64, target: None }));
        }
        Operand::Imm(x) => v.extend([Operand::Imm(x.wrapping_add(1)), Operand::Imm(x.wrapping_add(0x80)), Operand::Imm(u64::MAX), Operand::Imm(0x1_0000), Operand::Signed(x as i64)]),
        Operand::Signed(x) => v.extend([Operand::Signed(x.wrapping_add(1)), Operand::Signed(x.wrapping_sub(0x80)), Operand::Signed(i64::MIN), Operand::Imm(x as u64), Operand::Signed(0x7fff_ffff)]),
        Operand::Target(t) => v.extend([Operand::Target(t.wrapping_add(0x7f)), Operand::Target(t.wrapping_add(0x8000_0000)), Operand::Target(t.wrapping_sub(0x81)), Operand::Imm(t), Operand::Target(t & 0xffff)]),
        Operand::Mem(m) => {
            let mut push = |f: &dyn Fn(&mut Memory)| {
                let mut c = m;
                f(&mut c);
                v.push(Operand::Mem(c));
            };
            push(&|c| c.width = c.width.wrapping_mul(2));
            push(&|c| c.width /= 2);
            push(&|c| c.width = 0);
            push(&|c| c.displacement = 0);
            push(&|c| c.displacement = c.displacement.wrapping_add(0x80));
            push(&|c| c.displacement = c.displacement.wrapping_sub(0x81));
            push(&|c| c.displacement = 0x1_0000_0000);
            push(&|c| c.displacement = -0x8000_0001);
            push(&|c| c.scale = 3);
            push(&|c| c.scale = 8);
            push(&|c| core::mem::swap(&mut c.base, &mut c.index));
            push(&|c| c.base = 0);
            push(&|c| c.index = 0);
            push(&|c| c.index = c.base);
            push(&|c| c.target = if c.target.is_some() { None } else { Some(0x1234_5678) });
            push(&|c| c.target = c.target.map(|t| t.wrapping_add(0x7fff_0000)));
            push(&|c| c.base = c.base.wrapping_add(1));
            push(&|c| c.index = c.index.wrapping_add(1));
        }
        _ => {}
    }
    v
}

const MOVED: u64 = 0x0100_0000;

/// Hash every variant of one decoded record. `full` enables the edits.
fn variants(i: &Instruction<'_>, profiles: &[Profile], full: bool, t: &mut Tally) -> u64 {
    let mut h = Fnv::new();
    let ip = i.ip;
    run(&mut h, t, i, ip, 15);
    run(&mut h, t, i, ip, 0);
    let mut fields = [0u8; 15];
    match x86::encode_fields(i, ip, &mut fields) {
        Ok((n, f)) => {
            h.u64(n as u64);
            h.bytes(format!("{f:?}").as_bytes());
        }
        Err(e) => h.u64(1 << 40 | error_code(e)),
    }
    for at in [ip.wrapping_add(MOVED), ip.wrapping_sub(MOVED / 2), 0, 0xffff_fff0, u64::MAX - 7, ip.wrapping_add(0x7fff_ff00)] {
        run(&mut h, t, i, at, 15);
    }
    for cap in 1..15 {
        run(&mut h, t, i, ip, cap);
    }
    if !full {
        return h.0;
    }
    let mut e = *i;
    e.bytes = &[];
    run(&mut h, t, &e, ip, 15);
    run(&mut h, t, &e, ip.wrapping_add(MOVED), 15);
    for name in ["", "bogus", "nop"] {
        let mut e = *i;
        e.mnemonic = name;
        run(&mut h, t, &e, ip, 15);
    }
    let mut e = *i;
    e.available = !e.available;
    run(&mut h, t, &e, ip, 15);
    let mut e = *i;
    e.flow = if e.flow == Flow::Next { Flow::Branch } else { Flow::Next };
    e.effects = Default::default();
    e.opcode_offset ^= 1;
    e.advance = e.advance.wrapping_add(3);
    e.ip = e.ip.wrapping_add(0x40);
    run(&mut h, t, &e, ip, 15);
    for b in 0..64 {
        let mut e = *i;
        e.modifiers ^= 1 << b;
        run(&mut h, t, &e, ip, 15);
        e.bytes = &[];
        run(&mut h, t, &e, ip, 15);
    }
    for b in 0..32 {
        let mut e = *i;
        e.code ^= 1 << b;
        run(&mut h, t, &e, ip, 15);
        e.mnemonic = "";
        run(&mut h, t, &e, ip, 15);
    }
    for k in 0..5 {
        for op in operand_variants(i.operands[k]) {
            let mut e = *i;
            e.operands[k] = op;
            run(&mut h, t, &e, ip, 15);
        }
    }
    for p in profiles {
        let mut e = *i;
        e.profile = *p;
        run(&mut h, t, &e, ip, 15);
    }
    let base = i.profile;
    for edit in [
        base.with_options(base.options ^ x86::STRICT_ENCODING),
        base.with_options(0),
        base.with_options(base.options ^ x86::APX),
        base.with_extensions(0),
        base.with_extensions_hi(base.extensions_hi ^ x86::KNC),
        base.with_extensions_hi(base.extensions_hi ^ x86::MPX),
        base.with_extensions_hi(base.extensions_hi ^ x86::HISTORICAL),
        base.with_extensions_hi(base.extensions_hi ^ x86::NO_PAUSE),
        base.with_extensions_hi(0),
        base.with_extensions_2(base.extensions_2 ^ x86::EARLY_16),
        Profile { mode: 48, ..base },
        Profile { target: Target::Arm, ..base },
    ] {
        let mut e = *i;
        e.profile = edit;
        run(&mut h, t, &e, ip, 15);
    }
    h.0
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

struct Section {
    name: String,
    lines: String,
    tally: Tally,
    decoded: u64,
    rejected: u64,
    digest: u64,
}

fn section(name: String, inputs: &[(u64, Vec<u8>)], p: Profile, profiles: &[Profile], full: bool, stream: bool) -> Section {
    let mut s = Section { name, lines: String::new(), tally: Tally::default(), decoded: 0, rejected: 0, digest: 0 };
    s.tally.inst = std::env::var_os("VARCHA_ENCODE_INST").is_some();
    let mut all = Fnv::new();
    for (index, (ip, bytes)) in inputs.iter().enumerate() {
        let mut at = 0;
        let mut ip = *ip;
        let mut n = 0;
        while at < bytes.len() {
            let r = x86::decode(p, &bytes[at..], ip, State::default(), true);
            let Ok((i, _)) = r else {
                s.rejected += 1;
                all.u64(index as u64);
                break;
            };
            s.decoded += 1;
            let d = variants(&i, profiles, full, &mut s.tally);
            all.u64(d);
            writeln!(s.lines, "{} {index} {n} {d:016x}", s.name).unwrap();
            at += i.bytes.len();
            ip = p.next_ip(ip, i.advance);
            n += 1;
            if !stream {
                break;
            }
        }
    }
    s.digest = all.0;
    s
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = std::path::Path::new(&args[1]);
    let xed = std::fs::read_to_string(&args[2]).unwrap();
    let mut out = std::fs::File::create(&args[3]).unwrap();
    let x86p = |n: &str| named_profile(Target::X86, n).unwrap();
    let strict = |p: Profile| p.with_options(p.options | x86::STRICT_ENCODING);
    let mut named: Vec<(String, Profile, bool)> = ["x86-16", "x86-32", "x86-64"].iter().map(|n| (n.to_string(), x86p(n), true)).collect();
    named.push(("x86-knc".into(), x86p("x86-knc"), true));
    named.push(("x86-16-early".into(), x86p("x86-16-early"), false));
    for n in ["x86-16", "x86-32", "x86-64"] {
        named.push((format!("{n}-strict"), strict(x86p(n)), false));
    }
    let p32 = x86p("x86-32");
    named.push(("x86-32-mpx-historical-cyrix".into(), p32.with_extensions_hi(p32.extensions_hi | x86::MPX | x86::HISTORICAL | x86::CYRIX | x86::CYRIX_DMI | x86::CYRIX_SMINT_0F7E), false));
    let p64 = x86p("x86-64");
    named.push(("x86-64-mpx-nopause-old".into(), p64.with_extensions_hi(p64.extensions_hi | x86::MPX | x86::NO_PAUSE | x86::FORCE_RESERVED_NOP | x86::NO_WBNOINVD), false));
    for (k, cpu) in x86::PROCESSORS.iter().enumerate() {
        for mode in [32, 64] {
            if mode == 64 || k % 3 == 0 {
                if let Ok(p) = cpu.profile(mode) {
                    named.push((format!("{}-{mode}", cpu.name), p, false));
                }
            }
        }
    }
    let switch: Vec<Profile> = named.iter().take(5).map(|n| n.1).collect();
    let xed_inputs: Vec<(u64, Vec<u8>)> = xed.lines().skip(1).map(|l| (0x1000u64, hex(l.split('\t').next().unwrap()))).collect();
    let mut jobs: Vec<(String, Vec<(u64, Vec<u8>)>, Profile, bool, bool)> = Vec::new();
    for name in ["mixed", "backend", "cpp", "holdout"] {
        let bytes = std::fs::read(dir.join(format!("{name}.bin"))).unwrap();
        jobs.push((format!("stream-{name}"), vec![(0x1_4000_1000, bytes)], x86::DEFAULT, true, true));
    }
    for (name, p, full) in &named {
        jobs.push((format!("xed-{name}"), xed_inputs.clone(), *p, *full, false));
    }
    let sections: Vec<Section> = std::thread::scope(|scope| {
        let handles: Vec<_> = jobs
            .iter()
            .map(|(name, inputs, p, full, stream)| {
                let switch = &switch;
                scope.spawn(move || section(name.clone(), inputs, *p, switch, *full, *stream))
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut total = Fnv::new();
    for s in &sections {
        out.write_all(s.lines.as_bytes()).unwrap();
        total.u64(s.digest);
        const KINDS: [&str; 16] = ["?", "need", "truncated", "invalid", "unsupported", "profile", "operand", "range", "capacity", "scratch", "context", "unbound", "overlap", "alignment", "overflow", "?"];
        let errors: Vec<String> = s.tally.errors.iter().enumerate().filter(|(_, n)| **n != 0).map(|(k, n)| format!("{}={n}", KINDS[k])).collect();
        let packed = if s.tally.inst { format!(" packed={} differ={}", s.tally.packed, s.tally.differ) } else { String::new() };
        println!("{} decoded={} rejected={} ok={} {} digest={:016x}{packed}", s.name, s.decoded, s.rejected, s.tally.ok, errors.join(" "), s.digest);
    }
    println!("total {:016x}", total.0);
}
