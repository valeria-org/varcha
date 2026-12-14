use std::{env, fs, hint::black_box, io::Write, mem::size_of, time::Instant};
use varcha_core::{Flow, Instruction, Operand, Profile, State, Summary};
use varcha_x86 as x;

#[derive(Default, Debug)]
#[repr(C)]
struct Observation {
    target: u64,
    displacement: i64,
    mnemonic: u32,
    length: u8,
    visible: u8,
    hidden: u8,
    masks: u8,
    modrm: u8,
    sib: u8,
    disp: u8,
    disp_len: u8,
    imm: u8,
    imm_len: u8,
    imm2: u8,
    imm2_len: u8,
    relative: u8,
    memory: u8,
    address_bits: u8,
    base: u8,
    index: u8,
    scale: u8,
    lock: u8,
    flow: u8,
    name: [u8; 32],
    mask_id: u8,
    zeroing: u8,
    movsq: u8,
    kind: [u8; 5],
    id: [u8; 5],
    width: [u16; 5],
    value: [u64; 5],
}
unsafe extern "C" {
    fn comparison_sizes(out: *mut usize) -> i32;
    fn comparison_read(
        bits: u32,
        bytes: *const u8,
        len: usize,
        ip: u64,
        out: *mut Observation,
    ) -> i32;
    fn comparison_walk(bits: u32, bytes: *const u8, len: usize, stage: u32, out: *mut u64) -> i32;
}

fn read(bits: u32, bytes: &[u8], ip: u64) -> Observation {
    let mut z = Observation::default();
    // SAFETY: bridge.c borrows this exact slice for this call and fills one repr(C) output.
    let status = unsafe { comparison_read(bits, bytes.as_ptr(), bytes.len(), ip, &mut z) };
    assert_eq!(
        status,
        0,
        "bridge.c line {status}, {bits}-bit at {ip:#x}: {:02x?}",
        &bytes[..bytes.len().min(15)]
    );
    z
}
fn low(n: u16) -> u64 {
    assert!((1..=64).contains(&n));
    u64::MAX >> (64 - n)
}
fn address_register(id: u8, bits: u8) -> u16 {
    if id == 0 {
        0
    } else {
        x::Register::gpr(id - 1, bits.into()).unwrap().id()
    }
}
fn reg_id(kind: u8, id: u8) -> u16 {
    use x::Register as R;
    match kind {
        11 if (4..8).contains(&id) => R::high8(id - 4),
        11 => R::gpr(if id >= 8 { id - 4 } else { id }, 8),
        12..=14 => R::gpr(id, 8 << (kind - 11)),
        15 => R::st(id),
        16 => R::mm(id),
        17 => R::xmm(id),
        18 => R::ymm(id),
        19 => R::zmm(id),
        28 => R::opmask(id),
        _ => panic!("unsupported class {kind}"),
    }
    .unwrap()
    .id()
}

fn alias(v: &str, z: &str) -> bool {
    ["j", "set", "cmov"].iter().any(|prefix| {
        matches!(
            (v.strip_prefix(prefix), z.strip_prefix(prefix)),
            (Some("e"), Some("z"))
                | (Some("ne"), Some("nz"))
                | (Some("a"), Some("nbe"))
                | (Some("ae"), Some("nb"))
                | (Some("g"), Some("nle"))
                | (Some("ge"), Some("nl"))
        )
    })
}

struct Stream {
    name: String,
    bits: u32,
    data: Vec<u8>,
    count: usize,
    // Both loops use native IDs. Their reference sums are separate.
    reference: [u64; 2],
}

impl Stream {
    fn profile(&self) -> Profile {
        Profile {
            mode: self.bits,
            ..x::DEFAULT
        }
    }

    fn check(&mut self, widths: Option<Vec<u8>>, log: &mut fs::File) {
        let bits = self.bits;
        let profile = self.profile();
        let decoder = x::CompactDecoder::new(profile).unwrap();
        let data = &self.data;
        let mut stats = [0usize; 16];
        let mut pos = 0;
        let mut count = 0;
        while pos < data.len() {
            let bytes = &data[pos..];
            let ip = pos as u64;
            let z = read(bits, bytes, ip);
            let name = std::str::from_utf8(&z.name).unwrap().trim_end_matches('\0');
            let view = decoder.decode(bytes, ip, true).unwrap();
            let (i, f) = x::decode_fields(profile, bytes, ip, true).unwrap();
            macro_rules! eq {
                ($a:expr,$b:expr) => {
                    assert_eq!(
                        $a,
                        $b,
                        "{}+{pos:#x}, {:02x?} {} vs {}: {} vs {}",
                        self.name,
                        i.bytes,
                        i.mnemonic,
                        name,
                        stringify!($a),
                        stringify!($b)
                    )
                };
            }
            eq!(view.expand_fields(), (i, f));
            eq!(view.operands(), i.operands);
            eq!(view.fields(), f);
            eq!(view.expand(), i);
            eq!(view.mnemonic(), i.mnemonic);
            eq!(view.summary(pos), Summary::from_instruction(&i, pos));
            eq!(
                decoder.summary_at(bytes, ip, pos, true).unwrap(),
                view.summary(pos)
            );
            eq!(i.available, true);
            eq!(
                x::decode(profile, bytes, ip, State::default(), true),
                Ok((i, State::default()))
            );
            eq!(i.bytes.len(), z.length as usize);
            if let Some(ref w) = widths {
                eq!(w[count], z.length);
            }
            if i.mnemonic != name {
                eq!(alias(i.mnemonic, name), true);
                stats[0] += 1;
            }
            eq!(f.modrm.unwrap_or(0), z.modrm);
            eq!(f.sib.unwrap_or(0), z.sib);
            let fields = [f.displacement, f.immediate, f.immediate2]
                .map(|s| s.map_or((0, 0), |s| (s.offset, s.len)));
            eq!(
                fields,
                [
                    (z.disp, z.disp_len),
                    (z.imm, z.imm_len),
                    (z.imm2, z.imm2_len)
                ]
            );
            eq!(i.modifiers & x::LOCK != 0, z.lock != 0);
            let flow = match i.flow {
                Flow::Conditional => 1,
                Flow::Branch | Flow::Indirect => 2,
                Flow::Call => 3,
                Flow::Return => 4,
                _ => 0,
            };
            eq!(flow, z.flow);
            stats[1] += usize::from(flow != 0);
            stats[2] += z.hidden as usize;
            stats[3] += z.masks as usize;
            stats[4] += z.lock as usize;
            eq!((i.modifiers & x::MASK) >> 16, u64::from(z.mask_id));
            eq!(i.modifiers & x::ZEROING != 0, z.zeroing != 0);
            let mut relative = 0;
            let mut memory = 0;
            let mut visible = usize::from(z.visible - z.masks);
            let mut operands = i.operands();
            // The encodings agree. Reconcile the engines' operand presentation.
            if name == "nop" && z.modrm != 0 {
                eq!(visible, 2);
                eq!(z.id[1], 0);
                eq!(z.width[0], z.width[1]);
                eq!(
                    reg_id(z.kind[1], z.id[1]),
                    x::Register::gpr(0, z.width[1]).unwrap().id()
                );
                eq!((i.bytes[z.modrm as usize] >> 3) & 7, 0);
                visible = 1;
                stats[5] += 1;
            }
            if name == "fxch" {
                eq!(operands[0], x::Register::ST0.operand());
                operands = &operands[1..];
                stats[6] += 1;
            }
            if z.movsq != 0 {
                // bridge.c verifies the matching pair of hidden memory operands.
                eq!(operands.len(), 2);
                for (op, base) in operands.iter().zip([x::Register::RDI, x::Register::RSI]) {
                    let Operand::Mem(m) = op else {
                        panic!("expected string address")
                    };
                    eq!(
                        (m.base, m.width, m.index, m.displacement, m.target),
                        (base.id(), 64, 0, 0, None)
                    );
                }
                operands = &[];
                stats[7] += 1;
            }
            eq!(operands.len(), visible);
            for (k, op) in operands.iter().enumerate() {
                match *op {
                    Operand::Target(t) => {
                        relative = 1;
                        eq!(t, z.target & low(if bits == 64 { 64 } else { 32 }));
                        eq!(z.kind[k], 2);
                        stats[8] += 1;
                    }
                    Operand::Mem(m) => {
                        memory += 1;
                        eq!(z.kind[k], 3);
                        eq!(x::address_bits(i.profile, i.modifiers), z.address_bits);
                        if name == "lea" {
                            eq!(m.width, z.width[0]);
                            eq!(z.width[k], u16::from(z.address_bits));
                            stats[9] += usize::from(m.width != z.width[k]);
                        } else {
                            eq!(m.width, z.width[k]);
                        }
                        if let Some(t) = m.target {
                            relative = 2;
                            eq!(t, z.target);
                            stats[10] += 1;
                        }
                        eq!(m.base, address_register(z.base, z.address_bits));
                        eq!(m.index, address_register(z.index, z.address_bits));
                        if z.index != 0 {
                            eq!(m.scale, z.scale);
                        }
                        let mask = low(z.address_bits.into());
                        eq!(m.displacement as u64 & mask, z.displacement as u64 & mask);
                        stats[11] += 1;
                    }
                    Operand::Reg(id) => {
                        eq!(id, reg_id(z.kind[k], z.id[k]));
                        stats[12] += 1;
                    }
                    Operand::Imm(_) | Operand::Signed(_) => {
                        eq!(z.kind[k], 1);
                        let imm = match *op {
                            Operand::Imm(n) => n,
                            Operand::Signed(n) => n as u64,
                            _ => unreachable!(),
                        };
                        let mask = low(z.width[k]);
                        eq!(imm & mask, z.value[k] & mask);
                        stats[13] += 1;
                    }
                    _ => panic!("unknown {op:?}"),
                }
            }
            eq!(memory, z.memory);
            eq!(relative, z.relative);
            stats[14] += usize::from(z.sib != 0);
            stats[15] += usize::from(z.modrm != 0);
            count += 1;
            pos += i.bytes.len();
            self.reference[0] = self.reference[0].wrapping_add(pos as u64 ^ u64::from(i.code));
            self.reference[1] = self.reference[1].wrapping_add(pos as u64 ^ u64::from(z.mnemonic));
        }
        assert_eq!(count, self.count);
        assert_eq!(pos, data.len());
        if let Some(w) = widths {
            assert_eq!(w.len(), count);
        }
        write!(log, "{},{bits},{pos},{count}", self.name).unwrap();
        for n in stats {
            write!(log, ",{n}").unwrap();
        }
        writeln!(log, ",{},{}", self.reference[0], self.reference[1]).unwrap();
    }
}

// The outer clock includes a native call and decoder initialization per stream.
// Both engines see the same suffix and advance by their own decoded lengths.
#[inline(never)]
fn varcha<const STAGE: usize>(profile: Profile, data: &[u8]) -> [u64; 2] {
    let decoder = if STAGE == 3 {
        None
    } else {
        Some(x::CompactDecoder::new(profile).unwrap())
    };
    let mut pos = 0;
    let mut count = 0;
    let mut sum = 0u64;
    let mut state = State::default();
    while pos < data.len() {
        let bytes = &data[pos..];
        let ip = pos as u64;
        let (len, id) = match STAGE {
            0 => {
                let s = decoder
                    .as_ref()
                    .unwrap()
                    .summary_at(bytes, ip, pos, true)
                    .unwrap();
                black_box(&s);
                (s.len, s.code)
            }
            1 | 2 => {
                let v = decoder.as_ref().unwrap().decode(bytes, ip, true).unwrap();
                if STAGE == 2 {
                    let operands = v.operands();
                    black_box(&operands);
                }
                black_box(&v);
                (v.len(), v.code())
            }
            3 => {
                let (i, next) = x::decode(profile, bytes, ip, state, true).unwrap();
                state = next;
                black_box(&i);
                (i.bytes.len(), i.code)
            }
            _ => unreachable!(),
        };
        assert_ne!(len, 0);
        pos += len;
        count += 1;
        sum = sum.wrapping_add(pos as u64 ^ u64::from(id));
    }
    assert_eq!(pos, data.len());
    [count, sum]
}

const NAMES: [&str; 8] = [
    "summary", "minimal", "compact", "context", "operands", "visible", "expanded", "full",
];

impl Stream {
    fn pass(&self, stage: usize) {
        let data = black_box(self.data.as_slice());
        let index = stage / 2;
        let engine = stage % 2;
        let got = if engine == 0 {
            match index {
                0 => varcha::<0>(self.profile(), data),
                1 => varcha::<1>(self.profile(), data),
                2 => varcha::<2>(self.profile(), data),
                3 => varcha::<3>(self.profile(), data),
                _ => unreachable!(),
            }
        } else {
            let mut out = [0u64; 2];
            // SAFETY: bridge.c reads this exact slice for this call and fills two u64 elements.
            let status = unsafe {
                comparison_walk(
                    self.bits,
                    data.as_ptr(),
                    data.len(),
                    index as u32,
                    out.as_mut_ptr(),
                )
            };
            assert_eq!(status, 0, "bridge.c line {status}");
            out
        };
        assert_eq!(
            got,
            [self.count as u64, self.reference[engine]],
            "{} {}",
            self.name,
            NAMES[stage]
        );
    }
}

fn main() {
    let mut args = env::args_os().skip(1);
    let rounds: usize = args.next().unwrap().to_str().unwrap().parse().unwrap();
    let minimum: usize = args.next().unwrap().to_str().unwrap().parse().unwrap();
    assert!(minimum > 0);
    let mut sizes = [0usize; 7];
    // SAFETY: bridge.c writes exactly seven size_t elements.
    assert_eq!(unsafe { comparison_sizes(sizes.as_mut_ptr()) }, 0);
    assert_eq!(size_of::<Observation>(), sizes[0]);
    let [_, decoder, instr, ctx, operand, visible, full] = sizes;
    let layouts = [
        (
            "summary",
            size_of::<x::CompactDecoder>(),
            size_of::<Summary>(),
            0,
        ),
        ("minimal", decoder, instr, 0),
        (
            "compact",
            size_of::<x::CompactDecoder>(),
            size_of::<x::CompactInstruction>(),
            0,
        ),
        ("context", decoder, instr, ctx),
        (
            "operands",
            size_of::<x::CompactDecoder>(),
            size_of::<x::CompactInstruction>(),
            size_of::<[Operand; 5]>(),
        ),
        ("visible", decoder, instr, operand * visible),
        (
            "expanded",
            size_of::<Profile>(),
            size_of::<Instruction>(),
            0,
        ),
        ("full", decoder, instr, operand * full),
    ];
    let mut layout = fs::File::create("sizes.csv").unwrap();
    writeln!(layout, "stage,decoder_or_profile,record,auxiliary_output").unwrap();
    for (name, d, r, other) in layouts {
        writeln!(layout, "{name},{d},{r},{other}").unwrap();
    }
    let mut checks = fs::File::create("checks.csv").unwrap();
    writeln!(checks,"stream,bits,bytes,instructions,aliases,control_flow,hidden_operands,mask_slots,lock,nop_extra,fxch_top,movsq_pair,targets,lea_width,rip_eip,addresses,registers,immediates,sib,modrm,varcha_sum,zydis_sum").unwrap();
    let mut streams = Vec::new();
    while let Some(name) = args.next() {
        let name = name.into_string().unwrap();
        let bits = args.next().unwrap().to_str().unwrap().parse().unwrap();
        let count = args.next().unwrap().to_str().unwrap().parse().unwrap();
        let data = fs::read(args.next().unwrap()).unwrap();
        let path = args.next().unwrap();
        let widths = (path != "-").then(|| fs::read(path).unwrap());
        let mut s = Stream {
            name,
            bits,
            data,
            count,
            reference: [0; 2],
        };
        s.check(widths, &mut checks);
        for stage in 0..NAMES.len() {
            s.pass(stage);
        }
        eprintln!("{} checked {count}", s.name);
        streams.push(s);
    }
    assert!(!streams.is_empty());
    drop(checks);
    if rounds == 0 {
        return;
    }
    let mut samples =
        String::from("stream,bits,round,slot,stage,passes,instructions,checksum,ns\n");
    for round in 0..rounds {
        for j in 0..streams.len() {
            let s = &streams[(j + round) % streams.len()];
            let passes = minimum.div_ceil(s.count);
            for slot in 0..NAMES.len() {
                let stage = (slot + round) % NAMES.len();
                let start = Instant::now();
                for _ in 0..passes {
                    s.pass(stage);
                }
                let ns = start.elapsed().as_nanos();
                use std::fmt::Write as _;
                writeln!(
                    samples,
                    "{},{},{round},{slot},{},{passes},{},{},{ns}",
                    s.name,
                    s.bits,
                    NAMES[stage],
                    s.count * passes,
                    s.reference[stage % 2]
                )
                .unwrap();
            }
        }
    }
    fs::write("samples.csv", samples).unwrap();
}
