//! Record sizes and peak stack use of the public entry points (gate C7).
//!
//! Each measurement paints a stack region below the caller, runs one call,
//! and finds the deepest word the call changed. The figure is the peak minus
//! that of an empty call, so it counts the callee's frames, spills and
//! probes, not the harness. Inputs are every locked form ID (x86
//! representatives in both operand shapes for each mode and dialect, A64
//! representative words), random A64 words and the first instructions of
//! the pinned x86 streams. Reading the painted region back is the only
//! unsafe code; it reads stack memory below the current frame that the call
//! may have overwritten, which is the point of the measurement.
use std::cell::Cell;
use std::collections::BTreeMap;
use std::hint::black_box;
use std::mem::size_of;
use varcha::*;

const PATTERN: u64 = 0xa5c3_5a3c_96e1_1e69;
const PAINT: usize = 64 * 1024;
const BIG: usize = 4 * 1024 * 1024;

thread_local! {
    /// Lowest address of the region `paint` filled in this thread.
    static REGION: Cell<usize> = const { Cell::new(0) };
}

#[inline(never)]
fn paint<const N: usize>() {
    let mut b = [0u64; N];
    for x in b.iter_mut() {
        *x = black_box(PATTERN);
    }
    REGION.with(|r| r.set(b.as_ptr() as usize));
    black_box(&mut b);
}

/// Reads the painted region back from a small frame. A frame as large as
/// the region would itself overwrite it on targets whose stack probes store
/// to each page, such as x86-64 Linux, where Windows' `__chkstk` only reads.
#[inline(never)]
fn scan<const N: usize>() -> usize {
    let p = REGION.with(Cell::get) as *const u64;
    let mut k = 0;
    // SAFETY: `paint` filled these N words of this thread's stack, which
    // stays mapped, and nothing has freed them. They lie below the current
    // frame, which is small; the tool reads them only to compare against the
    // pattern written by `paint`.
    while k < N && unsafe { p.add(k).read_volatile() } == PATTERN {
        k += 1;
    }
    (N - k) * 8
}

#[inline(never)]
fn known_frame() {
    let mut b = [0u8; 10_000];
    for (k, x) in b.iter_mut().enumerate() {
        *x = black_box(k as u8);
    }
    black_box(&mut b);
}

#[inline(never)]
fn run(f: &mut dyn FnMut()) {
    f()
}

fn measure_n<const N: usize>(f: &mut dyn FnMut()) -> usize {
    paint::<N>();
    run(f);
    scan::<N>()
}

/// Peak stack per entry point, with the input that reached it.
#[derive(Default)]
struct Peaks(BTreeMap<&'static str, (usize, String, u64)>);

impl Peaks {
    fn add(
        &mut self,
        base: usize,
        name: &'static str,
        what: &dyn Fn() -> String,
        f: &mut dyn FnMut(),
    ) {
        let used = measure_n::<{ PAINT / 8 }>(f);
        assert!(used + 4096 < PAINT, "{name}: paint region too small");
        let used = used.saturating_sub(base);
        let e = self.0.entry(name).or_default();
        e.2 += 1;
        if used > e.0 {
            e.0 = used;
            e.1 = what();
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn x86_profiles() -> Vec<(u32, &'static str, Profile)> {
    let mut out = Vec::new();
    for mode in [16, 32, 64] {
        let mut base = x86::DEFAULT;
        base.mode = mode;
        let hi = |p: Profile, bits| p.with_extensions_1(p.extensions_1 | bits);
        out.push((mode, "default", base));
        out.push((mode, "mpx", hi(base, x86::MPX)));
        out.push((mode, "reserved-nop", hi(base, x86::FORCE_RESERVED_NOP)));
        out.push((
            mode,
            "historical",
            hi(base, x86::HISTORICAL | x86::OLD_FPU | x86::MOV_TR),
        ));
        out.push((
            mode,
            "amd",
            hi(
                base.with_options(base.options | x86::AMD_BRANCHES | x86::AMD_PREFETCH)
                    .with_extensions(base.extensions | x86::ALT_MOV_CR8 | x86::SHORT_UD0),
                x86::AMD_SEGMENT_LOAD,
            ),
        ));
        out.push((mode, "no-hints", hi(base, x86::NO_PAUSE | x86::NO_WBNOINVD)));
        if mode != 64 {
            out.push((
                mode,
                "cyrix",
                hi(base, x86::CYRIX | x86::CYRIX_DMI | x86::CYRIX_SMINT_0F7E),
            ));
            out.push((mode, "p5", hi(base, x86::P5_REP)));
        }
        if mode == 16 {
            out.push((
                mode,
                "early",
                base.with_extensions_2(base.extensions_2 | x86::EARLY_16),
            ));
        }
        if mode == 64 {
            out.push((mode, "knc", x86::KNIGHTS_CORNER));
        }
        // Early 486 CMPXCHG; HISTORICAL selects XBTS for the same opcodes.
        out.push((mode, "cmpxchg486a", hi(base, x86::CMPXCHG486A)));
    }
    out
}

/// Packed-record formatters, one per syntax, kept across calls as a lister
/// keeps them, so their form cache both misses and hits.
type Formatters = [(&'static str, x86::InstFormatter<'static>); 3];

fn x86_formatters() -> Formatters {
    [
        ("x86::InstFormatter::format_bytes (Intel)", Syntax::Intel),
        ("x86::InstFormatter::format_bytes (GAS)", Syntax::Gas),
        ("x86::InstFormatter::format_bytes (Fast)", Syntax::Fast),
    ]
    .map(|(name, syntax)| (name, x86::InstFormatter::with_syntax(syntax)))
}

/// Every x86 entry point on one encoded instruction.
fn x86_one(
    peaks: &mut Peaks,
    base: usize,
    formatters: &mut Formatters,
    p: Profile,
    bytes: &[u8],
    ip: u64,
) {
    let Ok((i, _)) = x86::decode(p, bytes, ip, State::default(), true) else {
        return;
    };
    let len = i.bytes.len();
    let bytes = &bytes[..len];
    let what = || format!("{}-bit {} ({})", p.mode, i.mnemonic, hex(bytes));
    peaks.add(base, "x86::decode", &what, &mut || {
        black_box(x86::decode(p, black_box(bytes), ip, State::default(), true).ok());
    });
    let d = x86::CompactDecoder::new(p).unwrap();
    peaks.add(base, "x86::CompactDecoder::decode", &what, &mut || {
        black_box(d.decode(black_box(bytes), ip, true).ok().map(|v| v.len()));
    });
    peaks.add(base, "x86::CompactDecoder::summary", &what, &mut || {
        black_box(d.summary(black_box(bytes), ip, true).ok());
    });
    let Ok(record) = d.decode_inst(bytes, ip, true) else {
        return;
    };
    peaks.add(base, "x86::CompactDecoder::decode_inst", &what, &mut || {
        black_box(d.decode_inst(black_box(bytes), ip, true).ok());
    });
    peaks.add(base, "x86::Inst::to_instruction", &what, &mut || {
        black_box(black_box(&record).to_instruction(p, bytes));
    });
    peaks.add(base, "x86::Inst::mnemonic", &what, &mut || {
        black_box(black_box(&record).mnemonic());
    });
    let mut text = [0u8; 512];
    for (name, syntax) in [
        ("format_into (Intel)", Syntax::Intel),
        ("format_into (GAS)", Syntax::Gas),
        ("format_into (Fast)", Syntax::Fast),
    ] {
        peaks.add(base, name, &what, &mut || {
            black_box(
                format_into(black_box(&i), syntax, &mut text)
                    .ok()
                    .map(str::len),
            );
        });
    }
    for (name, f) in formatters.iter_mut() {
        peaks.add(base, name, &what, &mut || {
            black_box(f.format_bytes(black_box(&record), bytes, &mut text).ok());
        });
    }
    let mut out = [0u8; 16];
    peaks.add(base, "x86::encode", &what, &mut || {
        black_box(x86::encode(black_box(&i), ip, &mut out).ok());
    });
    peaks.add(base, "x86::analyze (effects)", &what, &mut || {
        black_box(x86::analyze(black_box(&i), None));
    });
    peaks.add(base, "x86::op_info_for", &what, &mut || {
        black_box(x86::op_info_for(black_box(&i)).ok().map(|o| o.code));
    });
}

fn a64_one(peaks: &mut Peaks, base: usize, p: Profile, word: u32) {
    let bytes = word.to_le_bytes();
    let Ok((i, _)) = arm::decode(p, &bytes, 0x1000, State::default(), true) else {
        return;
    };
    let what = || format!("{} ({word:08x})", i.mnemonic);
    peaks.add(base, "arm::decode", &what, &mut || {
        black_box(arm::decode(p, black_box(&bytes), 0x1000, State::default(), true).ok());
    });
    let d = arm::CompactDecoder::new(p).unwrap();
    peaks.add(base, "arm::CompactDecoder::read", &what, &mut || {
        black_box(
            d.read(black_box(&bytes), 0x1000, State::default(), true)
                .ok()
                .map(|v| v.1),
        );
    });
    let Ok(record) = d.decode_inst(&bytes, 0x1000, true) else {
        return;
    };
    peaks.add(base, "arm::CompactDecoder::decode_inst", &what, &mut || {
        black_box(d.decode_inst(black_box(&bytes), 0x1000, true).ok());
    });
    peaks.add(base, "arm::Inst::to_instruction", &what, &mut || {
        black_box(black_box(&record).to_instruction(p, &bytes));
    });
    let mut text = [0u8; 512];
    peaks.add(base, "format_into (A64)", &what, &mut || {
        black_box(
            format_into(black_box(&i), Syntax::Default, &mut text)
                .ok()
                .map(str::len),
        );
    });
    peaks.add(base, "arm::format_inst", &what, &mut || {
        let mut sink = Buffer::new(&mut text);
        black_box(arm::format_inst(black_box(&record), p, &mut sink).ok());
        black_box(sink.finish().ok().map(str::len));
    });
    let mut out = [0u8; 16];
    peaks.add(base, "arm::encode", &what, &mut || {
        black_box(arm::encode(black_box(&i), 0x1000, &mut out).ok());
    });
    peaks.add(base, "arm::audit::audit", &what, &mut || {
        black_box(arm::audit::audit(black_box(&i)));
    });
}

fn main() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let inputs = std::env::args()
        .nth(1)
        .map_or(root.join("target/inputs"), Into::into);
    let worker = std::thread::Builder::new().stack_size(256 << 20);
    worker
        .spawn(move || report(&root, &inputs))
        .unwrap()
        .join()
        .unwrap();
}

fn report(root: &std::path::Path, inputs: &std::path::Path) {
    println!("## Record sizes\n");
    println!("| Type | Bytes |\n|---|---:|");
    for (name, size) in [
        ("x86::Inst", size_of::<x86::Inst>()),
        (
            "x86::CompactInstruction",
            size_of::<x86::CompactInstruction<'static>>(),
        ),
        ("arm::Inst", size_of::<arm::Inst>()),
        (
            "arm::CompactInstruction",
            size_of::<arm::CompactInstruction<'static>>(),
        ),
        ("mips::Inst", size_of::<mips::Inst>()),
        (
            "mips::CompactInstruction",
            size_of::<mips::CompactInstruction<'static>>(),
        ),
        ("power::Inst", size_of::<power::Inst>()),
        (
            "power::CompactInstruction",
            size_of::<power::CompactInstruction<'static>>(),
        ),
        ("cil::Inst", size_of::<cil::Inst>()),
        (
            "cil::CompactInstruction",
            size_of::<cil::CompactInstruction<'static>>(),
        ),
        ("evm::Inst", size_of::<evm::Inst>()),
        (
            "evm::CompactInstruction",
            size_of::<evm::CompactInstruction<'static>>(),
        ),
        ("lua::Inst", size_of::<lua::Inst>()),
        (
            "lua::CompactInstruction",
            size_of::<lua::CompactInstruction<'static>>(),
        ),
        ("cpython::Inst", size_of::<cpython::Inst>()),
        (
            "cpython::CompactInstruction",
            size_of::<cpython::CompactInstruction<'static>>(),
        ),
        ("wasm::Inst", size_of::<wasm::Inst>()),
        (
            "wasm::CompactInstruction",
            size_of::<wasm::CompactInstruction<'static>>(),
        ),
        ("riscv::Inst", size_of::<riscv::Inst>()),
        (
            "riscv::CompactInstruction",
            size_of::<riscv::CompactInstruction<'static>>(),
        ),
        ("NativeRecord", size_of::<NativeRecord>()),
        ("NativeView", size_of::<NativeView<'static>>()),
        ("NativeDecoder", size_of::<NativeDecoder>()),
        ("x86::CompactDecoder", size_of::<x86::CompactDecoder>()),
        ("arm::CompactDecoder", size_of::<arm::CompactDecoder>()),
        ("mips::CompactDecoder", size_of::<mips::CompactDecoder>()),
        ("power::CompactDecoder", size_of::<power::CompactDecoder>()),
        ("cil::CompactDecoder", size_of::<cil::CompactDecoder>()),
        ("evm::CompactDecoder", size_of::<evm::CompactDecoder>()),
        ("lua::CompactDecoder", size_of::<lua::CompactDecoder>()),
        (
            "cpython::CompactDecoder",
            size_of::<cpython::CompactDecoder>(),
        ),
        ("wasm::CompactDecoder", size_of::<wasm::CompactDecoder>()),
        ("riscv::CompactDecoder", size_of::<riscv::CompactDecoder>()),
        ("Summary", size_of::<Summary>()),
        ("Snapshot", size_of::<Snapshot>()),
        ("Instruction", size_of::<Instruction<'static>>()),
        ("Operand", size_of::<Operand<'static>>()),
        ("Effects", size_of::<Effects>()),
        ("Statement", size_of::<Statement<'static>>()),
        ("Mapping", size_of::<Mapping>()),
    ] {
        println!("| `{name}` | {size} |");
    }

    let base = measure_n::<{ PAINT / 8 }>(&mut || {});
    // Calibration: a call that touches a 10,000-byte local array.
    let known = measure_n::<{ PAINT / 8 }>(&mut || known_frame()) - base;
    assert!(
        (10_000..10_600).contains(&known),
        "harness measured {known} for 10,000 bytes"
    );
    let mut peaks = Peaks::default();
    let mut formatters = x86_formatters();

    // Every locked x86 form, as its register and memory representatives.
    let forms = std::fs::read_to_string(root.join("backends/x86/FORMS.psv")).unwrap();
    let profiles = x86_profiles();
    let mut buf = [0u8; 16];
    for line in forms.lines().skip(1) {
        let f: Vec<&str> = line.split('|').collect();
        let mode: u32 = f[0].parse().unwrap();
        let code = u32::from_str_radix(f[1], 16).unwrap();
        let p = profiles
            .iter()
            .find(|d| d.0 == mode && d.1 == f[2])
            .unwrap()
            .2;
        for shape in [x86::OperandShape::Register, x86::OperandShape::Memory] {
            let Ok(i) = x86::representative(p, code, shape) else {
                continue;
            };
            let Ok(n) = x86::encode(&i, i.ip, &mut buf) else {
                continue;
            };
            let mut bytes = [0u8; 16];
            bytes[..n].copy_from_slice(&buf[..n]);
            x86_one(&mut peaks, base, &mut formatters, p, &bytes[..n], i.ip);
        }
    }
    // The first 20,000 instructions of each pinned stream, in long mode.
    let mut streams = Vec::new();
    for name in ["mixed", "backend", "cpp", "holdout"] {
        let Ok(b) = std::fs::read(inputs.join(format!("{name}.bin"))) else {
            eprintln!("{name}.bin not found under {}; skipped", inputs.display());
            continue;
        };
        let mut at = 0;
        for _ in 0..20_000 {
            let Ok((i, _)) = x86::decode(x86::DEFAULT, &b[at..], at as u64, State::default(), true)
            else {
                break;
            };
            let n = i.bytes.len();
            x86_one(
                &mut peaks,
                base,
                &mut formatters,
                x86::DEFAULT,
                &b[at..at + n],
                at as u64,
            );
            at += n;
            if at >= b.len() {
                break;
            }
        }
        streams.push((name, b));
    }

    // Every locked A64 form and 200,000 random words, with all extensions.
    let full = arm::A64
        .with_options(0xffff_1fff_fcff_ffc8 | arm::APPLE_M1_SYS | arm::APPLE_AMX)
        .with_extensions(0x7fff_c03f_ffff_ffff);
    let forms = std::fs::read_to_string(root.join("backends/arm/FORMS.psv")).unwrap();
    for line in forms.lines().skip(1) {
        let word = u32::from_str_radix(line.split('|').nth(1).unwrap(), 16).unwrap();
        a64_one(&mut peaks, base, full, word);
    }
    let mut r = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..200_000 {
        r ^= r << 13;
        r ^= r >> 7;
        r ^= r << 17;
        a64_one(&mut peaks, base, full, r as u32);
    }

    println!("\n## Peak stack per call\n");
    println!(
        "Bytes below the caller's frame, beyond an empty call ({base} bytes). A known 10,000-byte frame measures {known}.\n"
    );
    println!("| Entry point | Peak bytes | Calls | Reached by |\n|---|---:|---:|---|");
    for (name, (peak, what, calls)) in &peaks.0 {
        println!("| `{name}` | {peak} | {calls} | {what} |");
    }

    // Whole-stream relocation and length scanning, once per stream.
    let d64 = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    println!("\n| Whole-stream scan and relocation | Peak bytes | Instructions |\n|---|---:|---:|");
    let big = measure_n::<{ BIG / 8 }>(&mut || {});
    for (name, b) in &streams {
        let mut lens = vec![0u8; b.len().max(1)];
        let mut pos = 0usize;
        let mut scanned = 0usize;
        let used = measure_n::<{ BIG / 8 }>(&mut || {
            pos = 0;
            scanned = d64
                .scan_lengths(black_box(b), &mut pos, true, black_box(&mut lens))
                .unwrap_or(0);
        });
        assert!(used + 65536 < BIG, "scan_lengths: paint region too small");
        println!(
            "| `x86::CompactDecoder::scan_lengths` ({name}) | {} | {scanned} |",
            used.saturating_sub(big)
        );
        // Also scan a short tail slice so the padded-block path runs.
        let tail = &b[..b.len().min(300)];
        let mut tail_lens = vec![0u8; tail.len().max(1)];
        let mut tpos = 0usize;
        let mut tscanned = 0usize;
        let used = measure_n::<{ BIG / 8 }>(&mut || {
            tpos = 0;
            tscanned = d64
                .scan_lengths(black_box(tail), &mut tpos, true, black_box(&mut tail_lens))
                .unwrap_or(0);
        });
        println!(
            "| `x86::CompactDecoder::scan_lengths` ({name} tail) | {} | {tscanned} |",
            used.saturating_sub(big)
        );
        let code = CodeBlock {
            profile: x86::DEFAULT,
            bytes: b,
            ip: 0x1_4000_1000,
            base: 0x1_4100_1000,
        };
        let mut count = 0;
        let used = measure_n::<{ BIG / 8 }>(&mut || {
            count = relocate_owned(black_box(&[code])).map_or(0, |(_, m)| m.len());
        });
        assert!(used + 65536 < BIG, "relocation: paint region too small");
        println!(
            "| `relocate_owned` ({name}) | {} | {count} |",
            used.saturating_sub(big)
        );
        let mut slots = vec![Statement::Data(&[]); count.max(1)];
        let mut map = vec![Mapping::default(); count.max(1)];
        let mut out = vec![0u8; b.len() + 64];
        let mut rcount = 0;
        let used = measure_n::<{ BIG / 8 }>(&mut || {
            rcount = relocate(
                black_box(code),
                black_box(&mut slots),
                black_box(&mut map),
                black_box(&mut out),
            )
            .map_or(0, |r| r.instructions);
        });
        assert!(used + 65536 < BIG, "relocate: paint region too small");
        println!(
            "| `relocate` ({name}) | {} | {rcount} |",
            used.saturating_sub(big)
        );
    }
}
