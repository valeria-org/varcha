//! Explicit A64 register aliases, condition truth tables and independent
//! single-instruction observations. See SCALAR64.md for scope and sources.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{
    scalar64::{self, Info},
    *,
};
use varcha_core::{Flow, Instruction, Profile, State};

#[path = "scalar64/transfers.rs"]
mod transfers;

fn inspect(p: Profile, word: u32) -> Info {
    let b = word.to_le_bytes();
    let (i, _) = decode(p, &b, u64::MAX - 3, State::default(), true).unwrap();
    let result = scalar64::info(&i).unwrap_or_else(|| panic!("{word:08x} {}", i.mnemonic));
    let d = CompactDecoder::new(p).unwrap();
    let v = d.read(&b, i.ip, State::default(), true).unwrap().0;
    assert_eq!(scalar64::info(&v.expand()), Some(result));
    result
}

#[test]
fn separate_encoded_roles_and_physical_registers() {
    for (w, rs, ws, wr, xr, ww, xw) in [
        (0x0b02_0020, 6, 1, 6, 0, 1, 0), // add w0, w1, w2
        (0x8b02_0020, 6, 1, 0, 6, 0, 1),
        (0x9100_43ff, 2, 1, 0, 1 << 31, 0, 1 << 31), // add sp, sp, #16
        (0x1100_43ff, 2, 1, 1 << 31, 0, 1 << 31, 0),
        (0xb100_43ff, 2, 1, 0, 1 << 31, 0, 0), // cmn sp, #16
        (0x8b22_c3e0, 6, 1, 4, 1 << 31, 0, 1), // add x0, sp, w2, sxtw
        (0xeb02_003f, 6, 1, 0, 6, 0, 0),       // cmp x1, x2
        (0xaa01_03e0, 6, 1, 0, 2, 0, 1),       // mov x0, x1
        (0x2a1f_03e0, 6, 1, 0, 0, 1, 0),
        (0xf280_0020, 1, 1, 0, 1, 0, 1), // movk x0, #1
        (0x7280_0020, 1, 1, 1, 0, 1, 0),
        (0xb348_2420, 3, 1, 0, 3, 0, 1),  // bfm x0, x1, #8, #9
        (0x9b22_0c20, 14, 1, 6, 8, 0, 1), // smaddl x0, w1, w2, x3
        (0x9b02_7c20, 14, 1, 0, 6, 0, 1), // mul x0, x1, x2
    ] {
        let q = inspect(A64, w);
        assert_eq!((q.effects.reads, q.effects.writes), (rs, ws), "{w:08x}");
        assert_eq!(
            (q.w_read, q.x_read, q.w_written, q.x_written),
            (wr, xr, ww, xw),
            "{w:08x}"
        );
        assert_eq!((q.gpr_read(), q.gpr_written()), (wr | xr, ww | xw));
        assert_eq!(q.implicit_x_written(), 0);
    }
}

#[test]
fn crc_accumulator_and_data_widths() {
    for castagnoli in [0, 0x1000] {
        for size in 0..4 {
            let code = 0x1ac0_4000 | castagnoli | size << 10 | u32::from(size == 3) << 31;
            for (d, n, m) in [
                (0, 1, 2),
                (30, 30, 30),
                (31, 31, 31),
                (0, 31, 30),
                (3, 1, 31),
            ] {
                let w = code | d | n << 5 | m << 16;
                let q = inspect(A64, w);
                assert_eq!(q, inspect(A64.with_options(CRC32), w));
                let mask = |r: u32| (1u32 << r) & 0x7fff_ffff;
                assert_eq!(q.gpr_read(), mask(n) | mask(m));
                assert_eq!(q.x_read, if size == 3 { mask(m) } else { 0 });
                assert_eq!(q.w_read, mask(n) | if size != 3 { mask(m) } else { 0 });
                assert_eq!((q.w_written, q.x_written), (mask(d), 0));
                assert_eq!((q.effects.reads, q.effects.writes), (6, 1));
            }
        }
    }
}

#[test]
fn system_selectors_do_not_alias_gprs() {
    for (w, xr, xw) in [
        (0xd53b_4207, 0, 128),     // MRS X7, NZCV
        (0xd51b_4207, 128, 0),     // MSR NZCV, X7
        (0xd53f_ffff, 0, 0),       // MRS XZR, S3_7_C15_C15_7
        (0xd503_101e, 1 << 30, 0), // WFET X30
        (0xd503_103f, 0, 0),       // WFIT XZR
        (0xd508_7804, 16, 0),      // SYS ... X4
        (0xd528_7804, 0, 16),      // SYSL X4 ...
        (0xd570_0002, 0, 12),      // MRRS X2, X3, ...
        (0xd550_001e, 1 << 30, 0), // MSRR ..., X30, XZR
        (0xd548_001e, 1 << 30, 0), // SYSP ..., X30, XZR
        (0xd548_001f, 0, 0),       // SYSP without register arguments
        (0xd580_00c5, 64, 32),     // TCHANGEF register
        (0xd594_00c5, 0, 32),      // TCHANGEB immediate
    ] {
        let q = inspect(A64, w);
        assert_eq!(
            (q.w_read, q.x_read, q.w_written, q.x_written),
            (0, xr, 0, xw),
            "{w:08x}"
        );
        assert!(!q.pc_read() && q.link.is_none() && q.condition_passed.is_none());
    }
    let read = inspect(A64, 0xd53b_4207).effects;
    let write = inspect(A64, 0xd51b_4207).effects;
    assert_eq!((read.reads, read.writes, read.read), (2, 1, 15));
    assert_eq!((write.reads, write.writes, write.written), (2, 1, 15));
    let rnd = inspect(A64, 0xd53b_241f);
    assert_eq!(
        (rnd.gpr_written(), rnd.effects.written, rnd.effects.cleared),
        (0, 4, 11)
    );
}

#[test]
fn direct_indirect_and_link() {
    for (w, flow, read, rel, link) in [
        (0x1400_0004, Flow::Branch, 0, true, false),
        (0x9400_0004, Flow::Call, 0, true, true),
        (0xd61f_0080, Flow::Indirect, 1 << 4, false, false),
        (0xd63f_03c0, Flow::Call, 1 << 30, false, true),
        (0xd65f_03c0, Flow::Return, 1 << 30, false, false),
        (0xd65f_0080, Flow::Return, 1 << 4, false, false),
        (0x3400_0081, Flow::Conditional, 2, true, false),
        (0xb500_0081, Flow::Conditional, 2, true, false),
        (0x3618_0081, Flow::Conditional, 2, true, false),
        (0xb7e8_0081, Flow::Conditional, 2, true, false),
        (0x7402_0081, Flow::Conditional, 6, true, false),
        (0xf500_8081, Flow::Conditional, 2, true, false),
        (0x1000_0080, Flow::Next, 0, true, false),
        (0x9000_0000, Flow::Next, 0, true, false),
    ] {
        let q = inspect(A64.with_options(CMPBR), w);
        assert_eq!(q.flow, flow);
        assert_eq!(q.gpr_read(), read);
        assert_eq!(q.link, link.then_some(0));
        assert_eq!(q.implicit_x_written(), u32::from(link) << 30);
        assert_eq!(q.pc_relative, rel);
        assert_eq!(q.pc_read(), link || rel);
        assert_eq!(q.effects.read, 0);
    }
}

#[test]
fn carry_logical_and_flag_manipulation() {
    let p = A64.with_options(FLAGM2);
    for (w, r, t, c) in [
        (0x9a02_0020, CF, 0, 0),
        (0x7a02_0020, CF, NZCV, 0),
        (0xba02_0020, CF, NZCV, 0),
        (0xda02_0020, CF, 0, 0),
        (0xab02_0020, 0, NZCV, 0),
        (0xeb02_003f, 0, NZCV, 0),
        (0xea02_003f, 0, NF | ZF, CF | VF),
        (0xea22_0020, 0, NF | ZF, CF | VF),
        (0xf240_1c20, 0, NF | ZF, CF | VF),
        (0xd500_401f, CF, CF, 0),
        (0xd500_403f, CF | ZF, NZCV, 0),
        (0xd500_405f, CF | ZF | VF, CF | ZF, NF | VF),
        (0x3a00_080d, 0, NF | ZF | VF, 0),
        (0x3a00_480d, 0, NF | ZF | VF, 0),
    ] {
        let f = inspect(p, w).effects;
        assert_eq!((f.read, f.written, f.cleared), (r, t, c), "{w:08x}");
        assert_eq!((f.set, f.undefined), (0, 0));
    }
    for mask in 0..=15 {
        let q = inspect(p, 0xba00_0420 | mask);
        assert_eq!((q.effects.written, q.x_read, q.w_read), (mask, 2, 0));
    }
}

// Bit n gives the truth value at incoming NZCV=n. Compute the required
// input flags by comparing neighboring states on this truth table.
const TRUTH: [u16; 16] = [
    0xf0f0, 0x0f0f, 0xcccc, 0x3333, 0xff00, 0x00ff, 0xaaaa, 0x5555, 0x0c0c, 0xf3f3, 0xaa55, 0x55aa,
    0x0a05, 0xf5fa, 0xffff, 0xffff,
];
#[test]
fn conditional_paths() {
    assert_eq!(scalar64::condition_holds(16, 0), None);
    assert_eq!(scalar64::condition_holds(14, 16), None);
    let p = A64.with_options(HBC);
    for (cc, truth) in TRUTH.into_iter().enumerate() {
        let cc = cc as u32;
        let mut reads = 0;
        for bit in [1, 2, 4, 8] {
            if (0..16).any(|n| ((truth >> n) ^ (truth >> (n ^ bit))) & 1 != 0) {
                reads |= bit;
            }
        }
        let condition = cc << 12;
        for w in [
            0x5400_0080 | cc,
            0x5400_0090 | cc,
            0x9a82_0020 | condition,
            0x1a82_0420 | condition,
            0xda82_0020 | condition,
            0x5a82_0420 | condition,
            0xfa42_0025 | condition,
            0x3a41_082a | condition,
        ] {
            let b = w.to_le_bytes();
            let (i, _) = decode(p, &b, 0, State::default(), true).unwrap();
            let all = scalar64::info(&i).unwrap();
            assert_eq!(all.effects.read, reads);
            assert_eq!(all.condition_passed, (cc >= 14).then_some(true));
            assert_eq!(scalar64::info_with_nzcv(&i, 16), None);
            for flags in 0..16 {
                let yes = truth & (1 << flags) != 0;
                let q = scalar64::info_with_nzcv(&i, flags).unwrap();
                assert_eq!(q.condition_passed, Some(yes));
                assert_eq!(q.effects.read, reads);
                if w >> 24 == 0x54 {
                    assert_eq!(q.flow, if yes { Flow::Branch } else { Flow::Next });
                    assert_eq!(q.pc_read(), yes);
                } else if matches!(i.mnemonic, "ccmp" | "ccmn") {
                    let flags = w & 15;
                    assert_eq!(q.gpr_read(), if yes { all.gpr_read() } else { 0 });
                    assert_eq!(q.effects.written, if yes { NZCV } else { 0 });
                    assert_eq!(q.effects.set, if yes { 0 } else { flags });
                    assert_eq!(q.effects.cleared, if yes { 0 } else { NZCV ^ flags });
                } else {
                    assert_eq!(q.gpr_read(), if yes { 2 } else { 4 });
                    assert_eq!(q.gpr_written(), 1);
                }
            }
        }
    }
}

#[test]
fn catalog_acceptance() {
    // Internal completeness smoke test. form.code() is an instance with
    // all variable fields zero, including any condition (EQ).
    for word in integer::forms()
        .map(|form| form.code())
        .chain(branch64::forms().map(|form| form.code()))
    {
        let q = inspect(A64, word);
        assert_eq!(q.effects.undefined, 0, "{word:08x}");
    }
}

#[test]
fn scope() {
    for (p, w) in [
        #[cfg(feature = "wip-arm32")]
        (A32, 0xeaff_fffeu32),
        (A64, 0xd503_201fu32), // NOP
        (A64, 0xd503_20df),    // DGH
        (A64, 0x3dc0_0020),    // LDR Q0, [X1] uses the vector bank
        (A64, 0x1e22_2820),
    ] {
        let b = w.to_le_bytes();
        let (i, _) = decode(p, &b, 0, State::default(), true).unwrap();
        assert_eq!(scalar64::info(&i), None);
    }
    let chkfeat = 0xd503_251fu32.to_le_bytes();
    let (i, _) = decode(A64, &chkfeat, 0, State::default(), true).unwrap();
    let info = scalar64::info(&i).unwrap();
    assert_eq!(
        (info.w_read, info.x_read, info.w_written, info.x_written),
        (0, 1 << 16, 0, 1 << 16)
    );
    #[cfg(feature = "asm")]
    {
        let i = branch(A64, 0x2000, 0x2010, true).unwrap();
        assert_eq!(scalar64::info(&i).unwrap().link, Some(0x2004));
    }
}

fn hex(s: &str) -> u32 {
    u32::from_str_radix(s, 16).unwrap()
}
fn observe(i: &Instruction<'_>, fields: &[&str]) {
    let q = scalar64::info(i).unwrap();
    let name = fields[26];
    let f = q.effects;
    assert_eq!(q.gpr_read(), hex(fields[2]), "{name} reads");
    assert_eq!(q.gpr_written(), hex(fields[3]), "{name} writes");
    assert_eq!(
        f.written | f.set | f.cleared,
        hex(fields[4]),
        "{name} changed flags"
    );
    assert_eq!(f.read, hex(fields[5]), "{name} flag reads");
    assert_eq!(f.cleared, hex(fields[6]), "{name} cleared");
    assert_eq!(f.set, hex(fields[7]), "{name} set");
    assert_eq!(q.w_written & !hex(fields[8]), 0, "{name} W writes");
    assert_eq!(
        hex(fields[9]) & !q.x_read,
        0,
        "{name} consumed high source bits"
    );
    if q.link.is_some() {
        assert_eq!(q.link, Some(i.ip + 4));
    }
    for nzcv in 0..16 {
        let path = scalar64::info_with_nzcv(i, nzcv).unwrap();
        let values: Vec<_> = fields[10 + usize::from(nzcv)].split(',').map(hex).collect();
        assert_eq!(path.gpr_read(), values[0], "{name} flags={nzcv} read");
        let flow = match path.flow {
            Flow::Next => 1,
            Flow::Conditional => 3,
            _ => 2,
        };
        assert_eq!(flow, values[1], "{name} flags={nzcv} flow");
        if path.effects.cleared | path.effects.set == 15 {
            assert_eq!(path.effects.set, values[2], "{name} flags={nzcv} literal");
        }
    }
}
#[test]
#[ignore = "uses llvm-mc 21.1.0, Python and the Unicorn 2.1.4 software emulator"]
fn observed_scalar_dependencies() {
    let out = std::process::Command::new("python")
        .args(["-I", "-B", "tests/scalar64/oracle.py"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rows = String::from_utf8(out.stdout).unwrap();
    assert_eq!(rows.lines().count(), 161);
    let decoder = CompactDecoder::new(A64).unwrap();
    for row in rows.lines() {
        let fields: Vec<_> = row.split('|').collect();
        assert_eq!(fields.len(), 27);
        let b = hex(fields[0]).to_le_bytes();
        let (i, _) = decode(A64, &b, u64::from(hex(fields[1])), State::default(), true).unwrap();
        assert!(i.available);
        let (compact, _) = decoder.read(&b, i.ip, State::default(), true).unwrap();
        assert_eq!(scalar64::info(&compact.expand()), scalar64::info(&i));
        observe(&i, &fields);
    }
}
