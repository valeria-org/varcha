//! Address calculations using fixed LLVM MC words, independently of builders.
use varcha_arm::{
    mte::{self, ResolvedAddress, resolve_address},
    *,
};
use varcha_core::{Error, Instruction, Operand::Mem, Profile, State};

const P: Profile = A64.with_options(MTE2);
fn read(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    let (i, _) = decode(p, bytes, 0, State::default(), true).unwrap();
    i
}

#[test]
fn fixed_address_modes_and_alignment() {
    // All fixed store groups require a 16-byte address, including STG
    // and ST2G even though they have no ordinary data write.
    for (prefix, granules, written_bytes, id) in [
        (0xd920_2020u32, 1, 0, 33),
        (0xd960_2020, 1, 16, 33),
        (0xd9a0_2020, 2, 0, 33),
        (0xd9e0_2020, 2, 32, 33),
        (0x6801_07e0, 1, 16, SP),
    ] {
        for mode in 1..=3 {
            let bytes = (prefix | mode << if id == SP { 23 } else { 10 }).to_le_bytes();
            let i = read(A64.with_options(MTE), &bytes);
            for base in [0u64, 0x7000, 0x0b00_0000_0000_1000, u64::MAX - 15] {
                let next = base.wrapping_add(32);
                let address = if mode == 1 { base } else { next };
                let writeback = (mode != 2).then_some((id, next));
                assert_eq!(
                    resolve_address(&i, base, None),
                    Ok(ResolvedAddress {
                        address,
                        granules,
                        written_bytes,
                        writeback
                    })
                );
                for k in 1..16 {
                    assert_eq!(resolve_address(&i, base + k, None), Err(Error::Alignment));
                }
            }
            assert_eq!(resolve_address(&i, 0, Some(4)), Err(Error::Context));
            assert_eq!(
                load::resolve_address(&i, Some(0), None),
                Err(Error::Unsupported)
            );
            let mut off = read(A64, &bytes);
            for available in [false, true] {
                off.available = available;
                assert_eq!(resolve_address(&off, 0, None), Err(Error::Profile));
            }
        }
    }
    let bytes = 0xd960_2020u32.to_le_bytes(); // ldg x0, [x1, #32]
    let i = read(P, &bytes);
    for address in 0x200..0x210 {
        assert_eq!(
            resolve_address(&i, address, None),
            Ok(ResolvedAddress {
                address: 0x220,
                granules: 1,
                written_bytes: 0,
                writeback: None,
            })
        );
    }
    assert_eq!(resolve_address(&i, u64::MAX, None).unwrap().address, 16);
}

#[test]
fn runtime_blocks_and_errors() {
    for (w, max, zero) in [
        (0xd9e0_0020u32, 6, false),
        (0xd9a0_0020, 6, false),
        (0xd920_0020, 9, true),
    ] {
        let bytes = w.to_le_bytes();
        let i = read(P, &bytes);
        let mut off = read(A64.with_options(MTE), &bytes);
        off.available = true;
        assert_eq!(resolve_address(&off, 0, Some(4)), Err(Error::Profile));
        assert_eq!(resolve_address(&i, 0, None), Err(Error::Context));
        for bs in 0..=u8::MAX {
            if !(2..=max).contains(&bs) {
                assert_eq!(resolve_address(&i, 0, Some(bs)), Err(Error::Range));
                continue;
            }
            let size = 4u64 << bs;
            for k in 0..size {
                let base = 0x0f00_0000_0000_2000 + k;
                assert_eq!(
                    resolve_address(&i, base, Some(bs)),
                    Ok(ResolvedAddress {
                        address: base - k,
                        granules: (size / 16) as u8,
                        written_bytes: if zero { size as u16 } else { 0 },
                        writeback: None,
                    })
                );
            }
        }
    }
    for op in mte::forms().filter(|op| mte::info(&op.example()).unwrap().granules() == Some(0)) {
        assert_eq!(
            resolve_address(&op.example(), 0, None),
            Err(Error::Unsupported)
        );
    }
    let bytes = 0xd503_201fu32.to_le_bytes();
    assert_eq!(
        resolve_address(&read(P, &bytes), 0, None),
        Err(Error::Unsupported)
    );
}

#[test]
fn edits_are_validated_before_address_evaluation() {
    let bytes = 0xd920_2420u32.to_le_bytes();
    let mut i = read(P, &bytes);
    let Mem(m) = &mut i.operands[1] else { panic!() };
    m.displacement = -16;
    let a = resolve_address(&i, 0, None).unwrap();
    assert_eq!(a.writeback, Some((33, u64::MAX - 15)));
    let Mem(m) = &mut i.operands[1] else { panic!() };
    m.index = 9;
    assert_eq!(resolve_address(&i, 0, None), Err(Error::Operand));
    let mut i = read(P, &bytes);
    i.modifiers = 0;
    assert_eq!(resolve_address(&i, 0, None), Err(Error::Operand));
}

#[test]
#[ignore = "Standalone check with llvm-mc, ld.lld, Python and qemu-system-aarch64"]
fn qemu_mte_addresses() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/mte_address/qemu.py");
    let result = std::process::Command::new("python")
        .args(["-I", "-B"])
        .arg(script)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let data = String::from_utf8(result.stdout).unwrap();
    let mut rows = data.lines();
    let fields = |row: &str| {
        row.split_whitespace()
            .map(|n| n.parse::<u64>().unwrap())
            .collect::<Vec<_>>()
    };
    let [gmid, dczid]: [u64; 2] = fields(rows.next().unwrap()).try_into().unwrap();
    let mut keys = std::collections::BTreeSet::new();
    let mut writes = 0;
    for row in rows {
        let [word, base, x2, sp, n, start]: [u64; 6] = fields(row).try_into().unwrap();
        let bytes = u32::try_from(word).unwrap().to_le_bytes();
        let i = read(P, &bytes);
        assert!(keys.insert(i.code));
        let bs = match i.mnemonic {
            "stgm" | "ldgm" => Some(gmid as u8),
            "stzgm" => Some(dczid as u8),
            _ => None,
        };
        let a = resolve_address(&i, base, bs).unwrap();
        // The guest uses either X2 or SP for these transfers.
        let (reg, after) = match word >> 5 & 31 {
            2 => (34, x2),
            31 => (SP, sp),
            _ => panic!(),
        };
        assert_eq!(
            a.writeback,
            (after != base).then_some((reg, after)),
            "{word:08x}"
        );
        assert_eq!(u64::from(a.written_bytes), n, "{word:08x}");
        if n > 0 {
            writes += 1;
            assert_eq!(a.address, start, "{word:08x}");
            assert_eq!(u64::from(a.granules) * 16, n);
        }
    }
    assert_eq!((keys.len(), writes), (19, 10));
}
