#![cfg(all(feature = "wip-mips", feature = "relocate"))]
use varcha::*;

#[test]
fn data_addresses_are_not_rebound_internally() {
    // All six forms point at the first instruction. Moving by 64 KiB
    // remains representable even by AUIPC and ALUIPC.
    let p = mips::MIPS64.with_options(mips::MICROMIPS | mips::R6 | mips::BIG_ENDIAN);
    let mut bytes = [0; 24];
    for (n, kind) in [0, 8, 16, 24, 30, 31].into_iter().enumerate() {
        bytes[n * 4..n * 4 + 4].copy_from_slice(
            &((0x78e00000u32 | kind << 16) | [0, 0x7ffff, 0x7fffe, 0x3ffff, 0, 0][n]).to_be_bytes(),
        );
    }
    let mut slots = [Statement::Data(&[]); 6];
    let mut map = [Mapping::default(); 6];
    let mut out = [0; 24];
    let source = CodeBlock {
        profile: p,
        bytes: &bytes,
        ip: 0x10000,
        base: 0x20000,
    };
    let moved = relocate(source, &mut slots, &mut map, &mut out).unwrap();
    assert_eq!(moved.bytes, 24);
    for n in 0..6 {
        let ip = n as u64 * 4;
        let old = step(p, &bytes[n * 4..], ip + 0x10000, State::default(), true)
            .unwrap()
            .0;
        let new = step(p, &out[n * 4..], ip + 0x20000, State::default(), true)
            .unwrap()
            .0;
        assert_eq!(old.operands(), new.operands(), "{}", old.mnemonic);
        assert_ne!(old.bytes, new.bytes);
    }
}

#[test]
fn coprocessor_slot_group_and_width_changes() {
    let profile = mips::MIPS32.with_options(mips::MICROMIPS | mips::COP2 | mips::BIG_ENDIAN);
    let data = [0x42, 0x88, 0, 1, 0x0c, 0, 0x0c, 0];
    let source = CodeBlock {
        profile,
        bytes: &data,
        ip: 0x1000,
        base: 0x1200,
    };
    let mut slots = [Statement::Data(&[]); 3];
    let mut map = [Mapping::default(); 3];
    let mut out = [0; 8];
    assert_eq!(
        relocate(source, &mut slots, &mut map, &mut out)
            .unwrap()
            .bytes,
        8
    );
    assert_eq!(out, data);
    assert_eq!(map[0].group_len, 2);
    let blocked = CodeBlock {
        bytes: &[0x42, 0x88, 0, 2, 0x22, 0x46, 0x5f, 0xf4],
        ..source
    };
    assert_eq!(
        relocate(blocked, &mut slots, &mut map, &mut out)
            .unwrap_err()
            .reason,
        Error::Context
    );
    assert_eq!(out, data);
}
