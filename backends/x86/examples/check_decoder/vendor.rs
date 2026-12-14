//! Compare explicit operands and implicit register families to external
//! InstructionInfo rows. Conditional register accesses contribute to a union.
use super::{Profile, Target, hex};
use varcha_x86::*;

fn gpr(name: &str) -> u8 {
    if name == "es" {
        return 0;
    }
    let suffix = name.trim_start_matches(['r', 'e']);
    let index = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]
        .iter()
        .position(|&x| x == suffix)
        .unwrap_or_else(|| panic!("unexpected GPR {name}"));
    1 << index
}

fn padlock_access(attrs: &str) -> PadLockAccess {
    let mut access = PadLockAccess {
        gpr_read: 0,
        gpr_written: 0,
        memory_read: 0,
        memory_written: 0,
    };
    for token in attrs.split_ascii_whitespace() {
        let (kind, values) = token.split_once('=').unwrap();
        if kind.ends_with('m') {
            let pointer = values
                .strip_prefix("es:")
                .unwrap()
                .split(';')
                .next()
                .unwrap();
            let mask = gpr(pointer);
            if kind.contains('r') {
                access.memory_read |= mask;
            }
            if kind.contains('w') {
                access.memory_written |= mask;
            }
        } else {
            for name in values.split(';') {
                let mask = gpr(name);
                if kind.contains('r') {
                    access.gpr_read |= mask;
                }
                if kind.contains('w') {
                    access.gpr_written |= mask;
                }
            }
        }
    }
    access
}

pub(super) fn compare(root: &std::path::Path, mode: u32) {
    let path = root
        .join("../InstructionInfo")
        .join(format!("InstructionInfoTest_{mode}.txt"));
    let p = Profile::new(Target::X86, mode)
        .with_options(ALL_FEATURES)
        .with_extensions(ALL_EXTENSIONS);
    let mut packed = 0;
    let mut implicit = 0;
    let mut new_assignments = 0;
    let mut corrected = 0;
    let mut invalid = 0;
    let input = std::fs::read_to_string(path).unwrap();
    for line in input.lines().filter(|l| !l.starts_with('#')) {
        let cols: Vec<_> = line.split(',').map(str::trim).collect();
        if cols.len() != 5 {
            continue;
        }
        let (ext, attrs) = (cols[3], cols[4]);
        if !(ext.starts_with("PADLOCK_") || matches!(ext, "D3NOW" | "D3NOWEXT" | "CYRIX_D3NOW")) {
            continue;
        }
        let raw = hex(cols[0]);
        let (i, _) = decode_fields(p, &raw, 0, true).unwrap();
        assert_eq!(i.bytes, raw);
        if attrs.contains("decopt=NoInvalidCheck") {
            assert!(!i.available);
            assert!(padlock_info(&i).unwrap().access.is_none());
            invalid += 1;
            continue;
        }
        assert!(i.available, "{line}");
        if ext.starts_with("PADLOCK_") {
            let info = padlock_info(&i).unwrap();
            if ext == "PADLOCK_UNDOC" {
                let access = info.access.unwrap();
                assert!(matches!(info.op, PadLockOp::Montmul2 | PadLockOp::Xmodexp));
                assert_eq!(
                    (
                        access.gpr_read,
                        access.gpr_written,
                        access.memory_read,
                        access.memory_written
                    ),
                    (0xcf, 0, 0x4d, 0xc0)
                );
                new_assignments += 1;
            } else {
                let reference = padlock_access(attrs);
                let mut expected = reference;
                // See VENDOR.md for each source and the deliberate
                // differences from the older instruction-info tables.
                match info.op {
                    PadLockOp::Xcryptcbc | PadLockOp::Xcryptcfb => expected.gpr_written |= 1,
                    PadLockOp::Montmul => expected.memory_written |= 0x40,
                    PadLockOp::Xstore => expected.gpr_written |= 4,
                    PadLockOp::Xrng2 => {
                        expected.gpr_read |= 1;
                        expected.gpr_written = (expected.gpr_written & !1) | 4;
                    }
                    PadLockOp::Sm4 => expected.memory_written |= 4,
                    _ => {}
                }
                assert_eq!(info.access, Some(expected), "{line}");
                corrected += usize::from(expected != reference);
                implicit += 1;
            }
        } else {
            let (reads, writes) = if cols[1] == "Femms" {
                assert_eq!(i.mnemonic, "femms");
                (0, 0)
            } else {
                let required = match ext {
                    "D3NOWEXT" => D3NOWEXT,
                    "CYRIX_D3NOW" => CYRIX_D3NOW,
                    _ => D3NOW,
                };
                assert_eq!(d3now_op(&i).unwrap().extensions(), required);
                assert!(attrs.contains("op1=r "));
                let first = attrs.split_ascii_whitespace().next().unwrap();
                (
                    match first {
                        "op0=rw" => 3,
                        "op0=w" => 2,
                        _ => panic!("{line}"),
                    },
                    1,
                )
            };
            assert_eq!(
                (i.effects.reads, i.effects.writes),
                (reads, writes),
                "{line}"
            );
            packed += 1;
        }
    }
    println!(
        "  vendor instruction-info: {packed} 3DNow!, {implicit} PadLock masks ({corrected} vendor differences), {new_assignments} newer assignments, {invalid} invalid"
    );
    assert_eq!(
        (packed, implicit, new_assignments, invalid),
        match mode {
            16 => (0, 29, 4, 1),
            32 => (4, 29, 4, 1),
            _ => (49, 29, 4, 1),
        }
    );
}
