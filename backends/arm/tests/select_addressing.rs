//! Mnemonic selection with explicit addressing. Writeback, post-indexed
//! structures and signed or explicitly unshifted indexes are selected by
//! name only when the caller asks for them.
#![cfg(feature = "asm")]
use varcha_arm::*;
use varcha_core::{Error, Instruction, State};

// Same non-Apple extension set as the typed inventory.
const FULL: varcha_core::Profile = A64
    .with_options(0xffff_1fff_fcff_ffc8)
    .with_extensions(0x7fff_c03f_ffff_ffff);

/// The addressing a decoded transfer needs from the selector. MOPS stages
/// update their registers but are not addressing variants.
fn addressing(i: &Instruction<'_>, w: u32) -> Addressing {
    if mops::Form::of(i).is_some() {
        Addressing::Plain
    } else if i.modifiers & POST_INDEX != 0 {
        Addressing::PostIndex
    } else if i.modifiers & WRITEBACK != 0 {
        Addressing::PreIndex
    } else if w & 0x3b20_0c00 == 0x3820_0800 && i.code != load::Op::RPRFM.code() {
        let extend = match w >> 13 & 7 {
            2 => load::Extend::Uxtw,
            3 => load::Extend::Lsl,
            6 => load::Extend::Sxtw,
            _ => load::Extend::Sxtx,
        };
        Addressing::Index(extend, w >> 12 & 1 != 0)
    } else {
        Addressing::Plain
    }
}

// Words and spellings from LLVM MC 21.1.0 with -mattr=+all.
const CASES: [(u32, &str); 22] = [
    (0xf841_0c20, "ldr x0, [x1, #16]!"),
    (0xf841_0420, "ldr x0, [x1], #16"),
    (0xa9ff_07e0, "ldp x0, x1, [sp, #-16]!"),
    (0xacc1_0440, "ldp q0, q1, [x2], #32"),
    (0x3c00_1c20, "str b0, [x1, #1]!"),
    (0x4cdf_7000, "ld1 { v0.16b }, [x0], #16"),
    (0x4cc2_7000, "ld1 { v0.16b }, [x0], x2"),
    (0x4ddf_c800, "ld1r { v0.4s }, [x0], #4"),
    (0x0ddf_9000, "ld1 { v0.s }[1], [x0], #4"),
    (0x4c83_8800, "st2 { v0.4s, v1.4s }, [x0], x3"),
    (0xf820_1c20, "ldraa x0, [x1, #8]!"),
    (0xd920_1420, "stg x0, [x1], #16"),
    (0x6980_8440, "stgp x0, x1, [x2, #16]!"),
    (0xd941_0840, "ldiapp x0, x1, [x2], #16"),
    (0xd901_0840, "stilp x0, x1, [x2, #-16]!"),
    (0xd9c0_0820, "ldapr x0, [x1], #8"),
    (0xd980_0820, "stlr x0, [x1, #-8]!"),
    (0xf862_c820, "ldr x0, [x1, w2, sxtw]"),
    (0xf862_f820, "ldr x0, [x1, x2, sxtx #3]"),
    (0x3862_7820, "ldrb w0, [x1, x2, lsl #0]"),
    (0xf8a2_d820, "prfm pldl1keep, [x1, w2, sxtw #3]"),
    (0xe8c1_0440, "ldtp x0, x1, [x2], #16"),
];

#[test]
fn explicit_addressing_selects_each_form() {
    for (w, text) in CASES {
        let bytes = w.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        assert!(i.available, "{text}");
        let mode = addressing(&i, w);
        assert_ne!(mode, Addressing::Plain, "{text}");
        let expected = exact(&i).unwrap();
        let chosen = select_with(FULL, 0, i.mnemonic, i.operands(), None, mode);
        assert_eq!(chosen, Ok(expected), "{text}");
        // The plain selector never adds writeback or changes the extend.
        assert_ne!(
            select(FULL, 0, i.mnemonic, i.operands(), None),
            Ok(expected)
        );
        let mut out = [0; 4];
        assert_eq!(encode(&chosen.unwrap(), 0, &mut out), Ok(4));
        assert_eq!(u32::from_le_bytes(out), w, "{text}");
    }
}

#[test]
fn addressing_errors_stay_explicit() {
    let plain = 0xf940_0820u32.to_le_bytes(); // ldr x0, [x1, #16]
    let (i, _) = decode(FULL, &plain, 0, State::default(), true).unwrap();
    let args = i.operands();
    assert_eq!(
        select_with(FULL, 0, "ldr", args, None, Addressing::Plain),
        select(FULL, 0, "ldr", args, None)
    );
    // Unscaled and unprivileged spellings, literals and pairs without an
    // index have no such variants. A condition is never accepted.
    for name in ["ldur", "ldtr"] {
        assert_eq!(
            select_with(FULL, 0, name, args, None, Addressing::PreIndex),
            Err(Error::Operand)
        );
    }
    assert_eq!(
        select_with(FULL, 0, "ldr", args, Some(0), Addressing::PostIndex),
        Err(Error::Operand)
    );
    let index = Addressing::Index(load::Extend::Sxtw, false);
    assert_eq!(
        select_with(FULL, 0, "ldr", args, None, index),
        Err(Error::Operand)
    );
    assert_eq!(
        select_with(FULL, 0, "add", args, None, Addressing::PostIndex),
        Err(Error::Unsupported)
    );
    // A writeback request on a disabled profile reports the profile.
    let tagged = 0xd920_1420u32.to_le_bytes(); // stg x0, [x1], #16
    let (stg, _) = decode(FULL, &tagged, 0, State::default(), true).unwrap();
    assert_eq!(
        select_with(A64, 0, "stg", stg.operands(), None, Addressing::PostIndex),
        Err(Error::Profile)
    );
}

/// Every corroborated, enabled fixed-width input reconstructs by name with
/// its addressing. Only the reviewed ambiguous requests return `Context`.
/// SVE and SME arrangements are not expressed by names and need exact forms.
#[test]
#[ignore = "requires VARCHA_AARCHMRS and llvm-mc 21.1.0"]
fn inventory_selection_by_name() {
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/a64_inventory/inventory.py");
    let output = std::process::Command::new("python")
        .args(["-I", "-B"])
        .arg(script)
        .arg(std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut counts = [0usize; 4];
    for line in String::from_utf8(output.stdout).unwrap().lines() {
        let w = u32::from_str_radix(&line[..8], 16).unwrap();
        let bytes = w.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        if !i.available {
            continue;
        }
        let expected = exact(&i).unwrap();
        let mode = addressing(&i, w);
        let chosen = select_with(FULL, 0, i.mnemonic, i.operands(), condition(&i), mode);
        let scalable = sve::Op::of(&i).is_some() || sme::Op::of(&i).is_some();
        match chosen {
            Ok(j) => {
                assert_eq!(j, expected, "{line}");
                counts[0] += 1;
            }
            Err(Error::Context) => counts[1] += 1,
            Err(Error::Operand | Error::Unsupported) if scalable => counts[2] += 1,
            Err(e) => panic!("{line} {e:?}"),
        }
        // Inputs that only explicit addressing can reach by name.
        let plain = select(FULL, 0, i.mnemonic, i.operands(), condition(&i));
        counts[3] += usize::from(mode != Addressing::Plain && plain != Ok(expected));
    }
    // By name, ambiguous, scalable exact forms, newly reachable by addressing.
    assert_eq!(counts, [22931, 93, 23169, 2108]);
}

// The example in TYPED.md.
#[test]
fn documented_example() -> varcha_core::Result<()> {
    use varcha_core::{
        Memory,
        Operand::{Mem, Reg},
    };
    let base = Memory {
        base: 33,
        displacement: 16,
        width: 64,
        ..Memory::default()
    };
    let pre = select_with(
        A64,
        0,
        "ldr",
        &[Reg(32), Mem(base)],
        None,
        Addressing::PreIndex,
    )?;
    assert_eq!(pre.code, 0xf840_0c00);
    let mut out = [0; 4];
    encode(&pre, 0, &mut out)?;
    assert_eq!(u32::from_le_bytes(out), 0xf841_0c20);
    Ok(())
}
