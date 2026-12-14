//! A64 load, store and prefetch register widths. Slots describe memory
//! access while the address registers are independent of data direction.
use super::*;
use std::collections::BTreeSet;

const FULL: Profile =
    A64.with_extensions(ext::RPRFM | ext::GCS | ext::LS64 | ext::LS64_V | ext::LS64_ACCDATA);

fn check(i: &Instruction<'_>, expected: [u32; 4], pc: bool) {
    let q = scalar64::info(i).unwrap_or_else(|| panic!("{i:?}"));
    assert_eq!(
        [q.w_read, q.x_read, q.w_written, q.x_written],
        expected,
        "{i:?}"
    );
    assert_eq!((q.pc_relative, q.pc_read()), (pc, pc), "{i:?}");
    assert_eq!(
        (q.link, q.condition_passed, q.flow),
        (None, None, Flow::Next)
    );
    assert_eq!(q.effects, i.effects);
    assert_eq!(scalar64::info_with_nzcv(i, 15), Some(q));
    assert_eq!(scalar64::info_with_nzcv(i, 16), None);
    let load = load::effects(i).unwrap();
    assert_eq!(
        (q.gpr_read(), q.gpr_written()),
        (load.gpr_read, load.gpr_written)
    );
}

#[test]
fn address_and_data_roles() {
    // LLVM MC 21.1.0, -triple=aarch64 -mattr=+all -show-encoding.
    let sp = 1 << 31;
    for (word, wr, xr, ww, xw, pc) in [
        (0xf860_d820u32, 1, 2, 0, 1, false),  // LDR X0, [X1,W0,SXTW #3]
        (0xb860_7820, 0, 3, 1, 0, false),     // LDR W0, [X1,X0,LSL #2]
        (0x78e0_d8e8, 1, 128, 256, 0, false), // LDRSH W8, [X7,W0,SXTW #1]
        (0xf820_4820, 1, 3, 0, 0, false),     // STR X0, [X1,W0,UXTW]
        (0x3820_6800, 1, 1, 0, 0, false),     // STRB W0, [X0,X0]
        (0xb81f_cfe0, 1, sp, 0, sp, false),   // STR W0, [SP,#-4]!
        (0xa8c1_7bfd, 0, sp, 0, sp | 3 << 29, false), // LDP X29,X30,[SP],#16
        (0x68c1_0881, 0, 16, 0, 22, false),   // LDPSW X1,X2,[X4],#8
        (0xb8bf_fbff, 0, sp, 0, 0, false),    // LDRSW XZR,[SP,XZR,SXTX #2]
        (0x18ff_ffe1, 0, 0, 2, 0, true),      // LDR W1,#-4
        (0x5800_003e, 0, 0, 0, 1 << 30, true), // LDR X30,#4
        (0x9800_0001, 0, 0, 0, 2, true),      // LDRSW X1,#0
        (0xd800_0040, 0, 0, 0, 0, true),      // PRFM PLDL1KEEP,#8
        (0xf8a0_5be0, 1, sp, 0, 0, false),    // PRFM PLDL1KEEP,[SP,W0,UXTW #3]
        (0xf89e_0040, 0, 4, 0, 0, false),     // PRFUM PLDL1KEEP,[X2,#-32]
        (0x2800_7fe1, 2, sp, 0, 0, false),    // STNP W1,WZR,[SP]
        (0xf83f_93f6, 0, sp | 255 << 22, 0, 0, false), // ST64B X22,[SP]
        (0xf83e_b040, 0, 255, 0, 1 << 30, false), // ST64BV X30,X0,[X2]
        (0xf83f_a3e2, 0, sp | 0x3fc, 0, 0, false), // ST64BV0 XZR,X2,[SP]
        (0xf83f_d3f6, 0, sp, 0, 255 << 22, false), // LD64B X22,[SP]
        (0xd91f_0fe0, 0, sp | 1, 0, 0, false), // GCSSTR X0,[SP]
        (0xd91f_1c5e, 0, 1 << 30 | 4, 0, 0, false), // GCSSTTR X30,[X2]
        (0xf8a2_4838, 0, 6, 0, 0, false),     // RPRFM PLDKEEP,X2,[X1]
    ] {
        let bytes = word.to_le_bytes();
        let i = decode(FULL, &bytes, u64::MAX - 3, State::default(), true)
            .unwrap()
            .0;
        assert!(i.available);
        check(&i, [wr, xr, ww, xw], pc);
        assert_eq!(Some(inspect(FULL, word)), scalar64::info(&i));
        let base = decode(A64, &bytes, i.ip, State::default(), true).unwrap().0;
        if word == 0xf8a2_4838 {
            assert!(base.available);
            check(&base, [0; 4], false);
        } else {
            check(&base, [wr, xr, ww, xw], pc);
        }
    }
}

#[test]
fn transfer_catalog() {
    let mut ids = BTreeSet::new();
    for op in load::forms() {
        let i = op.example().unwrap();
        assert!(ids.insert(i.code));
        let q = scalar64::info(&i).unwrap();
        let m = load::effects(&i).unwrap();
        assert_eq!((q.gpr_read(), q.gpr_written()), (m.gpr_read, m.gpr_written));
        #[cfg(feature = "asm")]
        assert_eq!(
            scalar64::info(&op.assemble(i.profile, i.ip, i.operands()).unwrap()),
            Some(q)
        );
    }
    assert_eq!(ids.len(), 209);
}

// Arm AARCHMRS 2026-03 build 751 names identify the classes, widths and
// directions. Register numbers and the register-offset option come directly
// from the independent words, before Varcha decodes them.
fn expected(name: &str, w: u32) -> Option<([u32; 4], bool)> {
    let mut parts = name.splitn(3, '_');
    let op = parts.next()?;
    let ty = parts.next()?;
    let group = parts.next()?;
    if !matches!(
        ty,
        "32" | "64" | "32B" | "64B" | "32BL" | "64BL" | "64L" | "P" | "R"
    ) {
        return None;
    }
    let pair = matches!(op, "LDP" | "STP" | "LDPSW" | "LDNP" | "STNP");
    let list = matches!(op, "LD64B" | "ST64B" | "ST64BV" | "ST64BV0");
    let literal = group == "loadlit";
    match group {
        "ldstnapair_offs" | "ldstpair_post" | "ldstpair_off" | "ldstpair_pre" if pair => {}
        "memop" if list => {}
        "loadlit" | "ldst_unscaled" | "ldst_immpost" | "ldst_unpriv" | "ldst_immpre"
        | "ldst_regoff" | "ldst_pos" | "ldst_gcs" => {}
        _ => return None,
    }
    let gpr = |v: u32| (1u32 << (v & 31)) & 0x7fff_ffff;
    let base = if literal { 0 } else { 1 << (w >> 5 & 31) };
    let writeback = matches!(
        group,
        "ldstpair_post" | "ldstpair_pre" | "ldst_immpre" | "ldst_immpost"
    );
    let mut masks = [0, base, 0, if writeback { base } else { 0 }];
    if group == "ldst_regoff" {
        // Bit 13 distinguishes Wm (UXTW/SXTW) from Xm (LSL/SXTX).
        // RPRFM interprets this field as part of the prefetch operation.
        masks[usize::from(op == "RPRFM" || w & (1 << 13) != 0)] |= gpr(w >> 16);
    }
    if !matches!(ty, "P" | "R") {
        let mut data = gpr(w);
        if pair {
            data |= gpr(w >> 10)
        }
        if list {
            data = 255 << (w & 31);
            if matches!(op, "ST64BV" | "ST64BV0") {
                masks[3] |= gpr(w >> 16)
            }
        }
        let slot = 2 * usize::from(op.starts_with("LD")) + usize::from(ty.starts_with("64"));
        masks[slot] |= data;
    }
    Some((masks, literal))
}

#[test]
#[ignore = "requires AARCHMRS, LLVM MC 21 and LLVM 23"]
fn llvm_arm23_integer_transfer_masks() {
    let data = std::process::Command::new("python")
        .args(["-I", "-B", "tests/a64_inventory/typed.py"])
        .arg(std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS"))
        .arg(std::env::var_os("VARCHA_LLVM_ARM23").expect("VARCHA_LLVM_ARM23"))
        .output()
        .unwrap();
    assert!(
        data.status.success(),
        "{}",
        String::from_utf8_lossy(&data.stderr)
    );
    let input = String::from_utf8(data.stdout).unwrap();
    let mut records = BTreeSet::new();
    let mut forms = BTreeSet::new();
    let mut totals = [0; 2];
    let compact = CompactDecoder::new(FULL).unwrap();
    for line in input.lines() {
        let mut fields = line.split_whitespace();
        let w = hex(fields.next().unwrap());
        let name = fields.nth(1).unwrap();
        let Some((masks, pc)) = expected(name, w) else {
            continue;
        };
        let raw = w.to_le_bytes();
        let i = decode(FULL, &raw, 0, State::default(), true).unwrap().0;
        records.insert(name);
        forms.insert(i.code);
        totals[usize::from(!i.available)] += 1;
        check(&i, masks, pc);
        let expanded = compact
            .read(&raw, 0, State::default(), true)
            .unwrap()
            .0
            .expand();
        assert_eq!(expanded, i);
        assert_eq!(load::effects(&i).unwrap().constrained, !i.available);
        #[cfg(feature = "asm")]
        if i.available {
            let op = load::Op::of(&i).unwrap();
            let built = op.assemble(FULL, 0, i.operands()).unwrap();
            check(&built, masks, pc);
        }
    }
    assert_eq!(totals, [1102, 42]);
    assert_eq!((records.len(), forms.len()), (115, 159));
}
