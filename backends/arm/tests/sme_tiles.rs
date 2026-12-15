//! Discover ZA tile operations without copying an existing instruction.
#![cfg(feature = "asm")]
use Orientation::{Horizontal, Vertical};
use std::{collections::BTreeSet, process::Command};
use varcha_arm::{
    A64, SME_I16I64, SME2, SP, XZR, decode, encode, ext,
    sme::{
        self, Orientation, SM, ZA, ZA_ENABLED, tile,
        tiles::{
            self, Form,
            Shape::{Add, FromZa, Load, Store, ToZa},
        },
    },
    sve::{p, z},
};
use varcha_core::{
    Error, Memory,
    Operand::{self, Imm, Mem, Reg},
    Profile, State,
};

const FULL: Profile = A64
    .with_options(SME2 | SME_I16I64)
    .with_extensions(ext::SME2P1);

#[test]
fn all_shapes_roundtrip_and_reject_disabled_assembly() {
    let mut ids = BTreeSet::new();
    let mut counts = [0; 5];
    for f in tiles::forms() {
        let word = f.code();
        assert!(ids.insert(word), "{word:08x}");
        counts[match f.shape() {
            Add => 0,
            Load => 1,
            Store => 2,
            ToZa => 3,
            FromZa => 4,
        }] += 1;
        let name = if f.mnemonic() == "mov" {
            "MoVa".to_owned()
        } else {
            f.mnemonic().to_ascii_uppercase()
        };
        assert_eq!(
            Form::select(&name, f.za_bits(), f.orientation(), f.count(), f.shape()),
            Some(f)
        );
        assert_eq!(Form::from_code(word), Some(f));
        assert_eq!(f.op().code(), word);
        assert_eq!(Form::from_code(word | 1 << 13), None);
        let i = f.example().unwrap();
        assert_eq!(Form::of(&i), Some(f));
        assert!(i.available && i.bytes.is_empty());
        assert_eq!(f.assemble(i.profile, 0, i.operands()), Ok(i));
        let mut bytes = [0; 4];
        assert_eq!(encode(&i, 0, &mut bytes), Ok(4));
        assert_eq!(bytes, word.to_le_bytes());
        let (disabled, _) = decode(A64, &bytes, 0, State::default(), true).unwrap();
        assert!(!disabled.available);
        assert_eq!(Form::of(&disabled), Some(f));
        assert_eq!(f.assemble(A64, 0, disabled.operands()), Err(Error::Profile));
        let q = sme::info(&disabled).unwrap();
        assert_eq!((q.orientation, q.za_bits), (f.orientation(), f.za_bits()));
        assert_eq!(
            q.state_required,
            if f.za_bits() == 0 {
                ZA_ENABLED
            } else {
                SM | ZA_ENABLED
            }
        );
    }
    assert_eq!(counts, [4, 11, 11, 28, 56]);
}

#[test]
fn tile_move_direction_and_destructive_extraction() {
    let f = Form::select("mov", 64, Vertical, 4, ToZa).unwrap();
    let args = [tile(7).unwrap(), Reg(15), Imm(0), z(28).unwrap()];
    let i = f.assemble(FULL, 0, &args).unwrap();
    let mut out = [0; 4];
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(out, 0xc0c4_e787u32.to_le_bytes());
    let q = sme::info(&i).unwrap();
    assert_eq!((q.za_read, q.za_written, q.minimum_svl()), (0, 0x8080, 256));
    let mut wrong = args;
    for (n, o) in [
        (0, tile(8).unwrap()),
        (1, Reg(11)),
        (2, Imm(1)),
        (3, z(29).unwrap()),
    ] {
        wrong[n] = o;
        assert!(f.assemble(FULL, 0, &wrong).is_err());
        wrong[n] = args[n];
    }

    let from = Form::select("mova", 64, Vertical, 4, FromZa).unwrap();
    let zero = Form::select("movaz", 64, Vertical, 4, FromZa).unwrap();
    let args = [args[3], args[0], args[1], args[2]];
    let plain = A64.with_options(SME2);
    let read = sme::info(&from.assemble(plain, 0, &args).unwrap()).unwrap();
    assert_eq!((read.za_read, read.za_written), (0x8080, 0));
    assert_eq!(zero.assemble(plain, 0, &args), Err(Error::Profile));
    let i = zero.assemble(FULL, 0, &args).unwrap();
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(out, 0xc0c6_e6fcu32.to_le_bytes());
    let clear = sme::info(&i).unwrap();
    assert_eq!((clear.za_read, clear.za_written), (0x8080, 0x8080));

    let array = Form::select("mov", 64, Orientation::None, 4, ToZa).unwrap();
    let i = array
        .assemble(plain, 0, &[Reg(11), Imm(7), z(28).unwrap()])
        .unwrap();
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(out, 0xc004_6f87u32.to_le_bytes());
    assert_eq!(sme::info(&i).unwrap().vgx, 4);
    assert_eq!(Form::select("movaz", 64, Horizontal, 4, ToZa), None);
    assert_eq!(Form::select("mova", 32, Orientation::None, 4, ToZa), None);
    assert_eq!(Form::select("mov", 128, Vertical, 2, FromZa), None);
    assert_eq!(Form::select("zero", 64, Horizontal, 1, ToZa), None);
    for code in [
        0xc008_0000,
        0xc04c_03e0,
        0xe11f_8000,
        0x8080_0000,
        0xc100_0000,
    ] {
        assert_eq!(Form::from_code(code), None);
    }
}

#[test]
fn row_offset_is_shared_and_quadword_slice_has_no_offset() {
    let row = Form::select("ldr", 0, Horizontal, 1, Load).unwrap();
    let mem = Memory {
        base: SP,
        displacement: 15,
        ..Memory::default()
    };
    let mut args = [Reg(ZA), Reg(15), Imm(15), Mem(mem)];
    let i = row.assemble(FULL, 0, &args).unwrap();
    let q = sme::info(&i).unwrap();
    assert_eq!(q.transition(ZA_ENABLED).unwrap().state, ZA_ENABLED);
    assert_eq!(q.transfer_bytes(256), Some(32));
    assert_eq!(q.byte_offset(256, 15), Some(480));
    let mut out = [0; 4];
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(out, 0xe100_63efu32.to_le_bytes());
    args[2] = Imm(14);
    assert_eq!(row.assemble(FULL, 0, &args), Err(Error::Operand));

    let quad = Form::select("ld1q", 128, Vertical, 1, Load).unwrap();
    let m = Memory {
        base: SP,
        index: XZR,
        width: 128,
        scale: 16,
        ..Memory::default()
    };
    let mut args = [tile(15).unwrap(), Reg(15), Imm(0), p(7).unwrap(), Mem(m)];
    let i = quad.assemble(FULL, 0, &args).unwrap();
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(out, 0xe1df_ffefu32.to_le_bytes());
    args[2] = Imm(1);
    assert_eq!(quad.assemble(FULL, 0, &args), Err(Error::Range));
    args[2] = Imm(0);
    args[3] = p(8).unwrap();
    assert_eq!(quad.assemble(FULL, 0, &args), Err(Error::Operand));
}

fn width(field: &str) -> u16 {
    match field.as_bytes()[0] {
        b'b' => 8,
        b'h' => 16,
        b'w' => 32,
        b'd' => 64,
        b'q' => 128,
        _ => panic!("{field}"),
    }
}

// Derive the arguments from the independent Arm record and the register,
// immediate and orientation fields of the LLVM-checked witness.
fn reference(record: &str, w: u32) -> Option<(Form, Vec<Operand<'static>>)> {
    let mut parts = record.split('_');
    let name = parts.next()?;
    let dst = parts.next()?;
    let pg = p((w >> 10 & 7) as u8).unwrap();
    let n = (w >> 5 & 31) as u8;
    let base = if n == 31 { SP } else { 32 + u16::from(n) };
    let dir = if w & 0x8000 == 0 {
        Horizontal
    } else {
        Vertical
    };
    let wr = Reg(12 + (w >> 13 & 3) as u16);
    let off = Imm((w & 15).into());
    if matches!(name, "addha" | "addva") {
        let size = parts.next_back()?.parse().unwrap();
        let f = Form::select(name, size, Orientation::None, 1, Add).unwrap();
        return Some((
            f,
            vec![
                tile((w & 7) as u8).unwrap(),
                pg,
                p((w >> 13 & 7) as u8).unwrap(),
                z(n).unwrap(),
            ],
        ));
    }
    if dst == "za" && matches!(name, "ldr" | "str") {
        let shape = if name == "ldr" { Load } else { Store };
        let f = Form::select(name, 0, Horizontal, 1, shape).unwrap();
        let mem = Memory {
            base,
            displacement: (w & 15).into(),
            ..Memory::default()
        };
        return Some((f, vec![Reg(ZA), wr, off, Mem(mem)]));
    }
    if dst == "za" && (name.starts_with("ld1") || name.starts_with("st1")) {
        let size = width(&name[3..]);
        let shape = if name.starts_with("ld") { Load } else { Store };
        let f = Form::select(name, size, dir, 1, shape).unwrap();
        let span = 128 / u32::from(size);
        let tile = tile(((w & 15) / span) as u8).unwrap();
        let mem = Memory {
            base,
            index: 32 + ((w >> 16) & 31) as u16,
            scale: (size / 8) as u8,
            width: size,
            ..Memory::default()
        };
        return Some((f, vec![tile, wr, Imm((w % span).into()), pg, Mem(mem)]));
    }
    if !matches!(name, "mova" | "movaz") {
        return None;
    }
    let from = !dst.starts_with("za");
    let shape = if from { FromZa } else { ToZa };
    let group = record
        .split('_')
        .find(|s| matches!(*s, "za2" | "za4" | "mz2" | "mz4"));
    let count = group.map_or(1, |s| s.as_bytes()[2] - b'0');
    let vector = z((if from { w as u8 } else { n }) & (32 - count)).unwrap();
    let field = (if from { w >> 5 } else { w }) & 15;
    let last = parts.next_back().unwrap();
    if last == "1" {
        let f = Form::select(name, 64, Orientation::None, count, shape).unwrap();
        let index = Reg(8 + (w >> 13 & 3) as u16);
        let start = Imm((field & 7).into());
        return Some((
            f,
            if from {
                vec![vector, index, start]
            } else {
                vec![index, start, vector]
            },
        ));
    }
    let size = width(last);
    let f = Form::select(name, size, dir, count, shape).unwrap();
    let offsets = (128 / u32::from(size) / u32::from(count)).max(1);
    let tile = tile((field / offsets) as u8).unwrap();
    let start = Imm(((field % offsets) * u32::from(count)).into());
    let predicated = count == 1 && name == "mova";
    let args = match (from, predicated) {
        (true, true) => vec![vector, pg, tile, wr, start],
        (true, false) => vec![vector, tile, wr, start],
        (false, true) => vec![tile, wr, start, pg, vector],
        (false, false) => vec![tile, wr, start, vector],
    };
    Some((f, args))
}

#[test]
#[ignore = "requires AARCHMRS, LLVM MC 21 and LLVM 23"]
fn llvm_arm23_a64_profiles_tiles() {
    let output = Command::new("python")
        .args(["-I", "-B", "tests/a64_inventory/typed.py"])
        .arg(std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS"))
        .arg(std::env::var_os("VARCHA_LLVM_ARM23").expect("VARCHA_LLVM_ARM23"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let inputs = String::from_utf8(output.stdout).unwrap();
    let mut ids = BTreeSet::new();
    let mut records = BTreeSet::new();
    let mut words = BTreeSet::new();
    for line in inputs.lines() {
        let mut fields = line.split_ascii_whitespace();
        let word = u32::from_str_radix(fields.next().unwrap(), 16).unwrap();
        let record = fields.nth(1).unwrap();
        let Some((f, args)) = reference(record, word) else {
            continue;
        };
        ids.insert(f.code());
        records.insert(record);
        assert!(words.insert(word));
        let i = f
            .assemble(FULL, 0, &args)
            .unwrap_or_else(|e| panic!("{line} {e:?}"));
        let mut bytes = [0; 4];
        assert_eq!(encode(&i, 0, &mut bytes), Ok(4));
        assert_eq!(bytes, word.to_le_bytes(), "{line}");
        let (mut original, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(Form::of(&original), Some(f));
        original.bytes = &[];
        assert_eq!(original, i);
    }
    assert_eq!((words.len(), records.len(), ids.len()), (722, 61, 110));
    assert_eq!(ids, tiles::forms().map(Form::code).collect());
}
