//! ZA arithmetic discovery. Independent operands and widths come from LLVM.
#![cfg(feature = "asm")]
use std::{
    collections::{BTreeMap, BTreeSet},
    process::Command,
};
use varcha_arm::{
    A64, SME_B16B16, SME_F16F16, SME_F64F64, SME_I16I64, SME2, decode, encode, ext,
    sme::{
        self, SM, ZA_ENABLED,
        array::{
            self, Arithmetic,
            Shape::{Group, Indexed, Unary, Vector},
        },
    },
    sve::z,
};
use varcha_core::{
    Error,
    Operand::{Imm, Reg},
    Profile, State,
};

const FULL: Profile = A64
    .with_options(SME2 | SME_F16F16 | SME_F64F64 | SME_B16B16 | SME_I16I64)
    .with_extensions(ext::SME_F8F16 | ext::SME_F8F32);

#[test]
fn catalog_is_unique_on_primary_and_inactive_profiles() {
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut counts = [0; 4];
    for f in array::forms() {
        let code = f.code();
        assert!(ids.insert(code), "{code:08x}");
        names.insert(f.mnemonic());
        counts[match f.shape() {
            Unary => 0,
            Vector => 1,
            Group => 2,
            Indexed => 3,
        }] += 1;
        let name = f.mnemonic().to_ascii_uppercase();
        assert_eq!(
            Arithmetic::select(&name, f.za_bits(), f.source_bits(), f.vgx(), f.shape()),
            Some(f)
        );
        assert_eq!(f.op().code(), code);
        assert_eq!(Arithmetic::from_code(code), Some(f));
        assert_eq!(Arithmetic::from_code(code | (1 << 13)), None);
        let template = f.example().unwrap();
        assert_eq!(template.code, code);
        assert!(template.available && template.bytes.is_empty());
        assert_eq!(template.mnemonic, f.mnemonic());
        assert_eq!(Arithmetic::of(&template), Some(f));
        assert_eq!(
            f.assemble(template.profile, 0, template.operands()),
            Ok(template)
        );
        let mut bytes = [0; 4];
        assert_eq!(encode(&template, 0, &mut bytes), Ok(4));
        assert_eq!(bytes, code.to_le_bytes());

        let (inactive, _) = decode(A64, &bytes, 0, State::default(), true).unwrap();
        assert!(!inactive.available);
        assert_eq!(Arithmetic::of(&inactive), Some(f));
        assert_eq!(f.assemble(A64, 0, inactive.operands()), Err(Error::Profile));
        let q = sme::info(&inactive).unwrap();
        assert_eq!(
            (q.za_bits, q.za_slices, q.vgx),
            (f.za_bits(), f.slices(), f.vgx())
        );
        assert_eq!(q.state_required, SM | ZA_ENABLED);
        assert_eq!(q.transition(SM), Err(Error::Context));
        assert_eq!(q.transition(ZA_ENABLED), Err(Error::Context));
        assert_eq!(q.transition(3).unwrap().state, 3);
    }
    assert_eq!(
        (ids.len(), names.len(), counts),
        (328, 39, [24, 107, 84, 113])
    );
}

#[test]
fn boundaries_and_profile_alternatives() {
    let fp8 = A64.with_options(SME2).with_extensions(ext::SME_F8F16);
    let unary = Arithmetic::select("fadd", 16, 16, 4, Unary).unwrap();
    let args = [Reg(11), Imm(7), z(28).unwrap()];
    let half = A64.with_options(SME2 | SME_F16F16);
    for p in [half, fp8] {
        let mut bytes = [0; 4];
        let i = unary.assemble(p, 0, &args).unwrap();
        assert_eq!(encode(&i, 0, &mut bytes), Ok(4));
        assert_eq!(bytes, 0xc1a5_7f87u32.to_le_bytes());
    }
    assert_eq!(
        unary.assemble(A64.with_options(SME2), 0, &args),
        Err(Error::Profile)
    );
    for first in [7, 12, 32] {
        assert_eq!(
            unary.assemble(half, 0, &[Reg(first), args[1], args[2]]),
            Err(Error::Operand)
        );
    }
    assert_eq!(
        unary.assemble(half, 0, &[args[0], Imm(8), args[2]]),
        Err(Error::Range)
    );

    let index = Arithmetic::select("fmlall", 32, 8, 0, Indexed).unwrap();
    assert_eq!((index.lanes(), index.slices()), (16, 4));
    let mut sources = [Reg(11), Imm(12), z(19).unwrap(), z(14).unwrap(), Imm(13)];
    let mut bytes = [0; 4];
    let i = index.assemble(fp8, 0, &sources).unwrap();
    assert_eq!(encode(&i, 0, &mut bytes), Ok(4));
    assert_eq!(bytes, 0xc14e_f663u32.to_le_bytes());
    assert_eq!(index.assemble(half, 0, &sources), Err(Error::Profile));
    assert_eq!(index.assemble(fp8, 0, &sources[..4]), Err(Error::Operand));
    sources[1] = Imm(13);
    assert_eq!(index.assemble(fp8, 0, &sources), Err(Error::Alignment));
    sources[1] = Imm(12);
    sources[4] = Imm(16);
    assert_eq!(index.assemble(fp8, 0, &sources), Err(Error::Range));
    sources[4] = Imm(15);
    sources[3] = z(16).unwrap();
    assert_eq!(index.assemble(fp8, 0, &sources), Err(Error::Operand));
}

#[test]
fn group_shapes_and_reserved_requests() {
    let pair = Arithmetic::select("fvdott", 32, 8, 4, Indexed).unwrap();
    assert_eq!(
        (pair.left_count(), pair.right_count(), pair.lanes()),
        (2, 1, 4)
    );
    let args = [Reg(10), Imm(4), z(30).unwrap(), z(12).unwrap(), Imm(3)];
    let mut bytes = [0; 4];
    let i = pair.assemble(FULL, 0, &args).unwrap();
    assert_eq!(encode(&i, 0, &mut bytes), Ok(4));
    assert_eq!(bytes, 0xc1dc_4fdcu32.to_le_bytes());

    let vector = Arithmetic::select("fmlal", 16, 8, 4, Vector).unwrap();
    let wrap = [Reg(8), Imm(6), z(31).unwrap(), z(8).unwrap()];
    assert!(!vector.left_aligned());
    let i = vector.assemble(FULL, 0, &wrap).unwrap();
    assert_eq!(encode(&i, 0, &mut bytes), Ok(4));
    assert_eq!(bytes, 0xc138_0be7u32.to_le_bytes());
    assert_eq!(sme::info(&i).unwrap().vector_read, 0x8000_0107);
    let group = Arithmetic::select("fmlal", 16, 8, 4, Group).unwrap();
    assert!(group.left_aligned());
    assert_eq!(group.assemble(FULL, 0, &wrap), Err(Error::Operand));
    assert_eq!(
        group.assemble(FULL, 0, &[wrap[0], wrap[1], z(28).unwrap(), z(7).unwrap()]),
        Err(Error::Operand)
    );
    let fmla = Arithmetic::select("fmla", 32, 32, 2, Group).unwrap();
    let args = [Reg(9), Imm(6), z(4).unwrap(), z(30).unwrap()];
    let i = fmla.assemble(A64.with_options(SME2), 0, &args).unwrap();
    assert_eq!(encode(&i, 0, &mut bytes), Ok(4));
    assert_eq!(bytes, 0xc1be_3886u32.to_le_bytes());
    assert_eq!(Arithmetic::select("fvdott", 32, 8, 2, Indexed), None);
    assert_eq!(Arithmetic::select("fmlal", 16, 8, 1, Vector), None);
    assert_eq!(Arithmetic::select("fmlal", 16, 8, 4, Unary), None);
    assert_eq!(Arithmetic::select("fmlal", 32, 8, 4, Group), None);
    assert_eq!(Arithmetic::select("fmlal", 16, 32, 4, Group), None);
    assert_eq!(Arithmetic::select("unknown", 16, 8, 4, Group), None);
    for code in [0xc126_e000, 0x8080_0000, 0xc008_0000, 0x0480_0000, u32::MAX] {
        assert_eq!(Arithmetic::from_code(code), None);
    }
}

#[test]
#[ignore = "requires AARCHMRS, LLVM MC 21 and LLVM 23"]
fn llvm_arm23_a64_profiles_za_arithmetic() {
    let output = Command::new("python")
        .args(["-I", "-B", "tests/a64_inventory/za_arithmetic.py"])
        .arg(std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS"))
        .arg(std::env::var_os("VARCHA_LLVM_ARM23").expect("VARCHA_LLVM_ARM23"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let reference = String::from_utf8(output.stdout).unwrap();
    let mut records = BTreeSet::new();
    let mut words = BTreeSet::new();
    let mut lanes = BTreeMap::<u32, u8>::new();
    for line in reference.lines() {
        let mut fields = line.split_ascii_whitespace();
        let word = u32::from_str_radix(fields.next().unwrap(), 16).unwrap();
        assert!(words.insert(word));
        records.insert(fields.next().unwrap());
        let name = fields.next().unwrap();
        let za_bits = fields.next().unwrap().parse().unwrap();
        let source_bits = fields.next().unwrap().parse().unwrap();
        let vgx = fields.next().unwrap().parse().unwrap();
        let shape = match fields.next().unwrap() {
            "unary" => Unary,
            "vector" => Vector,
            "group" => Group,
            "indexed" => Indexed,
            _ => panic!("{line}"),
        };
        let [slices, left, right, w, offset, zn, zm, lane]: [u8; 8] =
            core::array::from_fn(|_| fields.next().unwrap().parse().unwrap());
        assert!(fields.next().is_none());
        let f = Arithmetic::select(name, za_bits, source_bits, vgx, shape)
            .unwrap_or_else(|| panic!("{line}"));
        assert_eq!(
            (f.slices(), f.left_count(), f.right_count()),
            (slices, left, right)
        );
        assert_eq!(f.left_aligned(), shape != Vector && left > 1);
        let extent = lanes.entry(f.code()).or_default();
        if shape == Indexed {
            *extent = (*extent).max(lane + 1);
        }
        let args = [
            Reg(w.into()),
            Imm(offset.into()),
            z(zn).unwrap(),
            z(zm).unwrap(),
            Imm(lane.into()),
        ];
        let len = match shape {
            Unary => 3,
            Vector | Group => 4,
            Indexed => 5,
        };
        let i = f
            .assemble(FULL, 0, &args[..len])
            .unwrap_or_else(|e| panic!("{line} {e:?}"));
        let mut bytes = [0; 4];
        assert_eq!(encode(&i, 0, &mut bytes), Ok(4));
        assert_eq!(bytes, word.to_le_bytes(), "{line}");
        let (mut original, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(Arithmetic::of(&original), Some(f));
        original.bytes = &[];
        assert_eq!(original, i);
        let q = sme::info(&i).unwrap();
        let mask = |n: u8, count: u8| ((1u32 << count) - 1).rotate_left(n.into());
        assert_eq!(q.vector_read, mask(zn, left) | mask(zm, right));
        assert_eq!(
            (q.gpr_read, q.gpr_written, q.vector_written),
            (1 << w, 0, 0)
        );
        assert_eq!((q.za_read, q.za_written), (u16::MAX, u16::MAX));
        assert_eq!((q.za_bits, q.za_slices, q.vgx), (za_bits, slices, vgx));
        assert_eq!(q.element_bits[2], source_bits);
        assert_eq!(q.element_bits[3], if right == 0 { 0 } else { source_bits });
    }
    assert_eq!((words.len(), records.len(), lanes.len()), (3258, 276, 328));
    for f in array::forms() {
        assert_eq!(lanes.remove(&f.code()), Some(f.lanes()), "{f:?}");
    }
    assert!(lanes.is_empty());
}
