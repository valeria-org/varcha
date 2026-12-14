//! Offline bit-string address checks. No target code executes.
use varcha_core::{Error, Instruction, Operand, Profile};
use varcha_x86::{Register as R, *};

fn read(mode: u32, raw: &[u8], ip: u64) -> Instruction<'_> {
    let (i, _) = decode_fields(Profile { mode, ..DEFAULT }, raw, ip, true).unwrap();
    assert_eq!(i.bytes, raw);
    i
}

fn nominal(i: &Instruction<'_>) -> MemoryUse {
    let mut m = None;
    let summary = usage(i, |u| {
        if let Usage::Memory(loc) = u {
            assert!(m.replace(loc).is_none());
        }
    })
    .unwrap();
    assert_eq!(summary.unknown, UNKNOWN_MEMORY);
    m.unwrap()
}

// Intel SDM Vol. 2, Table 1-2 and Fig. 1-2 give the byte and bit within
// the byte. Use i128 here so even adding a negative offset to a small
// effective address and wrapping at 64 bits needs no unchecked arithmetic.
fn compare(i: &Instruction<'_>, index: u64, operand: u16, address: u8) {
    let period = 1i128 << operand;
    let unsigned = i128::from(index) % period;
    let signed = if unsigned >= period / 2 {
        unsigned - period
    } else {
        unsigned
    };
    let byte = signed.div_euclid(8);
    let bit = signed.rem_euclid(8);
    let byte_in_word = byte.rem_euclid(i128::from(operand / 8));
    let zero = 3i128; // deliberately unaligned
    let expected = (zero + byte - byte_in_word).rem_euclid(1i128 << address);
    let hit = bit_string_use(i, index).unwrap();
    assert_eq!(hit.bit as i128, 8 * byte_in_word + bit);
    let m = hit.memory;
    assert_eq!(m.memory.width, operand);
    assert_eq!(m.address_bits, address);
    assert_eq!(m.segment, Some(R::DS));
    assert_eq!(m.role, UseRole::Operand);
    assert_eq!(m.operand, Some(0));
    assert_eq!(
        m.access,
        if i.mnemonic == "bt" {
            Access::Read
        } else {
            Access::ReadWrite
        }
    );
    let actual = m
        .effective_address(0, |reg, lane, bits| {
            assert_eq!((lane, bits), (0, 0));
            match reg {
                R::RAX | R::EAX | R::BX => Some(zero as u64),
                R::SI => Some(0),
                _ => None,
            }
        })
        .unwrap();
    assert_eq!(actual, expected as u64);
}

fn sample(mode: u32, operand: u16, address: u8, opcode: u8) -> Vec<u8> {
    let mut raw = vec![];
    if mode != u32::from(address) {
        raw.push(0x67);
    }
    if operand == 64 {
        raw.push(0x48);
    } else if (operand == 16) != (mode == 16) {
        raw.push(0x66);
    }
    // [bx+si], cx or [eax/rax], cx/ecx/rcx.
    raw.extend([0x0f, opcode, 0x08]);
    raw
}

#[test]
fn signed_byte_oracle_all_modes() {
    let mut cases = 0;
    for mode in [16, 32, 64] {
        for operand in [16, 32, 64] {
            if operand == 64 && mode != 64 {
                continue;
            }
            let w = u64::from(operand);
            let sign = 1u64 << (operand - 1);
            let offsets = [
                0,
                1,
                7,
                8,
                w - 1,
                w,
                w + 1,
                2 * w,
                u64::MAX,
                0u64.wrapping_sub(w),
                !w,
                sign - 1,
                sign,
                sign + 1,
                0xffff,
                0xffff_ffff,
                0x8000_0000_0000_0000,
            ];
            for address in [16, 32, 64] {
                if address == 64 && mode != 64 || address == 16 && mode == 64 {
                    continue;
                }
                for opcode in [0xa3, 0xab, 0xb3, 0xbb] {
                    let raw = sample(mode, operand, address, opcode);
                    let i = read(mode, &raw, 0);
                    assert_eq!(width(&i), operand);
                    let before = nominal(&i);
                    for index in offsets {
                        compare(&i, index, operand, address);
                        cases += 1;
                    }
                    assert_eq!(nominal(&i), before);
                }
            }
        }
    }
    assert_eq!(cases, 952);
}

#[test]
fn rex2_sources_and_disabled_profile() {
    // BTS qword ptr [r16],r17
    let mut i = read(64, &[0xd5, 0xd8, 0xab, 0x08], 0);
    assert_eq!(i.operands[1], R::gpr(17, 64).unwrap().operand());
    let resolved = bit_string_use(&i, 65).unwrap();
    assert_eq!(resolved.bit, 1);
    assert_eq!(
        resolved.memory.memory,
        R::gpr(16, 64).unwrap().memory(8, 64)
    );
    i.profile.options &= !APX;
    assert_eq!(bit_string_use(&i, 1), Err(Error::Profile));
}

mod llvm;

#[test]
#[ignore = "Requires llvm-mc with APX support on PATH"]
fn llvm_bit_string_encodings() {
    let mut lines = vec![];
    let mut expected = vec![];
    for mode in [16, 32, 64] {
        for (address, base) in [(16, "bx+si"), (32, "eax"), (64, "rax")] {
            if address == 64 && mode != 64 || address == 16 && mode == 64 {
                continue;
            }
            for (operand, ty, reg) in [
                (16, "word", "cx"),
                (32, "dword", "ecx"),
                (64, "qword", "rcx"),
            ] {
                if operand == 64 && mode != 64 {
                    continue;
                }
                for (opcode, name) in [(0xa3, "bt"), (0xab, "bts"), (0xb3, "btr"), (0xbb, "btc")] {
                    lines.push(format!(".code{mode}\n{name} {ty} ptr [{base}], {reg}"));
                    expected.push(sample(mode, operand, address, opcode));
                }
            }
        }
    }
    lines.push(".code64\nbts qword ptr [r16],r17".into());
    expected.push(vec![0xd5, 0xd8, 0xab, 0x08]);
    assert_eq!(lines.len(), 57);
    assert_eq!(llvm::assemble(&lines, varcha_core::Syntax::Intel), expected);
}

#[test]
fn every_word_index_ignores_upper_bits() {
    let i = read(16, &[0x0f, 0xa3, 0x08], 0);
    for n in 0..=u16::MAX {
        compare(&i, 0xa5a5_a5a5_cafe_0000 | u64::from(n), 16, 16);
    }
}

#[test]
fn segment_base_follows_address_wrap() {
    // LOCK BTS qword ptr fs:[eax+edx*8-32], rcx. The word before offset 3
    // starts at 0xfffffffb, then FS.base contributes its full 64 bits.
    let i = read(
        64,
        &[0xf0, 0x64, 0x67, 0x48, 0x0f, 0xab, 0x4c, 0xd0, 0xe0],
        0,
    );
    let values = |r, _, _| match r {
        R::EAX => Some(3),
        R::EDX => Some(4),
        R::FS => Some(0x2_0000_0000),
        _ => None,
    };
    assert_eq!(nominal(&i).effective_address(0, values), Ok(3));
    let result = bit_string_use(&i, u64::MAX).unwrap();
    assert_eq!(result.bit, 63);
    assert_eq!(result.memory.effective_address(0, values), Ok(0xffff_fffb));
    assert_eq!(result.memory.virtual_address(0, values), Ok(0x2_ffff_fffb));
    assert_eq!(
        result.memory.virtual_address(0, |_, _, _| None),
        Err(Error::Context)
    );
    assert_eq!(result.memory.access, Access::ReadWrite);
}

#[test]
fn pc_relative_adjustment_keeps_original_instruction() {
    for (raw, expected) in [
        (
            &[0x48, 0x0f, 0xb3, 0x0d, 0, 0, 0, 0][..],
            0xffff_ffff_ffff_fff8,
        ),
        (&[0x67, 0x48, 0x0f, 0xb3, 0x0d, 0, 0, 0, 0], 0xffff_fff8),
    ] {
        let i = read(64, raw, 0u64.wrapping_sub(raw.len() as u64));
        let original = nominal(&i);
        assert_eq!(original.memory.target, Some(0));
        let result = bit_string_use(&i, (-64i64) as u64).unwrap();
        assert_eq!(result.bit, 0);
        assert_eq!(result.memory.memory.target, Some(expected));
        assert_eq!(
            result.memory.effective_address(0, |_, _, _| None),
            Ok(expected)
        );
        assert_eq!(nominal(&i), original);
    }
}

#[test]
fn scope_and_unavailable_forms() {
    for raw in [
        &[0x0f, 0xa3, 0xc8][..],   // register base
        &[0x0f, 0xba, 0x20, 0xff], // immediate count
        &[0x0f, 0xbc, 0x08],       // BSF
        &[0x8b, 0x08],
    ] {
        assert_eq!(
            bit_string_use(&read(64, raw, 0), 9),
            Err(Error::Unsupported)
        );
    }
    let bad_lock = read(64, &[0xf0, 0x0f, 0xa3, 0x08], 0);
    assert_eq!(bit_string_use(&bad_lock, 1), Err(Error::Operand));
    let mut i = read(64, &[0x0f, 0xbb, 0x08], 0);
    i.available = false;
    assert_eq!(bit_string_use(&i, 1), Err(Error::Profile));
    i.available = true;
    i.mnemonic = "";
    assert_eq!(bit_string_use(&i, 32).unwrap().bit, 0);
    for op in [
        R::CX.operand(),
        R::RCX.operand(),
        R::xmm(0).unwrap().operand(),
        Operand::Imm(0),
    ] {
        let mut edited = i;
        edited.operands[1] = op;
        assert_eq!(bit_string_use(&edited, 1), Err(Error::Operand));
    }
    for mem in [
        R::EAX.memory(0, 32),
        R::RAX.memory(0, 64),
        R::xmm(0).unwrap().memory(0, 32),
    ] {
        let mut edited = i;
        edited.operands[0] = Operand::Mem(mem);
        assert_eq!(bit_string_use(&edited, 1), Err(Error::Operand));
    }
}

#[cfg(feature = "encode")]
#[test]
fn checked_reversed_bp_pair_keeps_ss() {
    let i = read(16, &[0x0f, 0xa3, 0x0a], 0);
    let Operand::Mem(mut m) = i.operands[0] else {
        panic!()
    };
    std::mem::swap(&mut m.base, &mut m.index);
    m.scale = 0;
    let built = from_code(
        i.profile,
        i.code,
        i.modifiers,
        &[Operand::Mem(m), i.operands[1]],
    )
    .unwrap();
    let result = bit_string_use(&built, 0xffff).unwrap();
    assert_eq!(result.bit, 15);
    assert_eq!(result.memory.segment, Some(R::SS));
    assert_eq!(
        result.memory.virtual_address(0, |r, _, _| match r {
            R::SI => Some(1),
            R::BP => Some(2),
            R::SS => Some(0x10000),
            _ => None,
        }),
        Ok(0x10001)
    );
}
