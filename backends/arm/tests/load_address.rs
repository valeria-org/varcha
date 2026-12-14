use varcha_arm::{load::*, *};
use varcha_core::{Error, State};

fn query(word: u32, base: Option<u64>, index: Option<u64>) -> Result<ResolvedAddress, Error> {
    let bytes = word.to_le_bytes();
    let i = decode(A64, &bytes, 0, State::default(), true)?.0;
    resolve_address(&i, base, index)
}

#[test]
fn catalog() {
    assert_eq!(forms().count(), 209);
    for op in forms() {
        let i = op.example().unwrap();
        let result = resolve_address(&i, Some(99), Some(0));
        if op == Op::RPRFM {
            assert_eq!(result, Err(Error::Unsupported));
            let bytes = 0xf8a2_4838u32.to_le_bytes();
            let p = A64.with_extensions(ext::RPRFM);
            let d = decode(p, &bytes, 0, State::default(), true).unwrap().0;
            assert_eq!(resolve_address(&d, Some(100), None).unwrap().address, 100);
            continue;
        }
        let literal = op.code() & 0x3f00_0000 == 0x1800_0000;
        let addr = result.unwrap();
        assert_eq!(addr.address, if literal { 0 } else { 99 }, "{i:?}");
        assert_eq!(
            addr.writeback,
            (i.modifiers & WRITEBACK != 0).then_some((SP, 99))
        );
        if literal {
            assert_eq!(resolve_address(&i, None, None), result);
        } else {
            assert_eq!(resolve_address(&i, None, Some(0)), Err(Error::Context));
        }
    }
}

#[test]
fn extensions_aliases_and_wrap() {
    // LDRSH W8,[X7,W0,SXTW #1]. W0 has register number zero.
    let index = 0x78e0_d8e8;
    assert_eq!(query(index, Some(1), None), Err(Error::Context));
    assert_eq!(
        query(index, Some(1), Some(0x1234_ffff_ffff))
            .unwrap()
            .address,
        u64::MAX
    );
    // W7 aliases X7. The high half of the W7 argument is irrelevant.
    let alias = index | 7 << 16;
    assert_eq!(query(alias, Some(2), None).unwrap().address, 6);
    assert_eq!(
        query(alias, Some(2), Some(0xffff_0000_0002))
            .unwrap()
            .address,
        6
    );
    assert_eq!(query(alias, Some(2), Some(1)), Err(Error::Context));
    // XZR and SP have different identities even with Rn == Rm == 31.
    assert_eq!(query(0xb8bf_fbff, Some(6), None).unwrap().address, 6);
    assert_eq!(query(0x38c0_0400, None, None), Err(Error::Profile));
    assert_eq!(query(0xf83f_d2d6, Some(0), None), Err(Error::Profile));
    assert_eq!(query(0xd503_201f, None, None), Err(Error::Unsupported));
    // LDR literal at IP zero with a negative displacement. No base dependency.
    assert_eq!(
        query(0x58ff_ffe0, None, None).unwrap().address,
        u64::MAX - 3
    );
    // LDPSW post-index counts words. Pre-index accesses the updated address.
    assert_eq!(
        query(0x68e0_03ff, Some(0), None).unwrap(),
        ResolvedAddress {
            address: 0,
            writeback: Some((SP, 0u64.wrapping_sub(256)))
        }
    );
    assert_eq!(
        query(0x69e0_03ff, Some(0), None).unwrap(),
        ResolvedAddress {
            address: 0u64.wrapping_sub(256),
            writeback: Some((SP, 0u64.wrapping_sub(256)))
        }
    );
}

#[test]
fn fp_and_structure_addresses() {
    // LLVM MC. LDR Q2, [X1, W0, SXTW #4] and LDR Q2, #-128.
    let load = 0x3ce0_d822;
    assert_eq!(query(load, Some(1), None), Err(Error::Context));
    assert_eq!(
        query(load, Some(16), Some(0x1234_ffff_ffff))
            .unwrap()
            .address,
        0
    );
    assert_eq!(query(load | 1 << 16, Some(2), None).unwrap().address, 34);
    assert_eq!(query(load | 31 << 16, Some(2), None).unwrap().address, 2);
    assert_eq!(
        query(0x9cff_fc02, None, None).unwrap().address,
        u64::MAX - 127
    );

    // LD1 { V31.16B, V0.16B, V1.16B, V2.16B }, [X1], X0.
    // The full 64-byte list is transferred even for a zero increment.
    let list = 0x4cc0_203f;
    assert_eq!(query(list, Some(7), None), Err(Error::Context));
    for (offset, after) in [(0, 7), (u64::MAX, 6)] {
        assert_eq!(
            query(list, Some(7), Some(offset)),
            Ok(ResolvedAddress {
                address: 7,
                writeback: Some((33, after))
            })
        );
    }
    let alias = list | 1 << 16;
    assert_eq!(
        query(alias, Some(7), None).unwrap().writeback,
        Some((33, 14))
    );
    assert_eq!(query(alias, Some(7), Some(8)), Err(Error::Context));
    // LD2 {V31.H,V0.H}[7], [SP], #4. Two halfwords at the old SP.
    assert_eq!(
        query(0x4dff_5bff, Some(u64::MAX), None),
        Ok(ResolvedAddress {
            address: u64::MAX,
            writeback: Some((SP, 3))
        })
    );
    // LD4R replicates four doublewords into four 128-bit registers.
    assert_eq!(
        query(0x4dff_efff, Some(16), None).unwrap().writeback,
        Some((SP, 48))
    );

    for (w, options) in [
        (load, NO_FP),
        (list, NO_ASIMD),
        (list, NO_FP),
        (0xade0_0000, 0),
    ] {
        let bytes = w.to_le_bytes();
        let mut i = decode(A64.with_options(options), &bytes, 0, State::default(), true)
            .unwrap()
            .0;
        assert!(!i.available);
        let m = effects(&i).unwrap();
        assert_eq!(m.constrained, options == 0);
        for available in [false, true] {
            i.available = available;
            assert_eq!(resolve_address(&i, Some(0), Some(0)), Err(Error::Profile));
        }
    }

    // Ordered lane selectors and unprivileged pairs require their own feature.
    for (w, feature, bytes) in [
        (0x0d41_8400u32, ext::LRCPC3, 8),
        (0xedc0_7be1, ext::LSUI, 32),
    ] {
        let b = w.to_le_bytes();
        let i = decode(A64, &b, 0, State::default(), true).unwrap().0;
        assert_eq!(effects(&i).unwrap().read_bytes, bytes);
        assert_eq!(resolve_address(&i, Some(0), None), Err(Error::Profile));
        let j = decode(A64.with_extensions(feature), &b, 0, State::default(), true)
            .unwrap()
            .0;
        assert!(j.available);
        assert_eq!(effects(&i), effects(&j));
        assert!(resolve_address(&j, Some(0), None).is_ok());
    }
    // LDRAA may authenticate its base. Only nominal effects are available.
    let b = 0xf820_0420u32.to_le_bytes();
    let i = decode(A64.with_options(PAUTH), &b, 0, State::default(), true)
        .unwrap()
        .0;
    assert!(i.available);
    assert_eq!(effects(&i).unwrap().read_bytes, 8);
    assert_eq!(resolve_address(&i, Some(0), None), Err(Error::Unsupported));
}

#[test]
#[ignore = "requires llvm-mc and Python Unicorn"]
fn observed_load_addresses() {
    let output = std::process::Command::new("python")
        .args(["-I", "-B", "tests/load_address/oracle.py"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result = String::from_utf8(output.stdout).unwrap();
    let mut scalar = std::collections::BTreeSet::new();
    let mut vector = std::collections::BTreeSet::new();
    let mut fp_cases = 0;
    let mut structures = 0;
    for row in result.lines() {
        let mut fields = row.splitn(9, ' ');
        let bytes = u32::from_str_radix(fields.next().unwrap(), 16)
            .unwrap()
            .to_be_bytes();
        let [pc, base, index, address, reg, after] =
            core::array::from_fn(|_| fields.next().unwrap().parse::<u64>().unwrap());
        let access = fields.next().unwrap().parse::<i16>().unwrap();
        let asm = fields.next().unwrap();
        let i = decode(A64, &bytes, pc, State::default(), true).unwrap().0;
        assert!(i.available, "{row}");
        let got = resolve_address(&i, Some(base), Some(index)).unwrap();
        assert_eq!(got.address, address, "{row}");
        assert_eq!(
            got.writeback,
            (after != base).then_some((reg as u16, after)),
            "{row}"
        );
        let e = effects(&i).unwrap();
        assert_eq!(
            (i16::from(e.read_bytes), i16::from(e.written_bytes)),
            (access.max(0), (-access).max(0)),
            "{row}"
        );
        // Identify the register bank and addressing registers directly
        // from the LLVM input. Only X1/SP and X0/W0 are used for FP.
        let (op, args) = asm.split_once(' ').unwrap();
        if args.starts_with(['x', 'w']) {
            scalar.insert(i.code);
            continue;
        }
        fp_cases += 1;
        vector.insert(i.code);
        #[cfg(feature = "asm")]
        {
            let copy = simd::assemble(A64, pc, simd::Op::of(&i).unwrap(), i.operands()).unwrap();
            assert_eq!(effects(&copy), Some(e));
            assert_eq!(resolve_address(&copy, Some(base), Some(index)), Ok(got));
            let mut out = [0; 4];
            assert_eq!(encode(&copy, pc, &mut out), Ok(4));
            assert_eq!(out, bytes, "{row}");
        }
        let b = if args.contains("[sp") {
            1 << 31
        } else if args.contains("[x1") {
            2
        } else {
            0
        };
        let off = u32::from(args.contains(", w0") || args.contains(", x0"));
        let writeback = if after == base { 0 } else { b };
        assert_eq!((e.gpr_read, e.gpr_written), (b | off, writeback), "{row}");
        assert!(!e.constrained && !e.prefetch);
        let regs = if args.starts_with('{') {
            structures += 1;
            let count = args.matches('v').count();
            (1 << 31) | ((1 << (count - 1)) - 1)
        } else if op.ends_with('p') {
            12
        } else {
            4
        };
        let masks = simd::effects(&i).unwrap();
        let reads = access < 0 || args.contains("}[");
        assert_eq!(
            masks,
            simd::Effects {
                gpr_read: b | off,
                gpr_written: writeback,
                vector_read: if reads { regs } else { 0 },
                vector_written: if access > 0 { regs } else { 0 },
            },
            "{row}"
        );
    }
    assert_eq!(result.lines().count(), 3022);
    assert_eq!((scalar.len(), vector.len()), (191, 487));
    assert_eq!((fp_cases, structures), (2226, 1616));
}
