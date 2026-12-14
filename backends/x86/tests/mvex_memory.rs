//! Intel 327364-001, ch. 6. Only the Varcha queries execute.
use varcha_core::{Error, Instruction};
use varcha_x86::{MvexMemoryContext::*, Register as R, *};

fn decode(raw: &[u8]) -> Instruction<'_> {
    let (i, _) = decode_fields(KNIGHTS_CORNER, raw, 0, true).unwrap();
    assert_eq!(i.bytes, raw);
    i
}

#[test]
fn tuple_conversion_and_immediate_selection() {
    for (bytes, mask, bits, active) in [
        // UINT8, broadcast one, broadcast four, and the two values used by 233.
        (
            &[0x62, 0xf1, 0x48, 0x4b, 0x58, 0x50, 1][..],
            0x1040,
            8,
            0x1040,
        ),
        (&[0x62, 0xf1, 0x48, 0x1b, 0x58, 0x50, 1], 0x8000, 32, 1),
        (&[0x62, 0xf1, 0x48, 0x2b, 0x58, 0x50, 1], 0x8010, 32, 9),
        (&[0x62, 0xf2, 0x49, 0x0d, 0xa4, 0x50, 1], 0x420, 32, 0x330),
        (&[0x62, 0xf2, 0x49, 0x2d, 0xb4, 0x50, 1], 0x420, 32, 3),
        // VALIGND takes a suffix of memory then a prefix of the register.
        (&[0x62, 0xf3, 0x49, 0x0d, 3, 0x50, 1, 0xfa], 0xc1, 32, 0x400),
        // VPSHUFD repeats one dword in each block. VPERMF32X4 repeats one block.
        (
            &[0x62, 0xf1, 0x79, 0x0d, 0x70, 0x50, 1, 0],
            0x408,
            32,
            0x101,
        ),
        (&[0x62, 0xf3, 0x79, 0x0d, 7, 0x50, 1, 0], 0x408, 32, 12),
        // CVTPS2PD reads up to eight 32-bit elements.
        (&[0x62, 0xf1, 0x78, 0x0b, 0x5a, 0x50, 1], 0x180, 32, 0x80),
    ] {
        let i = decode(bytes);
        let got = masked_memory_use(&i, mask).unwrap();
        assert_eq!(
            (got.element_bits, got.active),
            (bits, active),
            "{}",
            i.mnemonic
        );
        assert_eq!(masked_memory_use(&i, 0).unwrap().active, 0);
        #[cfg(feature = "encode")]
        {
            let form = knc_form(&i).unwrap();
            let built = form
                .build(KNIGHTS_CORNER, i.operands(), mvex_options(&i).unwrap())
                .unwrap();
            assert_eq!(masked_memory_use(&built, mask), Ok(got));
        }
    }
}

#[test]
fn split_stream_uses_packed_positions_after_conversion() {
    for (pp, sss, size, lanes) in [
        (0x78, 4, 1u64, 16),
        (0x79, 3, 2, 16),
        (0x78, 0, 4, 16),
        (0xf9, 0, 8, 8),
    ] {
        let mut bytes = [0x62, 0xf2, pp, (sss << 4) | 11, 0xd1, 0x50, 1];
        // Encode the high pointer exactly 64 bytes above the low one.
        let mut upper = bytes;
        upper[4] += 4;
        upper[6] += 64 / size as u8;
        let lo = decode(&bytes);
        let hi = decode(&upper);
        assert_eq!(masked_memory_use(&lo, 1), Err(Error::Context));
        assert_eq!(masked_memory_use(&hi, 0).unwrap().active, 0);
        if size > 1 {
            assert_eq!(
                mvex_masked_memory_use(&hi, 1, &StreamOrigin(1)),
                Err(Error::Alignment)
            );
        }
        for start in (0..64).step_by(size as usize) {
            for mask in [0u64, 1, 0x8421, 0xffff, u64::MAX] {
                let low = mvex_masked_memory_use(&lo, mask, &StreamOrigin(start)).unwrap();
                let high = mvex_masked_memory_use(&hi, mask, &StreamOrigin(start)).unwrap();
                assert_eq!(low.memory, high.memory);
                assert_eq!(low.memory.memory.displacement, size as i64);
                assert_eq!(low.element_bits as u64, size * 8);
                let mut expected = [0u64; 2];
                let mut stream = 0;
                for lane in 0..lanes {
                    if mask & (1 << lane) != 0 {
                        let line = (start + stream * size) / 64;
                        expected[line as usize] |= 1 << stream;
                        stream += 1;
                    }
                }
                assert_eq!([low.active, high.active], expected);
            }
        }
        bytes[3] = 8;
        assert_eq!(
            masked_memory_use(&decode(&bytes), 1),
            Err(Error::Unsupported)
        );
    }
}

#[test]
fn observed_gather_and_scatter_progress() {
    for op in [0x90, 0x92, 0xa0, 0xa2] {
        let raw = [0x62, 0xf2, 0xf9, 0x0b, op, 0x54, 0xa1, 1];
        let i = decode(&raw);
        assert_eq!(masked_memory_use(&i, 6), Err(Error::Context));
        assert_eq!(masked_memory_use(&i, 0xff00).unwrap().active, 0);
        assert_eq!(masked_memory_use(&i, 0x8100_0004).unwrap().active, 4);
        for residual in [1, 2, 3, 5, 6, 0x100] {
            assert_eq!(
                mvex_masked_memory_use(&i, 6, &RemainingMask(residual)),
                Err(Error::Operand)
            );
        }
        let one = mvex_masked_memory_use(&i, 0xffff_0006, &RemainingMask(4)).unwrap();
        assert_eq!(
            (one.element_bits, one.memory.vsib_bits, one.active),
            (64, 32, 2)
        );
        assert_eq!(
            one.memory.effective_address(1, |r, n, w| match (r, n, w) {
                (R::RCX, 0, 0) => Some(0x100),
                (r, 1, 32) if r == R::zmm(4).unwrap() => Some(0xffff_fffe),
                _ => None,
            }),
            Ok(0x100)
        );
        assert_eq!(
            mvex_masked_memory_use(&i, 6, &RemainingMask(0))
                .unwrap()
                .active,
            6
        );
        assert_eq!(
            mvex_masked_memory_use(&i, 0, &RemainingMask(1)),
            Err(Error::Operand)
        );
    }
}

#[test]
fn index_vector_and_rejections() {
    let mut i = decode(&[0x62, 0xf2, 0x49, 0x0d, 0x36, 0x50, 1]);
    let mut indices = [u32::MAX; 16];
    indices[15] = 0x1000_0002;
    let input = PermuteIndices(indices);
    assert_eq!(
        mvex_masked_memory_use(&i, 0x8003, &input).unwrap().active,
        0x8004
    );
    assert_eq!(masked_memory_use(&i, 0).unwrap().active, 0);
    assert_eq!(masked_memory_use(&i, 1), Err(Error::Context));
    assert_eq!(
        mvex_masked_memory_use(&i, 0, &StreamOrigin(0)),
        Err(Error::Operand)
    );
    i.profile = DEFAULT;
    assert_eq!(mvex_masked_memory_use(&i, 1, &input), Err(Error::Profile));
    let regular = decode_fields(DEFAULT, &[0x62, 0xf1, 0x4c, 0x9d, 0x58, 0x50, 1], 0, true)
        .unwrap()
        .0;
    assert_eq!(
        mvex_masked_memory_use(&regular, 1, &input),
        Err(Error::Operand)
    );
    for op in [0xc6, 0xb0] {
        let raw = [0x62, 0xf2, 0x79, 0x0b, op, 0x54, 0xa1, 1];
        assert_eq!(masked_memory_use(&decode(&raw), 1), Err(Error::Unsupported));
    }
}
