#![cfg(feature = "relocate")]
use varcha_core::{Error, Operand, Profile, Result};
use varcha_cpython::{metadata::*, *};

const NOP: &[u8] = &[9, 0];
type Written = (Vec<u8>, Vec<u8>, Vec<u8>);

fn source(profile: Profile, code: &[u8]) -> CodeObject<'_> {
    CodeObject {
        profile,
        code,
        exceptions: Some(&[]),
        locations: Some(&[]),
        first_line: 10,
    }
}

fn edit(src: CodeObject<'_>, cut: core::ops::Range<usize>, insert: &[u8]) -> Result<Written> {
    let mut scratch = vec![0x55; src.splice_scratch(insert.len())?];
    let plan = src.splice(cut, insert, &mut scratch)?;
    let sizes = plan.sizes();
    let mut code = vec![0; sizes.code];
    let mut handlers = vec![0; sizes.exceptions];
    let mut lines = vec![0; sizes.locations];
    plan.write(&mut code, &mut handlers, &mut lines)?;
    let mut scratch = vec![0; code.len().div_ceil(8)];
    validate_code_object(
        src.profile,
        &code,
        Some(&handlers),
        Some(&lines),
        src.first_line,
        &mut scratch,
    )?;
    Ok((code, handlers, lines))
}

fn lines(table: &[u8], len: usize) -> Vec<Option<u32>> {
    let mut result = Vec::new();
    for run in locations(Some(table), len as u64, 10).unwrap() {
        let run = run.unwrap();
        result.resize(run.end as usize / 2, run.position.map(|p| p.line));
    }
    result
}

#[test]
fn cascading_promotions_and_compaction() {
    // At 254 inserted words the backward edge first needs a prefix. Its
    // extra word forces the forward edge from 255 to 256 on a later pass.
    for p in [PY311, PY312] {
        let src = CodeObject {
            exceptions: Some(&[0x80, 2, 2, 3]),
            locations: Some(&[0xe8, 0, 0xe8, 20, 0xe8, 20]),
            ..source(p, &[110, 1, 140, 2, 83, 0])
        };
        for (count, prefix) in [(253, 0), (254, 1), (255, 1), (65531, 1), (65534, 2)] {
            let (code, handlers, positions) = edit(src, 2..2, &NOP.repeat(count)).unwrap();
            let bump = 2 * prefix;
            let back = 2 + bump + count * 2;
            assert_eq!(code.len(), back + bump + 4);
            let f = decode(p, &code, 0, Default::default(), true).unwrap().0;
            let b = decode(p, &code[back..], back as u64, Default::default(), true)
                .unwrap()
                .0;
            let dest = code.len() as u64 - 2;
            assert_eq!(
                (f.opcode_offset, f.operands[0]),
                (bump, Operand::Target(dest))
            );
            assert_eq!((b.opcode_offset, b.operands[0]), (bump, Operand::Target(0)));
            let span = exceptions(Some(&handlers), code.len() as u64)
                .unwrap()
                .next()
                .unwrap()
                .unwrap();
            assert_eq!(
                (span.start, span.end, span.target, span.depth, span.lasti),
                (0, dest, dest, 1, true)
            );
            let got = lines(&positions, code.len());
            assert_eq!(got[..1 + prefix], vec![Some(10); 1 + prefix]);
            assert_eq!(got[1 + prefix..back / 2], vec![None; count]);
            assert_eq!(got[back / 2..got.len() - 1], vec![Some(20); 1 + prefix]);
            assert_eq!(got.last(), Some(&Some(30)));
            let wide = CodeObject {
                code: &code,
                exceptions: Some(&handlers),
                locations: Some(&positions),
                ..src
            };
            let (tiny, ex, pos) = edit(wide, 2 + bump..back, &[]).unwrap();
            assert_eq!(tiny, src.code);
            assert_eq!(ex, src.exceptions.unwrap());
            assert_eq!(lines(&pos, tiny.len()), [Some(10), Some(20), Some(30)]);
        }
    }
}

#[test]
fn handler_endpoint_affinity_and_unresolved_targets() {
    let src = CodeObject {
        exceptions: Some(&[0x81, 2, 3, 1]),
        locations: Some(&[0xeb, 0]),
        ..source(PY311, &[9, 0, 9, 0, 9, 0, 83, 0])
    };
    for (p, expected) in [
        (0, [0x82, 2, 4, 1]),
        (2, [0x82, 2, 4, 1]),
        (4, [0x81, 3, 4, 1]),
        (6, [0x81, 2, 4, 1]),
        (8, [0x81, 2, 3, 1]),
    ] {
        let (code, handlers, positions) = edit(src, p..p, NOP).unwrap();
        assert_eq!(handlers, expected);
        let mut wanted = vec![Some(10); 4];
        wanted.insert(p / 2, None);
        assert_eq!(lines(&positions, code.len()), wanted);
    }
    assert_eq!(edit(src, 6..8, &[]), Err(Error::Context));
    assert_eq!(edit(src, 2..6, &[]), Err(Error::Range));
    assert_eq!(edit(src, 0..4, NOP), Err(Error::Context));
    assert_eq!(edit(src, 4..8, NOP), Err(Error::Context));
    assert_eq!(edit(src, 2..6, NOP).unwrap().1, [0x81, 1, 2, 1]);
    assert_eq!(
        edit(src, 6..8, &[144, 1, 100, 2]).unwrap().1,
        src.exceptions.unwrap()
    );
}

#[test]
fn branch_destinations_cleanup_words_and_self_contained_replacements() {
    for profile in [PY311, PY312] {
        let src = source(profile, &[110, 1, 9, 0, 83, 0]);
        assert_eq!(edit(src, 4..6, &[]), Err(Error::Context));
        assert_eq!(edit(src, 2..6, NOP), Err(Error::Context));
        assert_eq!(edit(src, 4..4, NOP).unwrap().0, [110, 2, 9, 0, 9, 0, 83, 0]);
        assert_eq!(edit(src, 2..4, &[110, 0]), Err(Error::Range));
        let pair = [110, 0, 140, 2];
        assert_eq!(
            edit(src, 2..4, &pair).unwrap().0,
            [110, 2, 110, 0, 140, 2, 83, 0]
        );
        assert_eq!(
            edit(src, 4..6, &pair).unwrap().0,
            [110, 1, 9, 0, 110, 0, 140, 2]
        );
        assert_eq!(
            edit(source(profile, &[140, 0, 83, 0]), 2..2, NOP),
            Err(Error::Range)
        );
        assert_eq!(edit(source(profile, &[]), 0..0, NOP).unwrap().0, NOP);
        assert!(edit(src, 0..6, &[]).unwrap().0.is_empty());
    }
    for (op, cleanup) in [(93, 4), (123, 5)] {
        let bytes = [op, 0, 0, 0, cleanup, 0, 83, 0];
        let src = source(PY312, &bytes);
        assert_eq!(edit(src, 4..6, NOP), Err(Error::Invalid));
        assert_eq!(
            edit(src, 4..6, &[cleanup, 0, 9, 0]).unwrap().0,
            [op, 0, 0, 0, cleanup, 0, 9, 0, 83, 0]
        );
        assert_eq!(
            edit(src, 4..4, NOP).unwrap().0,
            [op, 1, 0, 0, 9, 0, cleanup, 0, 83, 0]
        );
    }
}

#[test]
fn send_growth_respects_the_inlined_return_offset_only_in_312() {
    let src = source(PY312, &[123, 0, 0, 0, 5, 0, 83, 0]);
    let pad = NOP.repeat(65536);
    let (at_limit, ..) = edit(src, 4..4, &pad[2..]).unwrap();
    assert_eq!(&at_limit[..6], &[144, 255, 123, 255, 0, 0]);
    let mut scratch = vec![0; src.splice_scratch(pad.len()).unwrap()];
    assert_eq!(
        src.splice(4..4, &pad, &mut scratch).unwrap_err(),
        Error::Range
    );

    // A widening jump inside SEND can push it past the limit on a later pass.
    let enclosing = source(PY312, &[123, 1, 0, 0, 110, 0, 5, 0, 83, 0]);
    assert_eq!(edit(enclosing, 6..6, &pad[4..]), Err(Error::Range));

    // In 3.11 the interpreter uses JUMPBY(oparg) without a saved frame offset.
    let plain = source(PY311, &[123, 0, 83, 0]);
    let (wider, ..) = edit(plain, 2..2, &pad).unwrap();
    assert_eq!(&wider[..6], &[144, 1, 144, 0, 123, 0]);
}

#[test]
fn physical_cache_boundaries_and_extra_prefixes() {
    let mut code = vec![144, 0, 110, 12, 144, 1, 160, 1];
    code.extend_from_slice(&[0; 20]);
    code.extend_from_slice(&[83, 0]);
    let src = CodeObject {
        locations: Some(&[0xe8, 0, 0xe8, 2, 0xef, 2, 0xeb, 2, 0xe8, 2]),
        ..source(PY311, &code)
    };
    for i in (0..=code.len()).step_by(2) {
        if matches!(i, 0 | 4 | 28 | 30) {
            assert_eq!(edit(src, i..i, &[]).unwrap().0, code);
        } else {
            assert_eq!(edit(src, i..i, NOP), Err(Error::Context));
        }
    }
    let (grown, _, pos) = edit(src, 4..4, NOP).unwrap();
    assert_eq!(&grown[..6], &[144, 0, 110, 13, 9, 0]);
    let mut expected = lines(src.locations.unwrap(), code.len());
    expected.insert(2, None);
    assert_eq!(lines(&pos, grown.len()), expected);
    let (tiny, _, pos) = edit(src, 4..28, &[]).unwrap();
    assert_eq!(tiny, [144, 0, 110, 0, 83, 0]);
    assert_eq!(lines(&pos, tiny.len()), [Some(10), Some(11), Some(14)]);
}

#[test]
fn baseline_context_and_atomic_writes() {
    let src = CodeObject {
        exceptions: Some(&[0x80, 1, 1, 0]),
        locations: Some(&[0x81, 1]),
        ..source(PY311, &[9, 0, 83, 0])
    };
    for profile in [PY311_ADAPTIVE, PY312_ADAPTIVE] {
        assert_eq!(
            edit(CodeObject { profile, ..src }, 0..0, NOP),
            Err(Error::Context)
        );
    }
    for v in [
        CodeObject {
            locations: None,
            ..src
        },
        CodeObject {
            exceptions: None,
            ..src
        },
    ] {
        assert_eq!(edit(v, 0..0, NOP), Err(Error::Context));
    }
    assert_eq!(edit(src, 1..2, NOP), Err(Error::Alignment));
    assert_eq!(edit(src, 0..6, NOP), Err(Error::Range));
    assert_eq!(edit(src, 0..2, &[144, 1]), Err(Error::Truncated));
    assert_eq!(edit(src, 0..2, &[116, 0]), Err(Error::Truncated));
    let needed = src.splice_scratch(2).unwrap();
    assert_eq!(
        src.splice(2..2, NOP, &mut vec![0; needed - 1]).unwrap_err(),
        Error::Scratch(needed)
    );
    let mut scratch = vec![0; needed];
    let plan = src.splice(2..2, NOP, &mut scratch).unwrap();
    let sizes = plan.sizes();
    assert_eq!(
        sizes,
        SpliceSizes {
            code: 6,
            exceptions: 4,
            locations: 5
        }
    );
    for (a, b, c, n) in [(5, 4, 5, 6), (6, 3, 5, 4), (6, 4, 4, 5)] {
        let (mut code, mut ex, mut pos) = ([0x55; 6], [0x55; 4], [0x55; 5]);
        assert_eq!(
            plan.write(&mut code[..a], &mut ex[..b], &mut pos[..c]),
            Err(Error::Capacity(n))
        );
        assert_eq!((code, ex, pos), ([0x55; 6], [0x55; 4], [0x55; 5]));
    }
}
