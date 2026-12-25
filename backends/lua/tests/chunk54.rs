use varcha_core::Error;
use varcha_lua::chunk54::*;
use varcha_lua::{BIG_ENDIAN, DEFAULT};

fn sample(big: bool) -> Vec<u8> {
    let mut bytes = b"\x1bLua\x54\0\x19\x93\r\n\x1a\n\x04\x08\x08".to_vec();
    let int = 0x5678i64;
    let float = 370.5f64;
    bytes.extend(if big {
        int.to_be_bytes()
    } else {
        int.to_le_bytes()
    });
    bytes.extend(if big {
        float.to_be_bytes()
    } else {
        float.to_le_bytes()
    });
    bytes.extend([0, 0x80, 0x80, 0x80, 0, 0, 2, 0x82]);
    for op in [3u32, 72] {
        bytes.extend(if big {
            op.to_be_bytes()
        } else {
            op.to_le_bytes()
        });
    }
    bytes.extend([0x81, 3]);
    bytes.extend(if big {
        (-41i64).to_be_bytes()
    } else {
        (-41i64).to_le_bytes()
    });
    bytes.extend([
        0x80, 0x80, 0x82, 1, 0x80, 0x81, 0x81, 0x01, 0xad, 0x81, 0x82, b'x', 0x80, 0x82, 0x80,
    ]);
    bytes
}

#[test]
fn delta_lines_stay_within_the_lua_integer_range() {
    let mut bytes = sample(false);
    bytes[60] = 0xff;
    assert!(matches!(Chunk::parse(&bytes), Err(Error::Range)));
    // The 5.4 loader's strict varint bound excludes the top 128
    // line numbers. Reach the signed limit using two deltas.
    bytes.splice(60..66, [127, 2, 0x80]);
    bytes.splice(33..35, [7, 127, 127, 126, 255].repeat(2));
    assert!(matches!(Chunk::parse(&bytes), Err(Error::Range)));
    bytes[69] = 1;
    let c = Chunk::parse(&bytes).unwrap();
    let p = c.prototype(0).unwrap();
    assert_eq!(
        p.word_lines().collect::<Vec<_>>(),
        [Ok(Some(i32::MAX as usize - 1)), Ok(Some(i32::MAX as usize))]
    );
}

#[test]
fn headers_anchors_and_bounds() {
    for big in [true, false] {
        let bytes = sample(big);
        for n in 0..bytes.len() {
            assert!(Chunk::parse(&bytes[..n]).is_err(), "accepted {n} bytes");
        }
        let chunk = Chunk::parse(&bytes).unwrap();
        assert_eq!(
            chunk.profile(),
            DEFAULT.with_options(if big { BIG_ENDIAN } else { 0 })
        );
        assert_eq!(chunk.prototype_count(), 1);
        assert!(matches!(chunk.prototype(1), Err(Error::Range)));
        let p = chunk.prototype(0).unwrap();
        assert_eq!(p.constants().collect::<Vec<_>>(), [Constant::Integer(-41)]);
        assert_eq!(p.code_offset, 39);
        assert_eq!(p.line(0), Ok(Some(1)));
        assert_eq!(p.line(4), Ok(Some(173)));
        assert_eq!(p.line(3), Err(Error::Alignment));
        assert_eq!(p.line(8), Err(Error::Range));
        assert_eq!(p.local_count, 1);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(matches!(Chunk::parse(&trailing), Err(Error::Invalid)));
        for offset in [0, 4, 5, 8, 12, 15, 23, 31, 37, 38, 47, 48, 59, 61, 63, 69] {
            let mut damaged = bytes.clone();
            damaged[offset] ^= if offset == 37 { 2 } else { 0xff };
            assert!(
                Chunk::parse(&damaged).is_err(),
                "accepted damage at {offset}"
            );
        }
    }
}

#[test]
fn invalid_code_references() {
    let bytes = sample(false);
    let p = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
    for word in [
        3 | (1 << 15), // K1
        3 | (2 << 7),  // R2
        4,             // LOADKX without EXTRAARG
        9,             // missing upvalue
        79,            // missing child
        34,            // ADD without MMBIN
        46,            // orphan MMBIN
        66,            // TEST without JMP
        56,            // invalid branch
        82u32,         // orphan EXTRAARG
    ] {
        let code = [word.to_le_bytes(), 71u32.to_le_bytes()].concat();
        assert!(p.check_code(&code).is_err(), "accepted {word}");
    }
    let code = [56u32 | (0x1000000 << 7), 19, 82, 71]
        .map(u32::to_le_bytes)
        .concat();
    assert_eq!(p.check_code(&code), Err(Error::Context));
}

#[cfg(feature = "encode")]
#[test]
fn supplied_locations_validate_names_lifetimes_and_line_deltas() {
    use varcha_lua::chunk::Local;
    for big in [false, true] {
        let bytes = sample(big);
        let chunk = Chunk::parse(&bytes).unwrap();
        let p = chunk.prototype(0).unwrap();
        let local = Local {
            name: Some(b"x"),
            start: 0,
            end: 8,
        };
        let mut out = [0xaa; 200];
        let lines = [1, 173];
        let invalid = [
            (
                Local {
                    name: None,
                    ..local
                },
                Error::Context,
            ),
            (Local { start: 2, ..local }, Error::Alignment),
            (Local { end: 12, ..local }, Error::Range),
            (
                Local {
                    start: 8,
                    end: 4,
                    ..local
                },
                Error::Range,
            ),
        ];
        for (bad, err) in invalid {
            assert_eq!(
                chunk.rewrite_with_debug(0, p.code, &lines, &[bad], &mut out),
                Err(err)
            );
        }
        let unordered = [Local { start: 4, ..local }, local];
        assert_eq!(
            chunk.rewrite_with_debug(0, p.code, &lines, &unordered, &mut out),
            Err(Error::Range)
        );
        assert_eq!(
            chunk.rewrite_with_debug(0, p.code, &[1], &[local], &mut out),
            Err(Error::Context)
        );
        for bad in [i32::MAX as usize - 127, i32::MAX as usize, usize::MAX] {
            assert_eq!(
                chunk.rewrite_with_debug(0, p.code, &[1, bad], &[local], &mut out),
                Err(Error::Range)
            );
        }
        assert_eq!(
            chunk.rewrite_with_debug(0, p.code, &lines, &[local], &mut out[..8]),
            Err(Error::Capacity(bytes.len()))
        );
        assert_eq!(out, [0xaa; 200]);
        let n = chunk
            .rewrite_with_debug(0, p.code, &lines, &[local], &mut out)
            .unwrap();
        assert_eq!(&out[..n], bytes);
        // A -127 delta fits, a -128 delta requires a new absolute anchor.
        for (last, stream) in [
            (1, &[0x80, 0x81, 0x81, 0x80, 1, 0x80][..]),
            (0, &[0x80, 0x80, 0x82, 0x80, 1, 0x80, 0x81, 0x80][..]),
        ] {
            let n = chunk
                .rewrite_with_debug(0, p.code, &[128, last], &[], &mut out)
                .unwrap();
            assert_eq!(&out[60..n - 2], stream);
            let p = Chunk::parse(&out[..n]).unwrap().prototype(0).unwrap();
            assert_eq!(p.line(4), Ok(Some(last)));
        }
        let mut stripped = [0; 128];
        let n = chunk
            .rewrite(0, p.code, DebugPolicy::DropLocations, &mut stripped)
            .unwrap();
        let stripped = Chunk::parse(&stripped[..n]).unwrap();
        let n = stripped
            .rewrite_with_debug(0, p.code, &lines, &[local], &mut out)
            .unwrap();
        assert_eq!(&out[..n], bytes);
    }
}

#[cfg(feature = "relocate")]
#[test]
fn remapped_anchors_and_scope_cuts_are_atomic() {
    use varcha_lua::chunk::Local;
    for big in [false, true] {
        let bytes = sample(big);
        let chunk = Chunk::parse(&bytes).unwrap();
        let mut scratch = [0; 1024];
        let mut out = [0xaa; 2048];
        let body = [0; 4 * 129];
        let lines = [1; 129];
        assert_eq!(
            chunk.splice_with_debug(0, 4..4, &body, &lines, &mut [], &mut out),
            Err(Error::Scratch(524))
        );
        assert_eq!(
            chunk.splice_with_debug(0, 4..4, &body, &[], &mut scratch, &mut out),
            Err(Error::Context)
        );
        let Err(Error::Capacity(wanted)) =
            chunk.splice_with_debug(0, 4..4, &body, &lines, &mut scratch, &mut [])
        else {
            panic!("expected an exact size")
        };
        assert_eq!(
            chunk.splice_with_debug(0, 4..4, &body, &lines, &mut scratch, &mut out[..wanted - 1]),
            Err(Error::Capacity(wanted))
        );
        assert_eq!(out, [0xaa; 2048]);
        let n = chunk
            .splice_with_debug(0, 4..4, &body, &lines, &mut scratch, &mut out)
            .unwrap();
        assert_eq!(n, wanted);
        let written = Chunk::parse(&out[..n]).unwrap();
        let p = written.prototype(0).unwrap();
        assert_eq!(p.code_offset, 40);
        assert_eq!(p.line(512), Ok(Some(1)));
        assert_eq!(p.line(520), Ok(Some(173)));
        assert_eq!(p.locals().next().unwrap().end, 524);
        let mut small = [0; 128];
        let n = written
            .splice_with_debug(0, 4..520, &[], &[], &mut scratch, &mut small)
            .unwrap();
        assert_eq!(&small[..n], bytes);

        let p = chunk.prototype(0).unwrap();
        let locals = [
            Local {
                name: Some(b"x"),
                start: 0,
                end: 4,
            },
            Local {
                name: Some(b"y"),
                start: 4,
                end: 8,
            },
        ];
        let n = chunk
            .rewrite_with_debug(0, p.code, &[1, 173], &locals, &mut small)
            .unwrap();
        let named = Chunk::parse(&small[..n]).unwrap();
        out.fill(0xaa);
        assert_eq!(
            named.splice_with_debug(0, 0..8, &p.code[4..], &[5], &mut scratch, &mut out),
            Err(Error::Context)
        );
        assert_eq!(out, [0xaa; 2048]);
        let n = named
            .splice_with_debug(0, 4..4, &[0; 4], &[32], &mut scratch, &mut out)
            .unwrap();
        let new = Chunk::parse(&out[..n]).unwrap().prototype(0).unwrap();
        assert_eq!(
            new.locals().collect::<Vec<_>>(),
            [
                locals[0],
                Local {
                    end: 12,
                    ..locals[1]
                }
            ]
        );
        assert_eq!(
            new.word_lines().collect::<Vec<_>>(),
            [Ok(Some(1)), Ok(Some(32)), Ok(Some(173))]
        );
        let n = named
            .rewrite_with_debug(0, &p.code[4..], &[5], &locals[..1], &mut out)
            .unwrap();
        assert_eq!(
            Chunk::parse(&out[..n])
                .unwrap()
                .prototype(0)
                .unwrap()
                .local_count,
            1
        );
    }
}

#[cfg(feature = "encode")]
#[test]
fn replace_code_and_retain_or_remove_pc_records() {
    use DebugPolicy::*;
    let bytes = sample(false);
    let chunk = Chunk::parse(&bytes).unwrap();
    let p = chunk.prototype(0).unwrap();
    let mut out = [0xaa; 640];
    let code = [5u32.to_le_bytes(), 72u32.to_le_bytes()].concat();
    assert_eq!(
        chunk.rewrite(0, &code, Preserve, &mut out[..8]),
        Err(Error::Capacity(bytes.len()))
    );
    assert_eq!(out, [0xaa; 640]);
    let n = chunk.rewrite(0, &code, Preserve, &mut out).unwrap();
    assert_eq!(n, bytes.len());
    let updated = Chunk::parse(&out[..n]).unwrap().prototype(0).unwrap();
    assert_eq!(updated.code, code);
    assert_eq!(updated.line(4), p.line(4));
    let long = [0u32; 128].map(u32::to_le_bytes).concat();
    let long = [long.as_slice(), &71u32.to_le_bytes()].concat();
    assert_eq!(
        chunk.rewrite(0, &long, Preserve, &mut out),
        Err(Error::Context)
    );
    let n = chunk.rewrite(0, &long, DropLocations, &mut out).unwrap();
    let stripped = Chunk::parse(&out[..n]).unwrap();
    let body = stripped.prototype(0).unwrap();
    assert_eq!(body.code_offset, p.code_offset + 1);
    assert_eq!(body.code, long);
    assert_eq!(body.line(4), Ok(None));
    assert_eq!(body.local_count, 0);
    assert_eq!(body.constants().next(), p.constants().next());
    let mut smaller = [0; 128];
    let n = stripped.rewrite(0, p.code, Preserve, &mut smaller).unwrap();
    let reloaded = Chunk::parse(&smaller[..n]).unwrap().prototype(0).unwrap();
    assert_eq!(reloaded.code, p.code);
}

#[test]
fn linked_arithmetic_checks_arguments_and_constant_kinds() {
    use varcha_lua::arithmetic::{Input, Operation};
    for big in [false, true] {
        let bytes = sample(big);
        let chunk = Chunk::parse(&bytes).unwrap();
        let mut p = chunk.prototype(0).unwrap();
        let words = |code: &[u32]| {
            code.iter()
                .flat_map(|w| {
                    if big {
                        w.to_be_bytes()
                    } else {
                        w.to_le_bytes()
                    }
                })
                .collect::<Vec<_>>()
        };
        // BANDK 1 0 0, MMBINK 0 0 13 1, RETURN1 1
        let fast = 29 | (1 << 7);
        let slow = 48 | (13 << 24) | (1 << 15);
        let code = words(&[fast, slow, 200]);
        p.code = &code;
        p.check_code(&code).unwrap();
        let pair = p.arithmetic(0).unwrap();
        assert_eq!(pair.operation, Operation::Band);
        assert_eq!(
            (pair.left, pair.right),
            (Input::Constant(0), Input::Register(0))
        );
        assert_eq!(pair.destination, 1);
        assert_eq!(p.arithmetic(4), Err(Error::Operand));
        assert_eq!(p.arithmetic(2), Err(Error::Alignment));
        for bad in [slow | 128, slow ^ (1 << 24), slow | (1 << 16), slow | 1] {
            assert!(p.check_code(&words(&[fast, bad, 200])).is_err());
        }
        let jump = 56 | (0x1000000 << 7);
        assert_eq!(
            p.check_code(&words(&[jump, fast, slow, 200])),
            Err(Error::Context)
        );
        assert_eq!(
            p.check_code(&words(&[6, fast, slow, 200])),
            Err(Error::Context)
        );

        // Replace the same constant's integer tag by float in the input.
        let mut float = bytes.clone();
        float[p.code_offset + 9] = 19;
        let q = Chunk::parse(&float).unwrap().prototype(0).unwrap();
        assert!(matches!(q.constants().next(), Some(Constant::Number(_))));
        assert_eq!(q.check_code(&code), Err(Error::Context));
        q.check_code(&words(&[22, 48 | (6 << 24), 71])).unwrap();
        #[cfg(feature = "encode")]
        {
            let mut out = [0xaa; 100];
            let bad = words(&[fast, slow ^ 128, 200]);
            assert_eq!(
                chunk.rewrite(0, &bad, DebugPolicy::DropLocations, &mut out),
                Err(Error::Context)
            );
            assert_eq!(out, [0xaa; 100]);
            #[cfg(feature = "relocate")]
            {
                assert_eq!(p.splice(4..4, &[0; 4], &mut out), Err(Error::Context));
                assert_eq!(p.splice(0..8, &bad[..8], &mut out), Err(Error::Context));
            }
        }
    }
}

#[test]
fn matched_loops_require_consistent_bases_targets_and_frame_space() {
    use varcha_lua::chunk::ForKind;
    for big in [false, true] {
        let bytes = sample(big);
        let mut p = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
        let words = |code: &[u32]| {
            code.iter()
                .flat_map(|w| {
                    if big {
                        w.to_be_bytes()
                    } else {
                        w.to_le_bytes()
                    }
                })
                .collect::<Vec<_>>()
        };
        // Empty and single-word loop bodies. All bases are register 1.
        let a = 1 << 7;
        let prep = 74 | a | (1 << 15);
        let step = 73 | a | (2 << 15);
        let call = 76 | a | (2 << 24);
        let update = 77 | a | (3 << 15);
        let numeric = words(&[prep, 0, step, 71]);
        let generic = words(&[prep + 1, 0, call, update, 71]);
        p.stack_size = 8;
        for (code, kind, exit, required) in [
            (&numeric, ForKind::Numeric, 12, 5),
            (&generic, ForKind::Generic { results: 2 }, 16, 8),
        ] {
            p.code = code;
            p.check_code(code).unwrap();
            let info = p.for_loop(0).unwrap();
            assert_eq!(
                (info.kind, info.base, info.body, info.step, info.exit),
                (kind, 1, 4, 8, exit)
            );
            assert_eq!(info.registers(), 1..required);
            assert_eq!(p.for_loop(8), Ok(info));
            assert_eq!(p.for_loop(exit - 4), Ok(info));
            assert_eq!(p.for_loop(4), Err(Error::Operand));
            let mut small = p;
            small.stack_size = required as u8 - 1;
            assert_eq!(small.check_code(code), Err(Error::Range));
            #[cfg(feature = "relocate")]
            {
                let mut scratch = [0; 32];
                for (start, end, insert, delta) in [
                    (4, 4, 4, 1),
                    (4, 8, 0, -1),
                    (8, 8, 4, 1),
                    (exit, exit, 4, 0),
                ] {
                    let new = p
                        .splice(start..end, &[0; 4][..insert], &mut scratch)
                        .unwrap();
                    let mut moved = p;
                    moved.code = new;
                    let updated = moved.for_loop(0).unwrap();
                    assert_eq!(updated.body, 4);
                    assert_eq!(
                        updated.step,
                        info.step.checked_add_signed(delta * 4).unwrap()
                    );
                    assert_eq!(updated.exit, exit.checked_add_signed(delta * 4).unwrap());
                    let branch = moved.instruction(updated.exit - 4).unwrap();
                    assert_eq!(branch.operands[1], varcha_core::Operand::Target(4));
                }
                if kind != ForKind::Numeric {
                    assert_eq!(p.splice(12..12, &[0; 4], &mut scratch), Err(Error::Context));
                }
                assert!(p.splice(0..4, &[], &mut scratch).is_err());
                assert!(p.splice(8..exit, &[], &mut scratch).is_err());
            }
        }
        for bad in [
            &[prep, 0, step ^ a, 71][..],
            &[prep, 0, step - (1 << 15), 71],
            &[prep + 1, 0, call ^ a, update, 71],
            &[prep + 1, 0, call, update ^ a, 71],
            &[prep + 1, 0, 76 | a, update, 71],
            &[prep + 1, 0, 76 | a | (4 << 24), update, 71],
            &[prep + 1, 0, call, update - (1 << 15), 71],
            &[prep + 1, 56 | (0x1000000 << 7), call, update, 71],
            &[prep + 1, 6, call, update, 71],
        ] {
            assert!(p.check_code(&words(bad)).is_err(), "{bad:x?}");
        }
    }
}

#[test]
fn open_top_chains_are_indivisible() {
    for big in [true, false] {
        let bytes = sample(big);
        let mut p = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
        let words = |code: &[u32]| {
            code.iter()
                .flat_map(|w| {
                    if big {
                        w.to_be_bytes()
                    } else {
                        w.to_le_bytes()
                    }
                })
                .collect::<Vec<_>>()
        };
        p.vararg = true;
        // VARARGPREP, VARARG -> CALL -> TAILCALL -> RETURN, fixed VARARG,
        // CALL -> SETLIST, RETURN0. TAILCALL has a nonzero C in this frame.
        let produce = 68 | 1 << 16;
        let tail = 69 | 1 << 24;
        let code = words(&[81, 80, 68, tail, 70, 80 | 2 << 24, produce, 78, 71]);
        p.code = &code;
        p.check_code(&code).unwrap();
        for bad in [
            [81, 80, 0, 70, 71],
            [81, 0, tail, 70, 71],
            [81, 80, tail, 0, 71],
            [81, 80, 68 | 1 << 24, 70, 71],
            [81, 56 | 0x1000000 << 7, produce, 70, 71],
            [81, 6, produce, 70, 71],
        ] {
            assert_eq!(p.check_code(&words(&bad)), Err(Error::Context));
        }
        #[cfg(feature = "relocate")]
        {
            let mut scratch = [0; 48];
            for cut in [8, 12, 16, 28] {
                assert_eq!(
                    p.splice(cut..cut, &[0; 4], &mut scratch),
                    Err(Error::Context)
                );
            }
            // Even a replacement with an identical open consumer cannot cut a chain.
            assert_eq!(
                p.splice(8..12, &code[8..12], &mut scratch),
                Err(Error::Context)
            );
            let moved = p.splice(4..20, &[], &mut scratch).unwrap();
            assert_eq!(moved, [&code[..4], &code[20..]].concat());
        }
    }
}

#[test]
#[ignore = "set VARCHA_LUA_FIXTURES to the fLUA compiler fixture directory"]
fn compiler_chunks() {
    use std::{fs, path::PathBuf};
    use varcha_lua::{RAW_WORDS, decode};
    let root = PathBuf::from(std::env::var_os("VARCHA_LUA_FIXTURES").unwrap());
    let bytes = fs::read(root.join("common54.luac")).unwrap();
    let packed = fs::read(root.join("common54-stripped.luac")).unwrap();
    let listing = fs::read_to_string(root.join("common54.listing")).unwrap();
    let mut rows = listing.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let pc = fields.next()?.parse::<usize>().ok()?;
        let source = fields
            .next()?
            .strip_prefix('[')?
            .strip_suffix(']')?
            .parse::<usize>()
            .ok()?;
        Some((pc, source, fields.next()?))
    });
    let chunk = Chunk::parse(&bytes).unwrap();
    let stripped = Chunk::parse(&packed).unwrap();
    assert_eq!(chunk.prototype_count(), 3);
    assert_eq!(stripped.prototype_count(), 3);
    for (n, (words, slots, constants, captures, locals)) in
        [(18, 7, 4, 1, 4), (31, 10, 3, 4, 13), (8, 5, 0, 2, 1)]
            .into_iter()
            .enumerate()
    {
        let p = chunk.prototype(n).unwrap();
        let s = stripped.prototype(n).unwrap();
        assert_eq!(p.parent, n.checked_sub(1));
        assert_eq!(p.source, Some(&b"@common.lua"[..]));
        assert_eq!(s.source, None);
        assert_eq!(p.code, s.code);
        assert_eq!(p.code.len(), words * 4);
        assert_eq!(p.stack_size, slots);
        assert_eq!(p.constants().count(), constants);
        assert_eq!(p.upvalues.len(), captures * 3);
        assert_eq!(p.local_count, locals);
        assert_eq!(p.named_upvalues, captures);
        assert_eq!(s.local_count + s.named_upvalues, 0);
        #[cfg(feature = "relocate")]
        for &cut in [&[64][..], &[112, 116], &[]][n] {
            for proto in [&p, &s] {
                assert_eq!(
                    proto.splice(cut..cut, &[0; 4], &mut [0; 500]),
                    Err(Error::Context)
                );
            }
        }
        for word in 0..words {
            let (pc, source, name) = rows.next().unwrap();
            assert_eq!(pc, word + 1);
            let ip = word * 4;
            assert_eq!(p.line(ip), Ok(Some(source)));
            assert_eq!(s.line(ip), Ok(None));
            let (i, _) = decode(
                chunk.profile().with_options(RAW_WORDS),
                &p.code[ip..],
                ip as u64,
                Default::default(),
                true,
            )
            .unwrap();
            assert_eq!(i.mnemonic, name);
        }
        #[cfg(feature = "encode")]
        {
            let mut out = vec![0; bytes.len() + 4];
            let size = chunk
                .rewrite(n, p.code, DebugPolicy::Preserve, &mut out)
                .unwrap();
            assert_eq!(&out[..size], bytes);
            let extended = [p.code, &71u32.to_le_bytes()].concat();
            let size = chunk
                .rewrite(n, &extended, DebugPolicy::DropLocations, &mut out)
                .unwrap();
            let edited = Chunk::parse(&out[..size]).unwrap();
            for index in 0..3 {
                let old = chunk.prototype(index).unwrap();
                let new = edited.prototype(index).unwrap();
                assert_eq!(old.upvalues, new.upvalues);
                assert_eq!(old.named_upvalues, new.named_upvalues);
                if n == index {
                    assert_eq!(new.code, extended);
                    assert_eq!(new.line(0), Ok(None));
                } else {
                    assert_eq!(old.code, new.code);
                    assert_eq!(old.line(0), new.line(0));
                }
            }
        }
    }
    assert!(rows.next().is_none());
    let bytes = fs::read(root.join("numbers54.luac")).unwrap();
    let p = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
    let mut values = p.constants();
    assert_eq!(values.next(), Some(Constant::Number(1.25)));
    assert_eq!(values.next(), Some(Constant::String(b"short")));
    assert_eq!(values.next(), Some(Constant::String(&[b'.'; 321])));
}

#[test]
fn span_boundaries_54() {
    for big in [true, false] {
        let bytes = sample(big);
        let mut p = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
        p.stack_size = 7;
        p.vararg = true;
        let abc = |op: u32, a: u32, b: u32, c: u32| op | a << 7 | b << 16 | c << 24;
        let linked = |word: u32, end: u32| {
            let code = [81, word, end]
                .map(if big {
                    u32::to_be_bytes
                } else {
                    u32::to_le_bytes
                })
                .concat();
            p.check_code(&code)
        };
        let check = |word| linked(word, 71);
        for (ok, bad) in [
            (abc(8, 3, 3, 0), abc(8, 3, 4, 0)),
            (abc(20, 5, 0, 0), abc(20, 6, 0, 0)),
            (abc(53, 3, 4, 0), abc(53, 3, 5, 0)),
            (abc(68, 3, 4, 1), abc(68, 3, 5, 1)),
            (abc(68, 3, 1, 5), abc(68, 3, 1, 6)),
            (abc(70, 3, 5, 1), abc(70, 3, 6, 1)),
            (abc(78, 3, 3, 0), abc(78, 3, 4, 0)),
            (abc(80, 3, 255, 5), abc(80, 3, 0, 6)), // VARARG ignores B
            (abc(70, 7, 1, 1), abc(70, 7, 2, 1)),
        ] {
            assert_eq!(check(ok), Ok(()), "{ok:08x}");
            assert_eq!(check(bad), Err(Error::Range), "{bad:08x}");
        }
        for word in [53, abc(53, 0, 1, 0), abc(68, 0, 255, 1), abc(68, 0, 1, 255)] {
            assert_eq!(check(word), Err(Error::Range));
        }
        // TAILCALL C holds a frame adjustment. A high C is not a request
        // to write C-1 return values here.
        assert_eq!(linked(abc(69, 3, 4, 1), 70), Ok(()));
        assert_eq!(linked(abc(69, 3, 5, 1), 70), Err(Error::Range));
        assert_eq!(linked(80, abc(68, 3, 0, 6)), Err(Error::Range));
        assert_eq!(linked(abc(68, 3, 5, 0), 70), Err(Error::Range));
    }
}

#[test]
fn field_keys_54_distinguish_strings_and_values() {
    for big in [true, false] {
        let bytes = sample(big);
        let mut file = bytes[..31].to_vec();
        file.extend([1, 0x80, 0x80, 0x80, 0, 0, 3, 0x81]);
        let word = if big {
            u32::to_be_bytes
        } else {
            u32::to_le_bytes
        };
        file.extend(word(71));
        file.extend([0x84, 17, 0]); // K0 true, K1 nil
        // The reference loader reclassifies strings by byte count.
        for (tag, n) in [(20, 40), (4, 41)] {
            file.extend([tag, 0x81 + n]);
            file.extend(vec![b'x'; n as usize]);
        }
        file.extend([0x81, 1, 0, 0, 0x80, 0x80, 0x80, 0x80, 0x80]);
        let p = Chunk::parse(&file).unwrap().prototype(0).unwrap();
        let check = |op| p.check_code(&[word(op), word(71)].concat());
        for (op, shift) in [(11, 24), (14, 24), (15, 16), (18, 16)] {
            assert_eq!(check(op | 2 << shift), Ok(()));
            for k in [0, 1, 3] {
                assert_eq!(check(op | k << shift), Err(Error::Context))
            }
            assert_eq!(check(op | 4 << shift), Err(Error::Range));
        }
        // A store's value is still an arbitrary RK(C), including Boolean.
        for op in [15, 18] {
            assert_eq!(check(op | 2 << 16 | 1 << 15), Ok(()))
        }
        assert_eq!(check(20 | 1 << 15), Err(Error::Context));
        assert_eq!(check(20 | 1 << 15 | 3 << 24), Ok(()));
        assert_eq!(check(20), Ok(()));
        assert_eq!(check(3), Ok(())); // LOADK true
    }
}

#[test]
fn visit_prototypes_matches_indexed_lookup() {
    for big in [false, true] {
        let bytes = sample(big);
        let chunk = Chunk::parse(&bytes).unwrap();
        let mut visited = std::collections::BTreeMap::new();
        chunk
            .visit_prototypes(|p| {
                visited.insert(
                    p.index,
                    (p.parent, p.code_offset, p.code, p.child_count, p.stack_size),
                );
                Ok(())
            })
            .unwrap();
        assert_eq!(visited.len(), chunk.prototype_count());
        for idx in 0..chunk.prototype_count() {
            let p = chunk.prototype(idx).unwrap();
            assert_eq!(
                visited.get(&idx).copied(),
                Some((p.parent, p.code_offset, p.code, p.child_count, p.stack_size))
            );
        }
        // Early stop error propagates.
        let stop = chunk.visit_prototypes(|_| Err(Error::Context));
        assert_eq!(stop, Err(Error::Context));

        // Single-pass parse_and_visit matches visit_prototypes and prototype(idx).
        let mut parsed_visited = std::collections::BTreeMap::new();
        let pv = varcha_lua::chunk::Chunk::parse_and_visit(&bytes, |p| {
            parsed_visited.insert(
                p.index,
                (p.parent, p.code_offset, p.code, p.child_count, p.stack_size),
            );
            Ok(())
        })
        .unwrap();
        assert_eq!(pv.prototype_count(), chunk.prototype_count());
        assert_eq!(parsed_visited, visited);
        assert_eq!(
            varcha_lua::chunk::Chunk::parse_and_visit(&bytes, |_| Err(Error::Context)).unwrap_err(),
            Error::Context
        );
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            varcha_lua::chunk::Chunk::parse_and_visit(&trailing, |_| Ok(())).unwrap_err(),
            Error::Invalid
        );
    }
}
