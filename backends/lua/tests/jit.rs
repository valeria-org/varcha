//! Small hand-written wire records. These need neither LuaJIT nor a fixture checkout.
use varcha_core::{Error, Operand};
use varcha_lua::{BIG_ENDIAN, chunk::Constant, jit::*};

fn put(bytes: &mut Vec<u8>, mut n: u64) {
    while n >= 128 {
        bytes.push(n as u8 | 128);
        n >>= 7;
    }
    bytes.push(n as u8);
}
fn dump(flags: u8, bodies: &[&[u8]]) -> Vec<u8> {
    let mut b = vec![0x1b, b'L', b'J', 2, flags];
    if flags & STRIP == 0 {
        b.extend([2, b'@', b'f']);
    }
    for body in bodies {
        put(&mut b, body.len() as u64);
        b.extend(*body);
    }
    b.push(0);
    b
}
const MOV: [u8; 4] = [18, 0, 0, 0];
const RET: [u8; 4] = [75, 0, 1, 0];
fn single(code: &[[u8; 4]]) -> Vec<u8> {
    let mut p = vec![2, 0, 8, 0, 0, 0];
    put(&mut p, code.len() as u64);
    p.extend_from_slice(code.as_flattened());
    dump(STRIP, &[&p])
}

#[test]
fn profiles_and_framing() {
    let b = single(&[RET]);
    for n in 0..b.len() {
        assert!(Chunk::parse(&b[..n]).is_err());
    }
    let mut bad = b.clone();
    bad.push(0);
    assert_eq!(Chunk::parse(&bad).unwrap_err(), Error::Invalid);
    for (at, value) in [
        (0, 0),
        (3, 3),
        (4, 32),
        (5, 10),
        (5, 12),
        (6, 3),
        (8, 0),
        (8, 250),
        (9, 61),
        (12, 2),
    ] {
        let mut bad = b.clone();
        bad[at] = value;
        assert!(Chunk::parse(&bad).is_err(), "{at} {value}");
    }
    assert!(Chunk::parse(b"\x1bLJ\x02\x02\x00").is_err());
    assert!(Chunk::parse(b"\x1bLJ\x02\x82\x00\x00").is_err());
    assert_eq!(
        Chunk::parse(b"\x1bLJ\x02\xff\xff\xff\xff\x10").unwrap_err(),
        Error::Overflow
    );
    let p = &b[6..b.len() - 1];
    assert!(Chunk::parse(&dump(STRIP, &[p, p])).is_err());
    let c = Chunk::parse(&b).unwrap();
    assert_eq!(c.profile.mode, 210);
    assert_eq!(c.prototype_count, 1);
    let root = c.root().unwrap();
    assert_eq!(root.parent().unwrap(), None);
    assert_eq!(root.code_offset, 13);
    assert_eq!(root.word_lines().next(), Some(Ok(None)));
    assert_eq!(root.instruction(2).unwrap_err(), Error::Alignment);
    assert_eq!(root.line(4), Err(Error::Range));
    for n in [16, 17, 78, 80, 81, 83, 84, 86, 87, 89, 95, 96, 103, 104] {
        assert!(Chunk::parse(&single(&[[n, 0, 0, 0], RET])).is_err());
    }
    let body = [P_BITOP, 0, 1, 0, 0, 0, 2, 95, 0, 0, 0, 75, 0, 1, 0];
    let bit = dump(BITOP | STRIP, &[&body]);
    let c = Chunk::parse(&bit).unwrap();
    assert_eq!(c.profile.mode, 211);
    assert_eq!(c.root().unwrap().instruction(0).unwrap().mnemonic, "BSAR");
    assert!(Chunk::parse(&dump(STRIP, &[&body])).is_err());
    let mut b = bit;
    b[6] = 0;
    assert!(Chunk::parse(&b).is_err());
}

#[test]
fn endian_lines_captures_locals_and_postorder() {
    for be in [false, true] {
        for span in [5u32, 327, 65536] {
            let width = if span < 256 {
                1
            } else if span < 65536 {
                2
            } else {
                4
            };
            let mut debug = span.to_le_bytes()[..width].to_vec();
            if be {
                debug.reverse();
            }
            debug.extend(*b"up\0x\0\x01\x01\0");
            let mut leaf = vec![0, 0, 1, 1, 0, 0, 1, debug.len() as u8, 4];
            put(&mut leaf, span.into());
            let mut ret = RET;
            let mut uv = [1, 0xc0];
            if be {
                ret.reverse();
                uv.reverse();
            }
            leaf.extend(ret);
            leaf.extend(uv);
            leaf.extend(debug);
            let mut parent = vec![P_CHILD, 0, 2, 0, 3, 0, 2, 0];
            let mut new = [51, 0, 2, 0];
            if be {
                new.reverse();
            }
            parent.extend(new);
            parent.extend(ret);
            parent.extend([0, 6, b'k', 0]); // #2 child, #1 "k", #0 child
            let bytes = dump(u8::from(be), &[&leaf, &leaf, &parent]);
            let c = Chunk::parse(&bytes).unwrap();
            assert_eq!(c.profile.options, if be { BIG_ENDIAN } else { 0 });
            let p = c.root().unwrap();
            assert_eq!(p.index, 2);
            assert_eq!(p.child(0).unwrap().index, 0);
            assert_eq!(p.resolve_child(2).unwrap().index, 1);
            assert_eq!(p.resolve_child(1).unwrap_err(), Error::Operand);
            assert_eq!(p.instruction(0).unwrap().operands[1], Operand::Index(2));
            let x = p.resolve_child(0).unwrap();
            assert_eq!(x.parent(), Ok(Some(2)));
            assert_eq!(
                x.upvalues().next().unwrap().unwrap(),
                Upvalue {
                    in_stack: true,
                    immutable: true,
                    index: 1,
                    name: Some(b"up")
                }
            );
            let l = x.locals().next().unwrap().unwrap();
            assert_eq!((l.start, l.end, l.name), (0, 4, Some(&b"x"[..])));
            assert_eq!(x.line(0), Ok(Some(span as usize + 4)));
            assert_eq!(x.instruction(0).unwrap().mnemonic, "RET0");
            #[cfg(feature = "encode")]
            {
                let mut out = vec![0; bytes.len()];
                assert_eq!(
                    c.rewrite(0, x.code, DebugPolicy::Preserve, &mut out),
                    Ok(bytes.len())
                );
                assert_eq!(out, bytes);
                let mut mov = MOV;
                if be {
                    mov.reverse();
                }
                let replacement = [mov, ret].concat();
                assert_eq!(
                    c.rewrite(0, &replacement, DebugPolicy::Preserve, &mut out),
                    Err(Error::Context)
                );
                let n = c
                    .rewrite(0, &replacement, DebugPolicy::DropLocations, &mut out)
                    .unwrap();
                let changed = Chunk::parse(&out[..n]).unwrap();
                assert_eq!(
                    changed
                        .prototype(0)
                        .unwrap()
                        .upvalues()
                        .next()
                        .unwrap()
                        .unwrap()
                        .name,
                    None
                );
                assert_eq!(changed.prototype(1).unwrap().line(0), x.line(0));
            }
            parent[2] = 1;
            assert_eq!(
                Chunk::parse(&dump(u8::from(be), &[&leaf, &leaf, &parent])).unwrap_err(),
                Error::Context
            );
        }
    }
}

#[test]
fn tables_ffi_numbers_and_indices() {
    let mut p = vec![4, 0, 2, 0, 5, 2, 3, 39, 0, 0, 0, 53, 1, 1, 0, 75, 0, 1, 0];
    p.push(4); // complex 0 - 2i
    p.extend([0, 0, 0]);
    put(&mut p, 0xc0000000);
    p.push(3);
    put(&mut p, 0xffff_ffff);
    put(&mut p, 0xffff_ffff);
    p.push(2);
    put(&mut p, 0xffff_ffff);
    put(&mut p, 0xffff_ffff);
    p.extend([1, 4, 1, 0, 1, 2, 3, 42, 6, b'x', 6, 0xff]); // table
    p.extend([8, b'a', 0, b'b']);
    put(&mut p, 0x1_ffff_fffe); // tagged negative integer
    put(&mut p, 0x1_0000_0001); // mantissa bit 31
    put(&mut p, 0x3ff0_0000);
    let b = dump(STRIP | FFI, &[&p]);
    let root = Chunk::parse(&b).unwrap().root().unwrap();
    let mut gc = root.gc_constants();
    assert_eq!(gc.next(), Some(Ok((4, GcConstant::Complex(0.0, -2.0)))));
    assert_eq!(gc.next(), Some(Ok((3, GcConstant::Unsigned(u64::MAX)))));
    assert_eq!(gc.next(), Some(Ok((2, GcConstant::Signed(-1)))));
    let (1, GcConstant::Table(t)) = gc.next().unwrap().unwrap() else {
        panic!()
    };
    assert_eq!(
        t.array().collect::<Result<Vec<_>, _>>().unwrap(),
        [
            Constant::Nil,
            Constant::Boolean(false),
            Constant::Boolean(true),
            Constant::Integer(42)
        ]
    );
    assert_eq!(
        t.hash().next(),
        Some(Ok((Constant::String(b"x"), Constant::String(&[255]))))
    );
    assert_eq!(gc.next(), Some(Ok((0, GcConstant::String(b"a\0b")))));
    assert_eq!(
        root.numbers().collect::<Result<Vec<_>, _>>().unwrap(),
        [
            Number::Integer(-1),
            Number::Float(f64::from_bits(0x3ff0000080000000))
        ]
    );
    assert!(Chunk::parse(&dump(STRIP, &[&p])).is_err());
    p[9] = 1; // KSTR with a valid index but the wrong pool type
    assert_eq!(
        Chunk::parse(&dump(STRIP | FFI, &[&p])).unwrap_err(),
        Error::Context
    );
    p[9] = 0;
    p[7] = 42;
    p[9] = 2; // numeric pool is shorter than GC pool
    assert_eq!(
        Chunk::parse(&dump(STRIP | FFI, &[&p])).unwrap_err(),
        Error::Range
    );
}

#[test]
fn nil_range_and_specialized_iteration() {
    let setup = [72, 3, 0, 128];
    let next = [70, 3, 3, 3];
    let iter = [82, 3, 254, 127];
    let jump = [88, 3, 0, 128];
    Chunk::parse(&single(&[[44, 1, 2, 0], setup, next, iter, RET])).unwrap();
    Chunk::parse(&single(&[jump, [69, 3, 3, 4], iter, RET])).unwrap();
    for code in [
        vec![[44, 1, 1, 0], RET],
        vec![setup, [70, 3, 3, 4], iter, RET],
        vec![jump, next, iter, RET],
        vec![[88, 4, 0, 128], [69, 3, 3, 3], iter, RET],
        vec![MOV, [69, 3, 3, 3], iter, RET],
        vec![[88, 3, 1, 128], [69, 3, 3, 3], iter, RET],
        vec![setup, next, [82, 3, 253, 127], RET],
    ] {
        assert!(Chunk::parse(&single(&code)).is_err(), "{code:?}");
    }
}

#[cfg(feature = "relocate")]
#[test]
fn loop_boundaries_stay_with_their_partners() {
    for (setup, step, back, kind) in [
        (77, 79, 79, ForKind::Numeric),
        (
            72,
            70,
            82,
            ForKind::Generic {
                results: 2,
                specialized: true,
            },
        ),
        (
            88,
            69,
            82,
            ForKind::Generic {
                results: 2,
                specialized: false,
            },
        ),
    ] {
        let generic = kind != ForKind::Numeric;
        let a = if generic { 3 } else { 0 };
        let mut words = vec![[setup, a, u8::from(!generic) + 1, 128], MOV];
        if generic {
            words.push([step, 3, 3, 3]);
        }
        words.extend([[back, a, 254 - u8::from(generic), 127], RET]);
        let mut bytes = single(&words);
        for fr2 in [false, true] {
            bytes[4] = STRIP | if fr2 { FR2 } else { 0 };
            let p = Chunk::parse(&bytes).unwrap().root().unwrap();
            let info = p.for_loop(0).unwrap();
            assert_eq!(info.kind, kind);
            assert_eq!(
                info.registers(),
                0..if generic { 6 + u16::from(fr2) } else { 4 }
            );
            assert_eq!(
                (info.prep, info.body, info.step, info.exit),
                (0, 4, 8, p.code.len() - 4)
            );
            assert_eq!(p.for_loop(info.exit - 4), Ok(info));
            assert_eq!(p.for_loop(1), Err(Error::Alignment));
            assert_eq!(p.for_loop(usize::MAX - 3), Err(Error::Range));
            assert_eq!(p.for_loop(4), Err(Error::Operand));
            let mut scratch = [0; 48];
            for cut in [info.body, info.step, info.exit] {
                let grown = p.splice(cut..cut, &MOV, &mut scratch).unwrap();
                let mut view = p;
                view.code = grown;
                let new = view.for_loop(0).unwrap();
                assert_eq!(new.body, 4);
                assert_eq!(new.step, if cut == info.exit { 8 } else { 12 });
                assert_eq!(
                    new.exit,
                    if cut == info.exit {
                        info.exit
                    } else {
                        info.exit + 4
                    }
                );
            }
            let mut empty = p;
            empty.code = p.splice(4..8, &[], &mut scratch).unwrap();
            assert_eq!(empty.for_loop(0).unwrap().step, 4);
            assert_eq!(empty.splice(4..4, &MOV, &mut [0; 48]).unwrap(), p.code);
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn exact_pc_zero_tags_and_wire_widths() {
    for big in [false, true] {
        for span in [0u32, 255, 256, 65535, 65536] {
            let mut ret = RET;
            if big {
                ret.reverse();
            }
            let header = [0, 1, 2, 1, 0, 0, 1];
            let mut original = header.to_vec();
            original.push(0);
            original.extend(ret);
            original.extend([0, 0]);
            let bytes = dump(u8::from(big), &[&original]);
            let c = Chunk::parse(&bytes).unwrap();
            let locals = [
                DebugLocal {
                    name: b"(for index)",
                    start_pc: 0,
                    end_pc: 2,
                    special: false,
                },
                DebugLocal {
                    name: b"(for index)",
                    start_pc: 1,
                    end_pc: 2,
                    special: true,
                },
            ];
            let info = DebugInfo {
                first_line: 7,
                line_span: span as usize,
                lines: &[span as usize + 7],
                upvalue_names: &[b"uv"],
                locals: &locals,
            };
            let width = if span < 256 {
                1
            } else if span < 65536 {
                2
            } else {
                4
            };
            let mut delta = span.to_le_bytes()[..width].to_vec();
            if big {
                delta.reverse();
            }
            delta.extend(*b"uv\0(for index)\0\x00\x02\x01\x01\x01\x00");
            let mut expected = header.to_vec();
            expected.extend([delta.len() as u8, 7]);
            put(&mut expected, span as u64);
            expected.extend(ret);
            expected.extend([0, 0]);
            expected.extend(delta);
            let expected = dump(u8::from(big), &[&expected]);
            let mut out = [0xaa; 128];
            assert_eq!(
                c.rewrite_with_debug(0, &ret, info, &mut out[..expected.len() - 1]),
                Err(Error::Capacity(expected.len()))
            );
            assert_eq!(out, [0xaa; 128]);
            let len = c.rewrite_with_debug(0, &ret, info, &mut out).unwrap();
            assert_eq!(out[..len], expected);
            let written = Chunk::parse(&out[..len]).unwrap();
            let p = written.root().unwrap();
            assert_eq!(p.line(0), Ok(Some(span as usize + 7)));
            assert_eq!(
                p.debug_locals().collect::<Result<Vec<_>, _>>().unwrap(),
                locals
            );
            let projected = p.locals().collect::<Result<Vec<_>, _>>().unwrap();
            assert_eq!(projected[0], projected[1]);
            let mut back = [0; 128];
            let n = written
                .rewrite(0, &ret, DebugPolicy::DropLocations, &mut back)
                .unwrap();
            assert_eq!(back[..n], bytes);
        }
    }
}

#[cfg(feature = "relocate")]
#[test]
fn reject_inconsistent_debug_without_writing() {
    let bytes = dump(0, &[&[0, 0, 2, 0, 0, 0, 1, 0, 75, 0, 1, 0]]);
    let c = Chunk::parse(&bytes).unwrap();
    let code = [MOV, RET].concat();
    let local = DebugLocal {
        name: b"x",
        start_pc: 2,
        end_pc: 3,
        special: false,
    };
    let good = DebugInfo {
        first_line: 1,
        line_span: 2,
        lines: &[1, 3],
        upvalue_names: &[],
        locals: &[local],
    };
    let mut out = [0xaa; 128];
    for bad in [
        DebugInfo {
            lines: &[1],
            ..good
        },
        DebugInfo {
            lines: &[0, 2],
            ..good
        },
        DebugInfo {
            lines: &[2, 4],
            ..good
        },
        DebugInfo {
            upvalue_names: &[b"extra"],
            ..good
        },
        DebugInfo {
            line_span: usize::MAX,
            ..good
        },
    ] {
        assert!(c.rewrite_with_debug(0, &code, bad, &mut out).is_err());
    }
    for bad in [
        DebugLocal { name: b"", ..local },
        DebugLocal {
            name: b"\x05tag",
            ..local
        },
        DebugLocal {
            name: b"x\0y",
            ..local
        },
        DebugLocal {
            special: true,
            ..local
        },
        DebugLocal {
            start_pc: 4,
            ..local
        },
        DebugLocal { end_pc: 4, ..local },
    ] {
        assert!(
            c.rewrite_with_debug(
                0,
                &code,
                DebugInfo {
                    locals: &[bad],
                    ..good
                },
                &mut out
            )
            .is_err()
        );
    }
    let stripped = single(&[RET]);
    let stripped = Chunk::parse(&stripped).unwrap();
    assert_eq!(
        stripped.rewrite_with_debug(0, &code, good, &mut out),
        Err(Error::Context)
    );
    let mut scratch = [0; 16];
    assert_eq!(
        c.splice_with_debug(0, 0..0, &MOV, &[2], &mut scratch, &mut out),
        Err(Error::Context)
    );
    let mut data = [0; 128];
    let n = c.rewrite_with_debug(0, &code, good, &mut data).unwrap();
    let c = Chunk::parse(&data[..n]).unwrap();
    assert_eq!(
        c.splice_with_debug(0, 0..8, &RET, &[2], &mut scratch, &mut out),
        Err(Error::Context)
    );
    assert_eq!(
        c.splice_with_debug(0, 0..0, &MOV, &[], &mut scratch, &mut out),
        Err(Error::Context)
    );
    assert_eq!(
        c.splice_with_debug(0, 0..0, &MOV, &[2], &mut [], &mut out),
        Err(Error::Scratch(12))
    );
    assert_eq!(out, [0xaa; 128]);
}
#[test]
fn check_control_and_dynamic_results() {
    let varg = [71, 1, 0, 0];
    let close = [50, 0, 0, 128];
    let tail = [67, 0, 0, 0];
    let result = [73, 1, 0, 0];
    let conditional = [14, 0, 0, 0];
    let mut b = single(&[varg, close, tail]);
    Chunk::parse(&b).unwrap();
    b[4] |= FR2; // the dynamic argument list now belongs in R2
    assert!(Chunk::parse(&b).is_err());
    b[14] = 2;
    Chunk::parse(&b).unwrap();
    for code in [
        vec![varg, close, RET],
        vec![tail],
        vec![result],
        vec![varg, MOV, result],
        vec![conditional, RET],
        vec![conditional, [88, 0, 0, 128], MOV],
        vec![[88, 0, 1, 128], varg, result],
        vec![[88, 0, 0, 0], RET],
        vec![[69, 3, 3, 3], RET],
        vec![[77, 0, 0, 128], RET],
        vec![[18, 8, 0, 0], RET],
        vec![[45, 0, 0, 0], RET],
        vec![[41, 8, 0, 0], RET],
        vec![[43, 0, 3, 0], RET],
        vec![[71, 0, 1, 1], RET],
        vec![[66, 6, 3, 1], RET],
    ] {
        assert!(Chunk::parse(&single(&code)).is_err(), "{code:?}");
    }
    // A prior return closed by UCLO can be redirected past a later block.
    Chunk::parse(&single(&[
        conditional,
        [88, 0, 2, 128],
        varg,
        [50, 0, 1, 128],
        RET,
        result,
    ]))
    .unwrap();
}

#[cfg(feature = "relocate")]
#[test]
fn rebase_links_and_rewrite_lengths() {
    let source = single(&[[14, 0, 0, 0], [88, 0, 2, 128], MOV, [88, 0, 252, 127], RET]);
    let c = Chunk::parse(&source).unwrap();
    let p = c.root().unwrap();
    let mut out = [0xdd; 600];
    let mut scratch = [0; 600];
    assert_eq!(p.splice(4..4, &MOV, &mut scratch), Err(Error::Context));
    assert_eq!(p.splice(1..1, &MOV, &mut scratch), Err(Error::Alignment));
    assert_eq!(p.splice(16..20, &[], &mut scratch), Err(Error::Context));
    assert_eq!(p.splice(8..8, &MOV, &mut []), Err(Error::Scratch(24)));
    let code = p.splice(8..8, &[MOV; 124].concat(), &mut scratch).unwrap();
    // Two length fields now require an extra ULEB byte.
    let need = source.len() + 124 * 4 + 2;
    assert_eq!(
        c.rewrite(0, code, DebugPolicy::Preserve, &mut out[..need - 1]),
        Err(Error::Capacity(need))
    );
    assert_eq!(out, [0xdd; 600]);
    assert_eq!(
        c.rewrite(0, code, DebugPolicy::Preserve, &mut out),
        Ok(need)
    );
    let p = Chunk::parse(&out[..need]).unwrap().root().unwrap();
    assert_eq!(p.instruction(4).unwrap().operands[1], Operand::Target(512));
    assert_eq!(p.instruction(508).unwrap().operands[1], Operand::Target(0));
    let c = single(&[[71, 1, 0, 0], [50, 0, 0, 128], [67, 0, 0, 0]]);
    let p = Chunk::parse(&c).unwrap().root().unwrap();
    for at in [4, 8] {
        assert_eq!(p.splice(at..at, &MOV, &mut scratch), Err(Error::Context));
    }
}

#[test]
fn wide_pools_and_sibling_stack() {
    let leaf = single(&[RET]);
    let count = 520;
    let mut records = vec![&leaf[6..leaf.len() - 1]; count];
    let mut parent = vec![1, 0, 1, 0];
    put(&mut parent, 1100);
    parent.extend([0, 2, 39, 0, 0, 0, 75, 0, 1, 0]);
    parent.resize(parent.len() + count, 0);
    parent.resize(parent.len() + 1100 - count, 5);
    records.push(&parent);
    let b = dump(STRIP, &records);
    let c = Chunk::parse(&b).unwrap();
    assert_eq!(c.root().unwrap().child(519).unwrap().index, 519);
}
