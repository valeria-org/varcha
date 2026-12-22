//! Tests for zero-heap `chunk::Prototype::verify` and `jit::Prototype::verify`.
use varcha_core::Error;
use varcha_lua::{chunk, jit};

const MARK: &[u8] = b"\x19\x93\r\n\x1a\n";

fn put_uleb(bytes: &mut Vec<u8>, mut n: u64) {
    while n >= 128 {
        bytes.push(n as u8 | 128);
        n >>= 7;
    }
    bytes.push(n as u8);
}

fn puc_header(version: u8, big: bool, size: u8, root_upvalues: u8) -> Vec<u8> {
    let u64b = |v: u64| {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut b = b"\x1bLua".to_vec();
    b.push(match version {
        51 => 0x51,
        52 => 0x52,
        53 => 0x53,
        _ => 0x54,
    });
    b.push(0);
    match version {
        51 | 52 => {
            b.extend([u8::from(!big), 4, size, 4, 8, 0]);
            if version == 52 {
                b.extend(MARK);
            }
        }
        53 => {
            b.extend(MARK);
            b.extend([4, size, 4, 8, 8]);
            b.extend(u64b(0x5678));
            b.extend(u64b(370.5f64.to_bits()));
            b.push(root_upvalues);
        }
        _ => {
            b.extend(MARK);
            b.extend([4, 8, 8]);
            b.extend(u64b(0x5678));
            b.extend(u64b(370.5f64.to_bits()));
            b.push(root_upvalues);
        }
    }
    b
}

fn puc_u32(out: &mut Vec<u8>, version: u8, big: bool, n: u32) {
    if version == 54 {
        let mut v = n as usize;
        let mut tmp = [0u8; 5];
        let mut at = 4;
        tmp[at] = (v as u8 & 127) | 128;
        while v >= 128 {
            v >>= 7;
            at -= 1;
            tmp[at] = v as u8 & 127;
        }
        out.extend_from_slice(&tmp[at..]);
    } else if big {
        out.extend(n.to_be_bytes());
    } else {
        out.extend(n.to_le_bytes());
    }
}

fn puc_str(out: &mut Vec<u8>, version: u8, big: bool, s: &[u8]) {
    let n = s.len() + 1;
    match version {
        54 => puc_u32(out, 54, big, n as u32),
        53 if n < 255 => out.push(n as u8),
        53 => {
            out.push(255);
            out.extend(if big {
                (n as u64).to_be_bytes()
            } else {
                (n as u64).to_le_bytes()
            });
        }
        _ => {
            out.extend(if big {
                (n as u64).to_be_bytes()
            } else {
                (n as u64).to_le_bytes()
            });
        }
    }
    out.extend(s);
    if matches!(version, 51 | 52) {
        out.push(0);
    }
}

fn puc_chunk(version: u8, big: bool, with_child: bool, child_captures: usize) -> Vec<u8> {
    let mut b = puc_header(version, big, 8, usize::from(with_child) as u8);
    let words_bytes = |out: &mut Vec<u8>, words: &[u32]| {
        puc_u32(out, version, big, words.len() as u32);
        for &w in words {
            out.extend(if big {
                w.to_be_bytes()
            } else {
                w.to_le_bytes()
            });
        }
    };
    let ret = match version {
        51 => 30 | (1 << 23),
        52 => 31 | (1 << 23),
        53 => 38 | (1 << 23),
        _ => 72, // RETURN0
    };
    let closure = match version {
        51 => 36,
        52 => 37,
        53 => 44,
        _ => 79,
    };
    let loadk = match version {
        54 => 3,
        _ => 1,
    };
    let mut root_code = vec![loadk];
    if with_child {
        root_code.push(closure);
        if version == 51 {
            for k in 0..child_captures {
                root_code.push(if k % 2 == 0 {
                    (k as u32) << 23 // MOVE Rk
                } else {
                    4 // GETUPVAL U0
                });
            }
        }
    }
    root_code.push(ret);

    // Root source/lines/params/vararg/maxstacksize.
    if version != 52 {
        puc_str(&mut b, version, big, b"@verify");
    }
    puc_u32(&mut b, version, big, 0);
    puc_u32(&mut b, version, big, 0);
    if version == 51 {
        b.push(u8::from(with_child));
    }
    b.extend([0, 0, 4]);
    words_bytes(&mut b, &root_code);
    // Constants: one short string.
    puc_u32(&mut b, version, big, 1);
    b.push(4);
    puc_str(&mut b, version, big, b"hi");
    // 5.3 / 5.4 upvalues before children.
    if matches!(version, 53 | 54) {
        let count = usize::from(with_child);
        puc_u32(&mut b, version, big, count as u32);
        for _ in 0..count {
            if version == 54 {
                b.extend([1, 0, 0]);
            } else {
                b.extend([1, 0]);
            }
        }
    }
    // Children.
    puc_u32(&mut b, version, big, u32::from(with_child));
    if with_child {
        if version != 52 {
            puc_str(&mut b, version, big, b"@child");
        }
        puc_u32(&mut b, version, big, 2);
        puc_u32(&mut b, version, big, 4);
        if version == 51 {
            b.push(child_captures as u8);
        }
        b.extend([0, 0, 4]);
        words_bytes(&mut b, &[ret]);
        puc_u32(&mut b, version, big, 0);
        if matches!(version, 53 | 54) {
            puc_u32(&mut b, version, big, child_captures as u32);
            for k in 0..child_captures {
                if version == 54 {
                    b.extend([
                        u8::from(k % 2 == 0),
                        if k % 2 == 0 { k as u8 } else { 0 },
                        0,
                    ]);
                } else {
                    b.extend([u8::from(k % 2 == 0), if k % 2 == 0 { k as u8 } else { 0 }]);
                }
            }
        }
        puc_u32(&mut b, version, big, 0); // grandchildren
        if version == 52 {
            puc_u32(&mut b, version, big, child_captures as u32);
            for k in 0..child_captures {
                b.extend([u8::from(k % 2 == 0), if k % 2 == 0 { k as u8 } else { 0 }]);
            }
            puc_str(&mut b, version, big, b"@child");
        }
        // Stripped child debug section.
        puc_u32(&mut b, version, big, 0);
        if version == 54 {
            puc_u32(&mut b, version, big, 0);
        }
        puc_u32(&mut b, version, big, 0);
        puc_u32(&mut b, version, big, 0);
    }
    if version == 52 {
        let count = usize::from(with_child);
        puc_u32(&mut b, version, big, count as u32);
        for _ in 0..count {
            b.extend([1, 0]);
        }
        puc_str(&mut b, version, big, b"@verify");
    }
    // Root debug section (include line info on root).
    puc_u32(&mut b, version, big, root_code.len() as u32);
    if version == 54 {
        b.extend(std::iter::repeat_n(1u8, root_code.len()));
        puc_u32(&mut b, version, big, 0); // abslineinfo
    } else {
        for line in 1..=root_code.len() {
            puc_u32(&mut b, version, big, line as u32);
        }
    }
    puc_u32(&mut b, version, big, 0); // locals
    puc_u32(&mut b, version, big, 0); // upvalue names
    b
}

#[test]
fn puc_verify_accepts_valid_51_through_54_and_nested_prototypes() {
    for version in [51u8, 52, 53, 54] {
        for big in [false, true] {
            for captures in [0usize, 1, 2, 3] {
                let bytes = puc_chunk(version, big, true, captures);
                let c = chunk::Chunk::parse(&bytes).unwrap();
                let root = c.prototype(0).unwrap();
                assert_eq!(root.verify(), Ok(()));
                let child = root.child(0).unwrap();
                assert_eq!(child.verify(), Ok(()));
                assert_eq!(child.upvalue_count, captures);
            }
        }
    }
}

#[test]
fn puc_verify_rejects_invalid_headers_tables_and_code() {
    let bytes = puc_chunk(54, false, true, 1);
    let c = chunk::Chunk::parse(&bytes).unwrap();
    let root = c.prototype(0).unwrap();
    assert_eq!(root.verify(), Ok(()));

    // stack_size < 2.
    let mut bad = root;
    bad.stack_size = 1;
    assert_eq!(bad.verify(), Err(Error::Invalid));

    // parameters > stack_size.
    let mut bad = root;
    bad.parameters = 5;
    assert_eq!(bad.verify(), Err(Error::Invalid));

    // first_line > last_line.
    let mut bad = root;
    bad.first_line = 10;
    bad.last_line = 2;
    assert_eq!(bad.verify(), Err(Error::Invalid));

    // upvalue_count > 255.
    let mut bad = root;
    bad.upvalue_count = 256;
    assert_eq!(bad.verify(), Err(Error::Range));

    // Mismatched upvalues slice length.
    let mut bad = root;
    bad.upvalues = &[];
    assert_eq!(bad.verify(), Err(Error::Invalid));

    // Invalid upvalue kind tag in Lua 5.4.
    let mut bad = root;
    bad.upvalues = &[1, 0, 9];
    assert_eq!(bad.verify(), Err(Error::Invalid));

    // Constant index out of range.
    let mut bad = root;
    bad.constant_count = 0;
    assert_eq!(bad.verify(), Err(Error::Range));

    // Register index >= stack_size (LOADK R3, K0; RETURN0).
    let reg_oob = [3 | (3 << 7), 0, 0, 0, 72, 0, 0, 0];
    let bytes_with_oob = puc_chunk(54, false, true, 0);
    let c_oob = chunk::Chunk::parse(&bytes_with_oob).unwrap();
    let mut r_no_child = c_oob.prototype(0).unwrap();
    r_no_child.code = &reg_oob;
    r_no_child.stack_size = 2;
    assert_eq!(r_no_child.verify(), Err(Error::Invalid)); // line length mismatch first
    // Stripped child prototype has empty lines, so register OOB fails with Error::Range.
    let mut child_no_lines = r_no_child.child(0).unwrap();
    child_no_lines.code = &reg_oob;
    child_no_lines.stack_size = 2;
    assert_eq!(child_no_lines.verify(), Err(Error::Range));
    // Valid opcode/registers on stripped child but constant out of range fails with Error::Range.
    let mut child_bad_k = r_no_child.child(0).unwrap();
    child_bad_k.code = &reg_oob;
    child_bad_k.stack_size = 4;
    assert_eq!(child_bad_k.verify(), Err(Error::Range));
    // Unaligned code slice fails with Error::Alignment.
    let mut r_unaligned = root.child(0).unwrap();
    r_unaligned.code = &[0, 0, 0];
    assert_eq!(r_unaligned.verify(), Err(Error::Alignment));
    let nc_bytes = puc_chunk(54, false, false, 0);
    let root_nc_offset = chunk::Chunk::parse(&nc_bytes)
        .unwrap()
        .prototype(0)
        .unwrap()
        .code_offset;

    // Invalid opcode and unaligned/out-of-bounds branch targets via Chunk::parse.
    let mut bad_op = nc_bytes.clone();
    bad_op[root_nc_offset] = 100; // invalid 7-bit Lua 5.4 opcode
    assert_eq!(chunk::Chunk::parse(&bad_op).unwrap_err(), Error::Invalid);

    // Branch target out of bounds (JMP +5).
    let mut bad_jmp = nc_bytes.clone();
    let jmp_oob = 56u32 | (((1 << 24) + 5) << 7);
    bad_jmp[root_nc_offset..root_nc_offset + 4].copy_from_slice(&jmp_oob.to_le_bytes());
    assert_eq!(chunk::Chunk::parse(&bad_jmp).unwrap_err(), Error::Range);

    // Orphaned EXTRAARG.
    let mut bad_extra = nc_bytes;
    bad_extra[root_nc_offset..root_nc_offset + 4].copy_from_slice(&82u32.to_le_bytes());
    assert_eq!(chunk::Chunk::parse(&bad_extra).unwrap_err(), Error::Context);

    // Lua 5.1 closure with out-of-bounds capture register.
    let mut bad_cap = puc_chunk(51, false, true, 1);
    let r51_offset = chunk::Chunk::parse(&bad_cap)
        .unwrap()
        .prototype(0)
        .unwrap()
        .code_offset;
    let bad_move = 9u32 << 23; // R9 >= stack_size 4
    bad_cap[r51_offset + 8..r51_offset + 12].copy_from_slice(&bad_move.to_le_bytes());
    assert_eq!(chunk::Chunk::parse(&bad_cap).unwrap_err(), Error::Range);
}

fn jit_dump(flags: u8, bodies: &[&[u8]]) -> Vec<u8> {
    let mut b = vec![0x1b, b'L', b'J', 2, flags];
    if flags & jit::STRIP == 0 {
        b.extend([2, b'@', b'j']);
    }
    for body in bodies {
        put_uleb(&mut b, body.len() as u64);
        b.extend(*body);
    }
    b.push(0);
    b
}

#[test]
fn jit_verify_accepts_valid_and_rejects_invalid_prototypes() {
    for (flags, code) in [
        (jit::STRIP, vec![[18u8, 0, 0, 0], [75, 0, 1, 0]]),
        (jit::STRIP | jit::FR2, vec![[18u8, 0, 0, 0], [75, 0, 1, 0]]),
        (
            jit::STRIP | jit::BITOP,
            vec![[89u8, 0, 0, 0], [75, 0, 1, 0]],
        ),
        (
            jit::STRIP | jit::BITOP | 1,
            vec![[0u8, 0, 0, 89], [0, 1, 0, 75]],
        ),
    ] {
        let pflags = if flags & jit::BITOP != 0 {
            jit::P_BITOP
        } else {
            0
        };
        let mut body = vec![pflags, 0, 8, 0, 0, 0];
        put_uleb(&mut body, code.len() as u64);
        body.extend_from_slice(code.as_flattened());
        let bytes = jit_dump(flags, &[&body]);
        let c = jit::Chunk::parse(&bytes).unwrap();
        let root = c.root().unwrap();
        assert_eq!(root.verify(), Ok(()));

        // Mutated header/flags inconsistencies.
        let mut bad = root;
        bad.flags |= jit::P_FFI;
        assert_eq!(bad.verify(), Err(Error::Profile));

        let mut bad = root;
        bad.flags |= jit::P_CHILD;
        assert_eq!(bad.verify(), Err(Error::Context));

        let mut bad = root;
        bad.max_stack = 0;
        assert_eq!(bad.verify(), Err(Error::Range));

        let mut bad = root;
        bad.max_stack = 250;
        assert_eq!(bad.verify(), Err(Error::Range));

        let mut bad = root;
        bad.num_params = 9;
        assert_eq!(bad.verify(), Err(Error::Range));

        let mut bad = root;
        bad.upvalue_count = 61;
        assert_eq!(bad.verify(), Err(Error::Range));

        let mut bad = root;
        bad.first_line = i32::MAX as usize;
        bad.line_span = 1;
        assert_eq!(bad.verify(), Err(Error::Range));

        let mut bad = root;
        bad.num_gc = 1;
        assert_eq!(bad.verify(), Err(Error::Truncated));

        let mut bad = root;
        bad.num_numbers = 1;
        assert_eq!(bad.verify(), Err(Error::Truncated));
    }

    // Invalid bitop without P_BITOP, prologue opcode, register OOB, and bad jump via parse.
    let make = |pflags: u8, words: &[[u8; 4]], flags: u8| {
        let mut body = vec![pflags, 0, 4, 0, 0, 0];
        put_uleb(&mut body, words.len() as u64);
        body.extend_from_slice(words.as_flattened());
        jit_dump(flags, &[&body])
    };
    assert_eq!(
        jit::Chunk::parse(&make(0, &[[89, 0, 0, 0], [75, 0, 1, 0]], jit::STRIP)).unwrap_err(),
        Error::Context
    );
    assert_eq!(
        jit::Chunk::parse(&make(0, &[[18, 4, 0, 0], [75, 0, 1, 0]], jit::STRIP)).unwrap_err(),
        Error::Range
    );
    assert_eq!(
        jit::Chunk::parse(&make(0, &[[88, 0, 0x05, 0x80], [75, 0, 1, 0]], jit::STRIP)).unwrap_err(),
        Error::Range
    );
    assert_eq!(
        jit::Chunk::parse(&make(0, &[[39, 0, 0, 0], [75, 0, 1, 0]], jit::STRIP)).unwrap_err(),
        Error::Range
    );
    assert_eq!(
        jit::Chunk::parse(&make(0, &[[42, 0, 0, 0], [75, 0, 1, 0]], jit::STRIP)).unwrap_err(),
        Error::Range
    );
}
