//! Deliberately small, independently laid out chunks for both byte orders.
use varcha_core::{Error, Operand};
use varcha_lua::chunk::{Capture, Chunk, Constant};
use varcha_lua::{BIG_ENDIAN, Dialect};

const MARK: &[u8] = b"\x19\x93\r\n\x1a\n";
const RETURN_51: u32 = 30 | 1 << 23;

#[derive(Clone, Copy)]
struct Abi {
    version: u8,
    big: bool,
    size: u8,
}

impl Abi {
    fn u32(self, value: u32) -> [u8; 4] {
        if self.big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    }
    fn u64(self, value: u64) -> [u8; 8] {
        if self.big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    }
    fn string(self, bytes: &mut Vec<u8>, value: &[u8]) {
        let n = value.len() + 1;
        if self.version == 53 && n < 255 {
            bytes.push(n as u8);
        } else {
            if self.version == 53 {
                bytes.push(255);
            }
            if self.size == 4 {
                bytes.extend(self.u32(n as u32));
            } else {
                bytes.extend(self.u64(n as u64));
            }
        }
        bytes.extend(value);
        if self.version != 53 {
            bytes.push(0);
        }
    }
    fn words(self, words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|&w| self.u32(w)).collect()
    }
    fn ret(self) -> u32 {
        match self.version {
            51 => RETURN_51,
            52 => 31 | 1 << 23,
            _ => 38 | 1 << 23,
        }
    }
    fn jump(self, words: i32) -> u32 {
        let op = match self.version {
            51 => 22,
            52 => 23,
            _ => 30,
        };
        op | (((131071 + words) as u32) << 14)
    }
    fn header(self) -> Vec<u8> {
        let mut bytes = b"\x1bLua".to_vec();
        bytes.extend([self.version - 50 + 0x50, 0]);
        if self.version == 53 {
            bytes.extend(MARK);
            bytes.extend([4, self.size, 4, 8, 8]);
            bytes.extend(self.u64(0x5678));
            bytes.extend(self.u64(370.5f64.to_bits()));
            bytes.push(1);
        } else {
            bytes.extend([u8::from(!self.big), 4, self.size, 4, 8, 0]);
            if self.version == 52 {
                bytes.extend(MARK);
            }
        }
        bytes
    }
    fn prototype(self, file: &mut Vec<u8>, words: &[u32], child: bool) {
        if self.version != 52 {
            self.string(file, b"@test");
        }
        file.extend([0; 8]);
        if self.version == 51 {
            file.push(if child { 2 } else { 1 });
        }
        file.extend([0, 0, 2]);
        file.extend(self.u32(words.len() as u32));
        file.extend(self.words(words));
        file.extend(self.u32(3));
        file.extend([1, 1, 3]);
        file.extend(self.u64(2.5f64.to_bits()));
        file.push(if self.version == 53 { 20 } else { 4 });
        self.string(file, &[b'x'; 300]);
        if self.version == 53 {
            self.captures(file, child);
        }
        if child {
            file.extend(self.u32(0));
        } else {
            file.extend(self.u32(1));
            self.prototype(file, &[self.ret()], true);
        }
        if self.version == 52 {
            self.captures(file, child);
            self.string(file, b"@test");
        }
        file.extend(self.u32(words.len() as u32));
        for n in 0..words.len() {
            file.extend(self.u32(n as u32 + 100));
        }
        file.extend(self.u32(1));
        self.string(file, b"value");
        file.extend(self.u32(0));
        file.extend(self.u32(words.len() as u32));
        file.extend(self.u32(0));
    }
    fn captures(self, file: &mut Vec<u8>, child: bool) {
        file.extend(self.u32(if child { 2 } else { 1 }));
        file.extend([1, 0]);
        if child {
            file.extend([0, 0]);
        }
    }
    fn chunk(self, code: &[u32]) -> Vec<u8> {
        let mut bytes = self.header();
        self.prototype(&mut bytes, code, false);
        bytes
    }
}

fn formats() -> impl Iterator<Item = Abi> {
    (51..=53).flat_map(|version| {
        [true, false].into_iter().flat_map(move |big| {
            [4, 8]
                .into_iter()
                .map(move |size| Abi { version, big, size })
        })
    })
}

#[test]
fn legacy_loop_anchors_across_word_and_size_orders() {
    use varcha_lua::chunk::ForKind;
    for f in formats() {
        let bytes = f.chunk(&[f.ret()]);
        let mut p = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
        let (prepare, step, invoke, repeat) = match f.version {
            51 => (32, 31, 33, 22),
            52 => (33, 32, 34, 35),
            _ => (40, 39, 41, 42),
        };
        let jump = |op: u32, reg: u32, n| (f.jump(n) & !63) | op | (reg << 6);
        let prep = jump(prepare, 1, 1);
        let update = jump(step, 1, -2);
        let call = invoke | 1 << 6 | 2 << 14;
        let back = jump(repeat, if f.version == 51 { 0 } else { 3 }, -3);
        let numeric = f.words(&[prep, 0, update, f.ret()]);
        let generic = f.words(&[f.jump(1), 0, call, back, f.ret()]);
        for (code, kind, slots, exit) in [
            (&numeric, ForKind::Numeric, 5, 12),
            (&generic, ForKind::Generic { results: 2 }, 7, 16),
        ] {
            p.code = code;
            p.stack_size = slots;
            p.check_code(code).unwrap();
            let info = p.for_loop(0).unwrap();
            assert_eq!(info.kind, kind);
            assert_eq!(info.registers(), 1..u16::from(slots));
            assert_eq!(
                (info.prep, info.body, info.step, info.exit),
                (0, 4, 8, exit)
            );
            assert_eq!(p.for_loop(8), Ok(info));
            assert_eq!(p.for_loop(exit - 4), Ok(info));
            let mut small = p;
            small.stack_size -= 1;
            assert_eq!(small.check_code(code), Err(Error::Range));
            #[cfg(feature = "relocate")]
            {
                let mut scratch = [0; 48];
                for (cut, replacement, next_step) in [(4..4, &[0; 4][..], 12), (4..8, &[], 4)] {
                    let mut moved = p;
                    moved.code = p.splice(cut, replacement, &mut scratch).unwrap();
                    let updated = moved.for_loop(0).unwrap();
                    assert_eq!((updated.body, updated.step), (4, next_step));
                    let end = moved.instruction(updated.exit - 4).unwrap();
                    assert!(end.operands().contains(&Operand::Target(4)));
                }
                if matches!(kind, ForKind::Generic { .. }) {
                    assert_eq!(p.splice(12..12, &[0; 4], &mut scratch), Err(Error::Context));
                }
                assert!(p.splice(0..4, &[], &mut scratch).is_err());
                assert!(p.splice(8..exit, &[], &mut scratch).is_err());
            }
        }
        for malformed in [
            &[prep, 0, update ^ 64, f.ret()][..],
            &[prep, 0, update + (1 << 14), f.ret()],
            &[f.jump(1), 0, call, back + (1 << 14), f.ret()],
            &[f.jump(1), 0, call - (2 << 14), back, f.ret()],
            &[f.jump(1), 0, call + (2 << 14), back, f.ret()],
            &[f.jump(1), f.jump(1), call, back, f.ret()],
            &[0, 0, call, back, f.ret()],
        ] {
            assert!(p.check_code(&f.words(malformed)).is_err(), "{malformed:x?}");
        }
        if f.version != 51 {
            assert!(
                p.check_code(&f.words(&[f.jump(1), 0, call, back ^ 64, f.ret()]))
                    .is_err()
            );
        }
        #[cfg(feature = "relocate")]
        {
            // An ordinary JMP follows the original first instruction.
            // The back edge follows setup + 4.
            let code = f.words(&[f.jump(1), prep, 0, update, f.ret()]);
            p.code = &code;
            let mut scratch = [0; 48];
            let mut moved = p;
            moved.code = p.splice(8..8, &[0; 4], &mut scratch).unwrap();
            assert!(
                moved
                    .instruction(0)
                    .unwrap()
                    .operands()
                    .contains(&Operand::Target(12))
            );
            assert_eq!(moved.for_loop(4).unwrap().body, 8);
            assert!(
                moved
                    .instruction(16)
                    .unwrap()
                    .operands()
                    .contains(&Operand::Target(8))
            );
        }
    }
}

#[test]
fn legacy_static_register_windows() {
    for f in formats() {
        let bytes = f.chunk(&[f.ret()]);
        let mut p = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
        p.stack_size = 7;
        p.vararg = true;
        let (nil, method, concat, list, vararg) = match f.version {
            51 => (3, 11, 21, 34, 37),
            52 => (4, 12, 22, 36, 38),
            _ => (4, 12, 29, 43, 45),
        };
        let ret = f.ret() & 63;
        let call = ret - 2;
        let tail = ret - 1;
        let abc = |op: u32, a: u32, b: u32, c: u32| op | a << 6 | b << 23 | c << 14;
        // Last available register R6. B is an inclusive end in 5.1,
        // a distance from A in both later versions.
        let last = if f.version == 51 { 6 } else { 3 };
        let check = |word| p.check_code(&f.words(&[word, f.ret()]));
        for (ok, bad) in [
            (abc(nil, 3, last, 0), abc(nil, 3, last + 1, 0)),
            (abc(method, 5, 0, 1), abc(method, 6, 0, 1)),
            (abc(concat, 0, 5, 6), abc(concat, 0, 6, 5)),
            (abc(list, 3, 3, 1), abc(list, 3, 4, 1)),
            (abc(call, 3, 4, 1), abc(call, 3, 5, 1)),
            (abc(call, 3, 1, 5), abc(call, 3, 1, 6)),
            (abc(ret, 3, 5, 0), abc(ret, 3, 6, 0)),
            (abc(vararg, 3, 5, 0), abc(vararg, 3, 6, 0)),
            (abc(ret, 7, 1, 0), abc(ret, 7, 2, 0)),
        ] {
            assert_eq!(check(ok), Ok(()), "Lua {} {ok:08x}", f.version);
            assert_eq!(check(bad), Err(Error::Range), "Lua {} {bad:08x}", f.version);
        }
        assert_eq!(check(abc(concat, 0, 4, 4)), Err(Error::Range));
        assert_eq!(check(abc(call, 0, 511, 1)), Err(Error::Range));
        assert_eq!(check(abc(call, 0, 1, 511)), Err(Error::Range));
        let linked = |input, result| p.check_code(&f.words(&[input, result, f.ret()]));
        assert_eq!(linked(abc(tail, 3, 4, 0), ret), Ok(()));
        assert_eq!(linked(abc(tail, 3, 5, 0), ret), Err(Error::Range));
        // Dynamic inputs still have fixed results and vice versa.
        assert_eq!(linked(vararg, abc(call, 3, 0, 6)), Err(Error::Range));
        assert_eq!(linked(abc(call, 3, 5, 0), ret), Err(Error::Range));
        if f.version == 51 {
            assert_eq!(check(abc(nil, 3, 2, 0)), Err(Error::Range));
        } else {
            assert_eq!(check(f.jump(0) | 7 << 6), Ok(()));
            assert_eq!(check(f.jump(0) | 8 << 6), Err(Error::Range));
        }
    }
}

#[test]
fn legacy_constant_keys() {
    for f in formats() {
        let bytes = f.chunk(&[f.ret()]);
        let p = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
        let check = |word| p.check_code(&f.words(&[word, f.ret()]));
        let method = if f.version == 51 { 11 } else { 12 };
        // SELF's key can come from a register in every version. 5.3's
        // string fast path accepts long strings and rejects Boolean keys.
        assert_eq!(check(method | 1 << 14), Ok(()));
        assert_eq!(check(method | 258 << 14), Ok(()));
        let boolean = check(method | 256 << 14);
        if f.version == 53 {
            assert_eq!(boolean, Err(Error::Context))
        } else {
            assert_eq!(boolean, Ok(()))
        }
        if f.version == 51 {
            for op in [5, 7] {
                assert_eq!(check(op | 2 << 14), Ok(()));
                assert_eq!(check(op), Err(Error::Context));
                assert_eq!(check(op | 1 << 14), Err(Error::Context));
            }
        } else {
            // 5.2 and 5.3 GETTABUP/SETTABUP take unrestricted RK keys.
            assert_eq!(check(6 | 256 << 14), Ok(()));
            assert_eq!(check(8 | 256 << 23 | 257 << 14), Ok(()));
        }
    }
}

#[test]
fn global_keys_use_the_entire_51_bx_field() {
    let f = Abi {
        version: 51,
        big: false,
        size: 4,
    };
    let mut bytes = f.header();
    f.string(&mut bytes, b"");
    bytes.extend([0; 8]);
    bytes.extend([0, 0, 0, 2]);
    bytes.extend(f.u32(1));
    bytes.extend(f.u32(f.ret()));
    let last = (1 << 18) - 1;
    bytes.extend(f.u32(last + 1));
    let names = [0, 255, 256, 1023, 1024, 2034, last];
    for index in 0..=last {
        if names.contains(&index) {
            bytes.push(4);
            f.string(&mut bytes, b"key");
        } else {
            bytes.push(0)
        }
    }
    bytes.extend([0; 16]); // no children or debug tables
    let p = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
    let mut code = vec![];
    for index in names.into_iter().rev().chain(names) {
        code.extend([5 | index << 14, 7 | index << 14]);
    }
    code.push(f.ret());
    p.check_code(&f.words(&code)).unwrap();
    for index in [1, 257, 1022, 1025, last - 1] {
        code[0] = 5 | index << 14;
        assert_eq!(p.check_code(&f.words(&code)), Err(Error::Context));
    }
}

#[cfg(feature = "encode")]
#[test]
fn supplied_legacy_locations_match_independent_serialization() {
    use varcha_lua::chunk::Local;
    for f in formats() {
        let bytes = f.chunk(&[0, f.ret()]);
        let chunk = Chunk::parse(&bytes).unwrap();
        let p = chunk.prototype(0).unwrap();
        let mut out = vec![0xaa; bytes.len() + 308];
        let lines = [100, 101];
        let mut old = Vec::new();
        f.string(&mut old, b"value");
        let name_at = bytes
            .windows(old.len())
            .rposition(|window| window == old)
            .unwrap();
        for size in [0, 5, 253, 254, 300] {
            let name = vec![b'x'; size];
            let local = Local {
                name: Some(&name),
                start: 0,
                end: 8,
            };
            let mut expected = bytes[..name_at].to_vec();
            f.string(&mut expected, &name);
            expected.extend(&bytes[name_at + old.len()..]);
            let n = chunk
                .rewrite_with_debug(0, p.code, &lines, &[local], &mut out)
                .unwrap();
            assert_eq!(&out[..n], expected);
            let p = Chunk::parse(&out[..n]).unwrap().prototype(0).unwrap();
            assert_eq!(p.locals().next(), Some(local));
        }
        let local = Local {
            name: Some(b"foo"),
            start: 4,
            end: 8,
        };
        assert_eq!(
            chunk.rewrite_with_debug(0, p.code, &[1, usize::MAX], &[local], &mut []),
            Err(Error::Range)
        );
        let n = chunk
            .rewrite_with_debug(0, p.code, &[0, i32::MAX as usize], &[local], &mut out)
            .unwrap();
        let p = Chunk::parse(&out[..n]).unwrap().prototype(0).unwrap();
        assert_eq!(p.line(4), Ok(Some(i32::MAX as usize)));
        assert_eq!(p.locals().next(), Some(local));
        assert_eq!(p.child(0).unwrap().line(0), Ok(Some(100)));
    }
}

#[cfg(feature = "relocate")]
#[test]
fn legacy_splice_retains_group_locations_and_all_other_records() {
    for f in formats() {
        let (head, tail) = match f.version {
            51 => (34 | 1 << 23, 512), // SETLIST + raw data
            52 => (2, 39),             // LOADKX + EXTRAARG
            _ => (2, 46),
        };
        let bytes = f.chunk(&[0, f.ret()]);
        let chunk = Chunk::parse(&bytes).unwrap();
        let grouped = f.words(&[head, tail]);
        let mut scratch = [0; 16];
        let mut out = vec![0xaa; bytes.len() + 16];
        assert_eq!(
            chunk.splice_with_debug(0, 4..4, &grouped, &[2], &mut scratch, &mut out),
            Err(Error::Context)
        );
        assert!(out.iter().all(|&b| b == 0xaa));
        let n = chunk
            .splice_with_debug(0, 4..4, &grouped, &[2, 900], &mut scratch, &mut out)
            .unwrap();
        assert_eq!(n, bytes.len() + 16);
        let expanded = Chunk::parse(&out[..n]).unwrap();
        let p = expanded.prototype(0).unwrap();
        assert_eq!(
            p.word_lines().collect::<Vec<_>>(),
            [Ok(Some(100)), Ok(Some(2)), Ok(Some(900)), Ok(Some(101))]
        );
        assert_eq!(p.locals().next().unwrap().end, 16);
        assert_eq!(p.child(0).unwrap().line(0), Ok(Some(100)));
        let mut back = vec![0; bytes.len()];
        let n = expanded
            .splice_with_debug(0, 4..12, &[], &[], &mut scratch, &mut back)
            .unwrap();
        assert_eq!(&back[..n], bytes);
    }
}

#[test]
fn list_payload_cannot_impersonate_a_lua51_iterator() {
    for f in formats().filter(|f| f.version == 51) {
        // Branch into JMP, just after SETLIST data whose low six bits
        // happen to be the opcode of TFORLOOP.
        let code = [f.jump(2), 34 | 1 << 23, 33, f.jump(0), f.ret()];
        let bytes = f.chunk(&code);
        let p = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
        assert_eq!(p.instruction(8), Err(Error::Context));
        #[cfg(feature = "relocate")]
        {
            let mut scratch = [0; 24];
            let moved = p.splice(16..16, &[0; 4], &mut scratch).unwrap();
            assert_eq!(&moved[12..16], &f.u32(f.jump(1)));
        }
    }
}

#[test]
fn twelve_legacy_abi_combinations() {
    for f in formats() {
        let bytes = f.chunk(&[1, f.ret()]);
        let chunk = Chunk::parse(&bytes).unwrap();
        assert_eq!(chunk.profile().mode, u32::from(f.version));
        assert_eq!(chunk.profile().options, if f.big { BIG_ENDIAN } else { 0 });
        assert_eq!(chunk.prototype_count(), 2);
        let p = chunk.prototype(0).unwrap();
        assert_eq!(p.child(0).unwrap().index, 1);
        assert!(p.child(1).is_err());
        assert_eq!(p.source, Some(&b"@test"[..]));
        assert_eq!(p.line(4), Ok(Some(101)));
        assert_eq!(p.locals().next().unwrap().end, 8);
        assert_eq!(
            p.constants().collect::<Vec<_>>(),
            [
                Constant::Boolean(true),
                Constant::Number(2.5),
                Constant::String(&[b'x'; 300])
            ]
        );
        assert_eq!(p.instruction(2), Err(Error::Alignment));
        assert_eq!(p.instruction(8), Err(Error::Range));
        for end in 0..bytes.len() {
            assert!(
                Chunk::parse(&bytes[..end]).is_err(),
                "accepted truncated chunk at {end}"
            );
        }
        let mut malformed = bytes.clone();
        malformed[p.code_offset - 4..p.code_offset].copy_from_slice(&f.u32(u32::MAX));
        assert!(matches!(Chunk::parse(&malformed), Err(Error::Range)));
        malformed = bytes.clone();
        malformed[if f.version == 53 { 13 } else { 8 }] = 3;
        assert!(matches!(Chunk::parse(&malformed), Err(Error::Profile)));
        if f.version != 53 {
            malformed = bytes.clone();
            let source = p.source.unwrap();
            let start = source.as_ptr() as usize - bytes.as_ptr() as usize;
            malformed[start + source.len()] = 1;
            assert!(matches!(Chunk::parse(&malformed), Err(Error::Invalid)));
        }
        if f.version != 51 {
            let child = p.child(0).unwrap();
            let at = child.upvalues.as_ptr() as usize - bytes.as_ptr() as usize;
            for (slot, value) in [(0, 2), (1, 2), (3, 1)] {
                let mut damaged = bytes.clone();
                damaged[at + slot] = value;
                assert!(Chunk::parse(&damaged).is_err());
            }
        }
        #[cfg(feature = "encode")]
        {
            use varcha_lua::chunk::DebugPolicy::*;
            let mut out = vec![0xaa; bytes.len() + 4];
            let next = f.words(&[0, 1, f.ret()]);
            assert_eq!(
                chunk.rewrite(0, &next, Preserve, &mut out),
                Err(Error::Context)
            );
            let Err(Error::Capacity(required)) =
                chunk.rewrite(0, &next, DropLocations, &mut out[..8])
            else {
                panic!()
            };
            assert!(out.iter().all(|&b| b == 0xaa));
            let n = chunk.rewrite(0, &next, DropLocations, &mut out).unwrap();
            assert_eq!(n, required);
            let root = Chunk::parse(&out[..n]).unwrap().prototype(0).unwrap();
            assert_eq!(root.code, next);
            assert_eq!(root.line(4), Ok(None));
            assert_eq!(root.source, p.source);
            assert_eq!(root.child(0).unwrap().line(0), Ok(Some(100)));
        }
    }
}

#[test]
fn raw_list_data_and_closure_words_are_not_entry_points() {
    for f in formats().filter(|f| f.version == 51) {
        let words = [34 | 1 << 23, 34, 36, 0, 4, 0, f.ret()];
        let bytes = f.chunk(&words);
        let root = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
        assert_eq!(root.instructions().count(), 4);
        let closure = root.instruction(8).unwrap();
        assert_eq!(closure.advance, 12);
        assert_eq!(closure.operands[2], Operand::Bytes(&root.code[12..20]));
        assert_eq!(closure.effects.reads, 6);
        for at in [4, 12, 16] {
            assert_eq!(root.instruction(at), Err(Error::Context));
            let bad = f.words(&[&[f.jump(at as i32 / 4)][..], &words].concat());
            assert_eq!(root.check_code(&bad), Err(Error::Context));
        }
        for at in [0, 8, 20, 24] {
            let good = f.words(&[&[f.jump(at / 4)][..], &words].concat());
            root.check_code(&good).unwrap();
        }
        for bad in [2, 0x01000000, 4 | 1 << 23] {
            assert!(root.check_code(&f.words(&[36, 0, bad, f.ret()])).is_err());
        }
        let up = Capture {
            in_stack: false,
            index: 0,
            kind: 0,
        };
        assert_eq!(root.closure_capture(8, 1), Ok(up));
        #[cfg(feature = "format")]
        {
            let mut text = String::new();
            varcha_lua::format(&closure, Default::default(), &mut text).unwrap();
            assert_eq!(text, "CLOSURE R0, P0, [R0, U0]");
        }
        #[cfg(feature = "asm")]
        {
            let mut changed = [0xaa; 12];
            let data = [up.binding_word(root.profile()).unwrap(), f.u32(0)].concat();
            let edited = varcha_lua::assemble(
                root.profile(),
                36,
                &[Operand::Reg(1), Operand::Index(0), Operand::Bytes(&data)],
            )
            .unwrap();
            assert_eq!(edited.advance, 12);
            assert_eq!(
                varcha_lua::encode(&edited, 0, &mut changed[..8]),
                Err(Error::Capacity(12))
            );
            assert_eq!(changed, [0xaa; 12]);
            varcha_lua::encode(&edited, 0, &mut changed).unwrap();
            assert_eq!(changed.as_slice(), f.words(&[36 | 64, 4, 0]));
        }
    }
}

#[test]
fn loadkx_and_setlist_require_extraarg() {
    for f in formats().filter(|f| f.version != 51) {
        let (extra, list, closure) = if f.version == 52 {
            (39, 36, 37)
        } else {
            (46, 43, 44)
        };
        let list = list | 1 << 23;
        let bytes = f.chunk(&[2, extra | 128, list, extra | 64, closure, f.ret()]);
        let p = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
        assert_eq!(p.instructions().count(), 4);
        assert_eq!(p.instruction(0).unwrap().operands[1], Operand::Index(2));
        assert_eq!(p.instruction(4), Err(Error::Context));
        assert_eq!(p.closure_capture(16, 1).unwrap().index, 0);
        for words in [
            [2, extra | 192, f.ret(), f.ret()],
            [2, 0, f.ret(), f.ret()],
            [f.jump(1), 2, extra, f.ret()],
            [3 | 1 << 14, list, extra, f.ret()],
            [extra, 0, 0, f.ret()],
        ] {
            assert!(p.check_code(&f.words(&words)).is_err());
        }
        assert_eq!(
            p.profile().mode,
            if f.version == 52 {
                Dialect::Lua52 as u32
            } else {
                Dialect::Lua53 as u32
            }
        );
    }
}

#[test]
fn legacy_open_results_follow_encoded_b_and_c_fields() {
    for f in formats() {
        let (vararg, list, loadbool) = match f.version {
            51 => (37, 34, 2),
            52 => (38, 36, 3),
            _ => (45, 43, 3),
        };
        let ret = f.ret() & 63;
        let tail = ret - 1;
        let call = ret - 2;
        let produce = call | 1 << 23;
        let consume = call | 1 << 14;
        let chain = [produce, call, tail, ret, produce, list | 1 << 14, f.ret()];
        let bytes = f.chunk(&chain);
        let mut p = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
        assert_eq!(p.instruction(4).unwrap().mnemonic, "CALL");
        for bad in [
            [produce, 0, ret, f.ret()],
            [produce, f.ret(), 0, f.ret()],
            [0, consume, 0, f.ret()],
            [f.jump(1), produce, ret, f.ret()],
            [loadbool | 1 << 14, produce, ret, f.ret()],
        ] {
            assert_eq!(p.check_code(&f.words(&bad)), Err(Error::Context));
        }
        assert_eq!(
            p.check_code(&f.words(&[tail | 1 << 23])),
            Err(Error::Context)
        );
        #[cfg(feature = "relocate")]
        {
            let mut scratch = [0; 40];
            for cut in [4, 8, 12, 20] {
                assert_eq!(
                    p.splice(cut..cut, &[0; 4], &mut scratch),
                    Err(Error::Context)
                );
            }
            assert_eq!(p.splice(0..16, &[], &mut scratch).unwrap(), &p.code[16..]);
        }
        p.vararg = true;
        p.check_code(&f.words(&[vararg, consume, vararg | 2 << 23, f.ret()]))
            .unwrap();
        assert_eq!(
            p.check_code(&f.words(&[vararg, f.ret()])),
            Err(Error::Context)
        );
    }
}

#[test]
#[cfg(feature = "relocate")]
fn splice_moves_direct_targets_and_protects_implicit_groups() {
    use varcha_lua::chunk::DebugPolicy;
    for f in formats() {
        let bytes = f.chunk(&[f.jump(1), 0, f.jump(-3), f.ret()]);
        let chunk = Chunk::parse(&bytes).unwrap();
        let p = chunk.prototype(0).unwrap();
        let mut scratch = [0; 48];
        let inserted = f.words(&[0, 0]);
        assert_eq!(
            p.splice(4..4, &inserted, &mut scratch[..4]),
            Err(Error::Scratch(24))
        );
        assert_eq!(p.splice(2..4, &[], &mut scratch), Err(Error::Alignment));
        assert_eq!(p.splice(8..12, &[], &mut scratch), Err(Error::Context));
        assert_eq!(
            p.splice(4..12, &inserted, &mut scratch),
            Err(Error::Context)
        );
        let replace = p.splice(8..12, &inserted, &mut scratch).unwrap();
        assert_eq!(replace, f.words(&[f.jump(1), 0, 0, 0, f.ret()]));
        let remove = p.splice(4..8, &[], &mut scratch).unwrap();
        assert_eq!(remove, f.words(&[f.jump(0), f.jump(-2), f.ret()]));
        let code = p.splice(8..8, &inserted, &mut scratch).unwrap();
        assert_eq!(code, f.words(&[f.jump(3), 0, 0, 0, f.jump(-5), f.ret()]));
        let mut out = vec![0; bytes.len() + 8];
        let n = chunk
            .rewrite(0, code, DebugPolicy::DropLocations, &mut out)
            .unwrap();
        let moved = Chunk::parse(&out[..n]).unwrap().prototype(0).unwrap();
        assert_eq!(moved.code, code);
        assert!(
            moved
                .instruction(0)
                .unwrap()
                .operands()
                .contains(&Operand::Target(16))
        );
        assert!(
            moved
                .instruction(16)
                .unwrap()
                .operands()
                .contains(&Operand::Target(0))
        );

        let (head, tail, eq, loadbool) = match f.version {
            51 => (34 | 1 << 23, 512, 23, 2),
            52 => (2, 39, 24, 3),
            _ => (2, 46, 31, 3),
        };
        let bytes = f.chunk(&[head, tail, eq, f.jump(0), loadbool | 1 << 14, 0, f.ret()]);
        let p = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
        for at in [4, 12, 20] {
            assert_eq!(
                p.splice(at..at, &inserted, &mut scratch),
                Err(Error::Context)
            );
        }
        let bytes = f.chunk(&[0, 0, f.ret()]);
        let p = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
        // A newly inserted LOADBOOL must not implicitly consume a surviving word.
        assert_eq!(
            p.splice(0..0, &f.u32(loadbool | 1 << 14), &mut scratch),
            Err(Error::Context)
        );
        if f.version == 51 {
            let bytes = f.chunk(&[36, 0, 4, f.ret()]);
            let p = Chunk::parse(&bytes).unwrap().prototype(0).unwrap();
            assert_eq!(p.splice(4..4, &inserted, &mut scratch), Err(Error::Context));
            assert_eq!(
                p.splice(0..0, &inserted, &mut scratch).unwrap(),
                f.words(&[0, 0, 36, 0, 4, f.ret()])
            );
        }
    }
}
