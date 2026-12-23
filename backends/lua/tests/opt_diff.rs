#![cfg(feature = "format")]
use std::collections::BTreeMap;
use std::fmt::{self, Write};
use varcha_core::printing::Printer;
use varcha_core::{Profile, State, Syntax, Target};
use varcha_lua::chunk::{Chunk, Prototype};
use varcha_lua::*;

const LOCK: &str = include_str!("../FORMS.psv");

struct CountWriter {
    text: String,
    calls: usize,
}

impl CountWriter {
    fn new() -> Self {
        Self {
            text: String::new(),
            calls: 0,
        }
    }
}

impl Write for CountWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.calls += 1;
        self.text.push_str(s);
        Ok(())
    }
}

fn decode_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn parse_lock() -> BTreeMap<(u32, u32), (Vec<u8>, &'static str)> {
    let mut lines = LOCK.lines();
    assert_eq!(lines.next().unwrap(), "profile|form|bytes|mnemonic");
    let mut out = BTreeMap::new();
    for line in lines {
        let cols: Vec<&str> = line.split('|').collect();
        let mode: u32 = cols[0].parse().unwrap();
        let form = u32::from_str_radix(cols[1], 16).unwrap();
        out.insert((mode, form), (decode_hex(cols[2]), cols[3]));
    }
    out
}

fn extra_code(mode: u32) -> Option<u32> {
    match mode {
        52 => Some(39),
        53 => Some(46),
        54 => Some(82),
        _ => None,
    }
}

fn requires_companion(mode: u32, op: u8) -> bool {
    matches!(
        (mode, op),
        (51, 34) | (52, 2 | 36) | (53, 2 | 43) | (54, 4 | 19)
    )
}

fn render_ref(i: &varcha_core::Instruction<'_>) -> String {
    let mut out = String::new();
    render(i, &mut Printer::plain(&mut out, Syntax::Default)).unwrap();
    out
}

fn check_format(p: Profile, bytes: &[u8], ip: u64) {
    let (i, _) = decode(p, bytes, ip, State::default(), true).unwrap();
    let expected = render_ref(&i);
    let mut w = CountWriter::new();
    format(&i, Syntax::Default, &mut w).unwrap();
    assert_eq!(w.text, expected, "format mismatch for {p:?} {bytes:02x?}");
    assert_eq!(w.calls, 1, "expected 1 write_str for {p:?} {bytes:02x?}");

    let inst = CompactDecoder::new(p)
        .unwrap()
        .decode_inst(bytes, ip, true)
        .unwrap();
    let mut wi = CountWriter::new();
    format_inst(&inst, &mut wi).unwrap();
    assert_eq!(
        wi.text, expected,
        "format_inst mismatch for {p:?} {bytes:02x?}"
    );
    assert_eq!(
        wi.calls, 1,
        "expected 1 write_str in format_inst for {p:?} {bytes:02x?}"
    );
}

#[test]
fn locked_forms_format_differential_and_single_write() {
    let lock = parse_lock();
    assert_eq!(lock.len(), 409);
    for ((mode, form), (bytes, _mnem)) in &lock {
        let op = *form as u8;
        let raw_p = Profile::new(Target::Lua, *mode).with_options(RAW_WORDS);
        check_format(raw_p, bytes, 0x40);
        let word = u32::from_le_bytes(bytes.as_slice().try_into().unwrap());
        let be = word.to_be_bytes();
        check_format(raw_p.with_options(RAW_WORDS | BIG_ENDIAN), &be, 0x40);

        let grouped = Profile::new(Target::Lua, *mode);
        if extra_code(*mode) == Some(u32::from(op)) {
            continue;
        }
        if requires_companion(*mode, op) {
            let payload = if *mode == 51 {
                0x12345678u32
            } else {
                (7u32 << if *mode == 54 { 7 } else { 6 }) | extra_code(*mode).unwrap()
            };
            let mut pair = [0u8; 8];
            pair[..4].copy_from_slice(bytes);
            pair[4..].copy_from_slice(&payload.to_le_bytes());
            check_format(grouped, &pair, 0x40);
        } else {
            check_format(grouped, bytes, 0x40);
        }
    }
    // Check Lua 5.1 CLOSURE with inline captures (1..=4).
    let mut cl = vec![];
    cl.extend((36u32 | (1 << 14)).to_le_bytes()); // CLOSURE R0, P1
    cl.extend(0u32.to_le_bytes()); // MOVE R0, R0
    cl.extend(4u32.to_le_bytes()); // GETUPVAL R0, U0
    let dec = CompactDecoder::new(Dialect::Lua51.profile()).unwrap();
    let (ci, _) = dec
        .read_closure(&cl, 0x10, 2, State::default(), true)
        .unwrap();
    let expanded = ci.expand();
    let expected = render_ref(&expanded);
    let mut w = CountWriter::new();
    format(&expanded, Syntax::Default, &mut w).unwrap();
    assert_eq!(w.text, expected);
    assert_eq!(w.calls, 1);
    let inst = ci.try_inst().unwrap();
    let mut wi = CountWriter::new();
    format_inst(&inst, &mut wi).unwrap();
    assert_eq!(wi.text, expected);
    assert_eq!(wi.calls, 1);
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend(v.to_le_bytes());
}

fn push_varint54(out: &mut Vec<u8>, mut v: usize) {
    let mut buf = [0u8; 10];
    let mut n = 0;
    loop {
        buf[n] = (v & 0x7f) as u8;
        v >>= 7;
        n += 1;
        if v == 0 {
            break;
        }
    }
    buf[0] |= 0x80;
    for b in buf[..n].iter().rev() {
        out.push(*b);
    }
}

fn push_str_old(out: &mut Vec<u8>, s: Option<&[u8]>) {
    match s {
        None => push_u32(out, 0),
        Some(b) => {
            push_u32(out, (b.len() + 1) as u32);
            out.extend(b);
            out.push(0);
        }
    }
}

fn push_str53(out: &mut Vec<u8>, s: Option<&[u8]>) {
    match s {
        None => out.push(0),
        Some(b) => {
            out.push((b.len() + 1) as u8);
            out.extend(b);
        }
    }
}

fn push_str54(out: &mut Vec<u8>, s: Option<&[u8]>) {
    match s {
        None => push_varint54(out, 0),
        Some(b) => {
            push_varint54(out, b.len() + 1);
            out.extend(b);
        }
    }
}

fn ret0_51() -> u32 {
    30 | (1 << 23)
}

fn ret0_52() -> u32 {
    31 | (1 << 23)
}

fn ret0_53() -> u32 {
    38 | (1 << 23)
}

fn ret0_54() -> u32 {
    71
}

fn build_chunk51() -> Vec<u8> {
    let mut out = Vec::new();
    // Header: Lua 5.1, official, LE, int=4, size_t=4, inst=4, num=8, integral=0.
    out.extend([0x1b, b'L', b'u', b'a', 0x51, 0, 1, 4, 4, 4, 8, 0]);
    fn emit_proto(
        out: &mut Vec<u8>,
        src: Option<&[u8]>,
        first: u32,
        last: u32,
        children: &[&[u8]],
    ) {
        push_str_old(out, src);
        push_u32(out, first);
        push_u32(out, last);
        out.extend([1, 0, 0, 2]); // nups=1, params=0, vararg=0, stack=2
        push_u32(out, 1);
        push_u32(out, ret0_51());
        push_u32(out, 0); // constants
        push_u32(out, children.len() as u32);
        for c in children {
            out.extend(*c);
        }
        push_u32(out, 1); // lines
        push_u32(out, first);
        push_u32(out, 1); // locals
        push_str_old(out, Some(b"x"));
        push_u32(out, 0);
        push_u32(out, 1);
        push_u32(out, 1); // upvalue names
        push_str_old(out, Some(b"u0"));
    }
    let mut grand = Vec::new();
    emit_proto(&mut grand, None, 10, 12, &[]);
    let mut child1 = Vec::new();
    emit_proto(&mut child1, None, 5, 15, &[&grand]);
    let mut child2 = Vec::new();
    emit_proto(&mut child2, Some(b"c2"), 20, 25, &[]);
    emit_proto(&mut out, Some(b"@root.lua"), 1, 30, &[&child1, &child2]);
    out
}

fn build_chunk52() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend([0x1b, b'L', b'u', b'a', 0x52, 0, 1, 4, 4, 4, 8, 0]);
    out.extend(b"\x19\x93\r\n\x1a\n");
    fn emit_proto(
        out: &mut Vec<u8>,
        src: Option<&[u8]>,
        first: u32,
        last: u32,
        children: &[&[u8]],
    ) {
        push_u32(out, first);
        push_u32(out, last);
        out.extend([0, 0, 2]); // params=0, vararg=0, stack=2
        push_u32(out, 1);
        push_u32(out, ret0_52());
        push_u32(out, 0); // constants
        push_u32(out, children.len() as u32);
        for c in children {
            out.extend(*c);
        }
        push_u32(out, 1); // upvalues
        out.extend([0, 0]);
        push_str_old(out, src); // 5.2 source in debug
        push_u32(out, 1); // lines
        push_u32(out, first);
        push_u32(out, 1); // locals
        push_str_old(out, Some(b"y"));
        push_u32(out, 0);
        push_u32(out, 1);
        push_u32(out, 1); // upvalue names
        push_str_old(out, Some(b"uv"));
    }
    let mut c1 = Vec::new();
    emit_proto(&mut c1, Some(b"c1"), 5, 8, &[]);
    let mut c2 = Vec::new();
    emit_proto(&mut c2, None, 10, 12, &[]);
    emit_proto(&mut out, Some(b"@r52.lua"), 0, 0, &[&c1, &c2]);
    out
}

fn build_chunk53() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend([0x1b, b'L', b'u', b'a', 0x53, 0]);
    out.extend(b"\x19\x93\r\n\x1a\n");
    out.extend([4, 4, 4, 8, 8]);
    out.extend(0x5678i64.to_le_bytes());
    out.extend(370.5f64.to_le_bytes());
    out.push(1); // root upvalues
    fn emit_proto(
        out: &mut Vec<u8>,
        src: Option<&[u8]>,
        first: u32,
        last: u32,
        children: &[&[u8]],
    ) {
        push_str53(out, src);
        push_u32(out, first);
        push_u32(out, last);
        out.extend([0, 0, 2]);
        push_u32(out, 1);
        push_u32(out, ret0_53());
        push_u32(out, 0); // constants
        push_u32(out, 1); // upvalues
        out.extend([0, 0]);
        push_u32(out, children.len() as u32);
        for c in children {
            out.extend(*c);
        }
        push_u32(out, 1); // lines
        push_u32(out, first);
        push_u32(out, 1); // locals
        push_str53(out, Some(b"z"));
        push_u32(out, 0);
        push_u32(out, 1);
        push_u32(out, 1); // upvalue names
        push_str53(out, Some(b"_ENV"));
    }
    let mut c1 = Vec::new();
    emit_proto(&mut c1, None, 2, 4, &[]);
    let mut c2 = Vec::new();
    emit_proto(&mut c2, Some(b"c2"), 8, 12, &[]);
    emit_proto(&mut out, Some(b"@r53.lua"), 0, 0, &[&c1, &c2]);
    out
}

fn build_chunk54() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend([0x1b, b'L', b'u', b'a', 0x54, 0]);
    out.extend(b"\x19\x93\r\n\x1a\n");
    out.extend([4, 8, 8]);
    out.extend(0x5678i64.to_le_bytes());
    out.extend(370.5f64.to_le_bytes());
    out.push(1); // root upvalues
    fn emit_proto(
        out: &mut Vec<u8>,
        src: Option<&[u8]>,
        first: usize,
        last: usize,
        children: &[&[u8]],
    ) {
        push_str54(out, src);
        push_varint54(out, first);
        push_varint54(out, last);
        out.extend([0, 0, 2]);
        push_varint54(out, 2); // 2 code words to exercise 0x80 absolute line anchor + delta
        push_u32(out, 0); // MOVE R0, R0
        push_u32(out, ret0_54());
        push_varint54(out, 0); // constants
        push_varint54(out, 1); // upvalues
        out.extend([0, 0, 0]);
        push_varint54(out, children.len());
        for c in children {
            out.extend(*c);
        }
        push_varint54(out, 2); // 2 line deltas
        out.extend([0x80, 3]); // pc=0 absolute anchor, pc=1 +3
        push_varint54(out, 1); // 1 absolute line entry
        push_varint54(out, 0); // pc = 0
        push_varint54(out, first + 1000); // line
        push_varint54(out, 1); // locals
        push_str54(out, Some(b"w"));
        push_varint54(out, 0);
        push_varint54(out, 2);
        push_varint54(out, 1); // upvalue names
        push_str54(out, Some(b"_ENV"));
    }
    let mut grand = Vec::new();
    emit_proto(&mut grand, None, 30, 40, &[]);
    let mut c1 = Vec::new();
    emit_proto(&mut c1, None, 10, 50, &[&grand]);
    let mut c2 = Vec::new();
    emit_proto(&mut c2, Some(b"leaf"), 60, 70, &[]);
    emit_proto(&mut out, Some(b"@r54.lua"), 0, 0, &[&c1, &c2]);
    out
}

fn collect_tree<'a>(p: Prototype<'a>, out: &mut Vec<Prototype<'a>>) {
    out.push(p);
    for child in p.children() {
        collect_tree(child.unwrap(), out);
    }
}

fn assert_proto_eq(a: &Prototype<'_>, b: &Prototype<'_>) {
    assert_eq!(a.index, b.index);
    assert_eq!(a.parent, b.parent);
    assert_eq!(a.source, b.source);
    assert_eq!(a.first_line, b.first_line);
    assert_eq!(a.last_line, b.last_line);
    assert_eq!(a.parameters, b.parameters);
    assert_eq!(a.vararg, b.vararg);
    assert_eq!(a.stack_size, b.stack_size);
    assert_eq!(a.code_offset, b.code_offset);
    assert_eq!(a.code, b.code);
    assert_eq!(a.constant_count, b.constant_count);
    assert_eq!(a.child_count, b.child_count);
    assert_eq!(a.upvalue_count, b.upvalue_count);
    assert_eq!(a.upvalues, b.upvalues);
    assert_eq!(a.local_count, b.local_count);
    assert_eq!(a.named_upvalues, b.named_upvalues);
    assert_eq!(a.profile(), b.profile());
    assert_eq!(
        a.constants().collect::<Vec<_>>(),
        b.constants().collect::<Vec<_>>()
    );
    assert_eq!(
        a.locals().collect::<Vec<_>>(),
        b.locals().collect::<Vec<_>>()
    );
    assert_eq!(
        a.upvalue_names().collect::<Vec<_>>(),
        b.upvalue_names().collect::<Vec<_>>()
    );
    assert_eq!(
        a.word_lines().map(Result::unwrap).collect::<Vec<_>>(),
        b.word_lines().map(Result::unwrap).collect::<Vec<_>>()
    );
    a.verify().unwrap();
}

#[test]
fn chunk_prototype_matches_full_tree_across_dialects() {
    for bytes in [
        build_chunk51(),
        build_chunk52(),
        build_chunk53(),
        build_chunk54(),
    ] {
        let chunk = Chunk::parse(&bytes).unwrap();
        let root = chunk.prototype(0).unwrap();
        let mut expected = Vec::new();
        collect_tree(root, &mut expected);
        assert_eq!(expected.len(), chunk.prototype_count());
        for (i, ref_p) in expected.iter().enumerate() {
            let selected = chunk.prototype(i).unwrap();
            assert_proto_eq(&selected, ref_p);
        }
        assert!(chunk.prototype(chunk.prototype_count()).is_err());
    }
}
