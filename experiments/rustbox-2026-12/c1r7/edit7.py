p = 'backends/x86/src/read/compact/index.rs'
s = open(p, 'rb').read().decode().replace('\r\n', '\n')
start = s.index('fn recognize_full<T, const OS: bool>(')
end = s.index('\n}\n', start) + 3
s = s[:start] + '''fn recognize_full<T, const OS: bool>(
    p: &Profile,
    w: &[u8; 16],
    finish: impl FnOnce(Head, u8, u8) -> T,
) -> Option<T> {
    use core::hint::select_unpredictable as pick;
    if (w[0] == 0x66) != OS {
        return None;
    }
    let os = usize::from(OS);
    // Eight bytes from the REX candidate in one word, so that the bytes
    // from the opcode on are one value chosen by the REX test.
    let Some(&bytes) = w[os..].first_chunk() else {
        unreachable!()
    };
    let word = u64::from_le_bytes(bytes);
    let is_rex = word & 0xf0 == 0x40;
    let mut s = pick(is_rex, word >> 8, word);
    // The position after the opcode.
    let mut next = os + usize::from(is_rex) + 1;
    let raw = if s & 0xff == 0x0f {
        if OS {
            return None;
        }
        s >>= 8;
        next += 1;
        0x100 | (s & 0xff) as usize
    } else {
        (s & 0xff) as usize
    };
    let mr = (s >> 8) as u8;
    // The length first, from the fewest loads: the next start waits on
    // it. REX.W, then an operand-size override, selects the variant.
    let variant = if word & 0xf8 == 0x48 { 1 } else { os * 2 };
    let lengths = LENGTHS[raw & (PRIMARY - 1)][variant];
    // A SIB byte without a base after mod 00 adds a disp32.
    let no_base = (s >> 8) & 0x07c7 == 0x0504;
    let address = usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    let modrm = lengths & HAS_MODRM != 0;
    let mut full = if modrm { address } else { 0 } + usize::from(lengths & 15) + next;
    if raw | 1 == 0xf7 && mr & 0x30 == 0 {
        // TEST, the only member of F6 and F7 with an immediate.
        core::hint::cold_path();
        full += usize::from(TEST_TAILS[raw & 1][variant]);
    }
    // No plain head is longer than 15 bytes. Tested first, so that the
    // length is complete before the other tests, which then need none of
    // its values.
    if full > 15 {
        return None;
    }
    // Both operands are local values. Avoid branching on REX.B alone for
    // the rare 90h alias or on every LEA before checking its ModRM.
    if (raw == 0x90) & (word & 0xf1 == 0x41) {
        return None;
    }
    let mut e = &CACHE[raw];
    if e.layout.is_none() {
        // One test for a miss and the NOP group.
        if usize::from(e.key) <= WIDE_NOP
            && (e.key == 0 || p.extensions_hi & FORCE_RESERVED_NOP != 0)
        {
            return None;
        }
        let g = (mr >> 3) & 7;
        e = &CACHE[(usize::from(e.key) + usize::from(g)) & (CAPACITY - 1)];
    }
    let layout = e.layout?;
    if OS && e.flow != Flow::Next {
        return None;
    }
    if (raw == 0x8d) & (mr >= 0xc0) {
        return None;
    }
    let width = e.widths[variant];
    debug_assert_eq!(next + width.tail() + if modrm { address } else { 0 }, full);
    debug_assert_eq!(layout.modrm(), modrm);
    let head = Head {
        code: u32::from(e.key) | forms::size_bits(width.tag()),
        len: full as u8,
        offset: next as u8 - 1,
        flow: e.flow,
        layout,
        modifiers: 0,
        _abi: 0,
    };
    Some(finish(head, pick(is_rex, word as u8, 0), mr))
}
''' + s[end:]
open(p, 'wb').write(s.replace('\n', '\r\n').encode())
print('ok')
