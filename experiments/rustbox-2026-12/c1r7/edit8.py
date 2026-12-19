p = 'backends/x86/src/read/compact/index.rs'
s = open(p, 'rb').read().decode().replace('\r\n', '\n')
def rep(old, new):
    global s
    assert s.count(old) == 1, old[:60]
    s = s.replace(old, new)
rep('''    let os = OS;
    let mut at = usize::from(os);
    let b = if os { w.next(at)? } else { first };
    // The opcode's position follows the REX test itself, not the REX
    // value: the next instruction waits on this chain.
    let is_rex = b & 0xf0 == 0x40;
    let rex = if is_rex { b } else { 0 };
    at += usize::from(is_rex);
    let primary = w.next(at)?;
    let raw = if primary == 0x0f {
        if os {
            return Ok(None);
        }
        at += 1;
        0x100 | usize::from(w.next(at)?)
    } else {
        usize::from(primary)
    };
''', '''    let os = OS;
    let (rex, at, raw, sib) = if FULL {
        match head_bytes::<OS>(w.bytes()) {
            Some(bytes) => bytes,
            None => return Ok(None),
        }
    } else {
        let mut at = usize::from(os);
        let b = if os { w.next(at)? } else { first };
        // The opcode's position follows the REX test itself, not the REX
        // value: the next instruction waits on this chain.
        let is_rex = b & 0xf0 == 0x40;
        let rex = if is_rex { b } else { 0 };
        at += usize::from(is_rex);
        let primary = w.next(at)?;
        let raw = if primary == 0x0f {
            if os {
                return Ok(None);
            }
            at += 1;
            0x100 | usize::from(w.next(at)?)
        } else {
            usize::from(primary)
        };
        (rex, at, raw, (0, 0))
    };
''')
rep('''    let mut end = at + 1;
    // Zero padding reads as a ModRM of zero and a SIB without a base.
    let mr = w.at(end);
''', '''    let mut end = at + 1;
    // Zero padding reads as a ModRM of zero and a SIB without a base.
    let mr = if FULL { sib.0 } else { w.at(end) };
''')
rep('''    let no_base = mr & 0xc7 == 4 && w.at(end + 1) & 7 == 5;''', '''    let no_base = mr & 0xc7 == 4 && if FULL { sib.1 } else { w.at(end + 1) } & 7 == 5;''')
rep('''/// Long-mode plain recognition. `OS` states whether the head starts with
/// an operand-size override; without it, a leading 66 returns None.
#[inline(always)]''', '''/// The REX byte or zero, the opcode's position, the opcode as a `CACHE`
/// index, and the ModRM and SIB candidates after it, of a head in the
/// complete window `w`, after 66 for `OS`. The next instruction's start
/// waits on these bytes, so they are chosen by the REX test between bytes
/// at fixed positions, all in one word, rather than read at the position
/// it gives.
#[inline(always)]
fn head_bytes<const OS: bool>(w: &[u8; 16]) -> Option<(u8, usize, usize, (u8, u8))> {
    use core::hint::select_unpredictable as pick;
    let os = usize::from(OS);
    let Some(&bytes) = w[os..].first_chunk() else {
        unreachable!()
    };
    let word = u64::from_le_bytes(bytes);
    let is_rex = word & 0xf0 == 0x40;
    let mut s = pick(is_rex, word >> 8, word);
    let mut at = os + usize::from(is_rex);
    let raw = if s & 0xff == 0x0f {
        if OS {
            return None;
        }
        at += 1;
        s >>= 8;
        0x100 | (s & 0xff) as usize
    } else {
        (s & 0xff) as usize
    };
    let rex = pick(is_rex, word as u8, 0);
    Some((rex, at, raw, ((s >> 8) as u8, (s >> 16) as u8)))
}

/// Long-mode plain recognition. `OS` states whether the head starts with
/// an operand-size override; without it, a leading 66 returns None.
#[inline(always)]''')
open(p, 'wb').write(s.replace('\n', '\r\n').encode())
print('ok')
