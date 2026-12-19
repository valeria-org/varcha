//! Register spellings, computed once at compile time from the naming rules.
use super::super::Register;

/// An ASCII name padded to eight bytes. Writers copy all eight bytes and
/// advance by `len`, so a name costs one store.
#[derive(Clone, Copy)]
pub(super) struct Name {
    pub bytes: [u8; 8],
    pub len: u8,
}

impl Name {
    pub(super) const fn new(text: &[u8]) -> Self {
        let mut bytes = [0; 8];
        let mut n = 0;
        while n < text.len() {
            bytes[n] = text[n];
            n += 1;
        }
        Self {
            bytes,
            len: text.len() as u8,
        }
    }
    const fn word(self) -> u64 {
        assert!(self.len <= 7);
        u64::from_le_bytes([
            self.bytes[0],
            self.bytes[1],
            self.bytes[2],
            self.bytes[3],
            self.bytes[4],
            self.bytes[5],
            self.bytes[6],
            self.len,
        ])
    }
    // A short stem followed by a decimal register number below 100.
    const fn numbered(stem: &[u8], k: u8, suffix: &[u8]) -> Self {
        let mut name = Self::new(stem);
        let mut n = name.len as usize;
        if k >= 10 {
            name.bytes[n] = b'0' + k / 10;
            n += 1;
        }
        name.bytes[n] = b'0' + k % 10;
        n += 1;
        let mut s = 0;
        while s < suffix.len() {
            name.bytes[n] = suffix[s];
            n += 1;
            s += 1;
        }
        name.len = n as u8;
        name
    }
    pub fn text(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

pub(super) const COUNT: usize = Register::BSR0.id() as usize + 1;

const fn spell(id: u16) -> Name {
    let Ok(r) = Register::from_id(id) else {
        return Name::new(b"?");
    };
    let k = r.index();
    if r.segment_field() {
        const SEGMENTS: [&[u8]; 8] = [b"es", b"cs", b"ss", b"ds", b"fs", b"gs", b"sreg6", b"sreg7"];
        Name::new(SEGMENTS[k as usize])
    } else if r.is_cr() {
        Name::numbered(b"cr", k, b"")
    } else if r.is_dr() {
        Name::numbered(b"dr", k, b"")
    } else if r.is_tr() {
        Name::numbered(b"tr", k, b"")
    } else if r.is_bnd() {
        Name::numbered(b"bnd", k, b"")
    } else if r.is_tmm() {
        Name::numbered(b"tmm", k, b"")
    } else if r.id() == Register::BSR0.id() {
        Name::new(b"bsr0")
    } else if r.is_mm() {
        Name::numbered(b"mm", k, b"")
    } else if r.is_opmask() {
        Name::numbered(b"k", k, b"")
    } else if r.bits() == 128 {
        Name::numbered(b"xmm", k, b"")
    } else if r.bits() == 256 {
        Name::numbered(b"ymm", k, b"")
    } else if r.bits() == 512 {
        Name::numbered(b"zmm", k, b"")
    } else if r.is_high8() {
        const HIGH: [&[u8]; 4] = [b"ah", b"ch", b"dh", b"bh"];
        Name::new(HIGH[k as usize])
    } else if k < 8 {
        const LOW: [[&[u8]; 8]; 4] = [
            [b"al", b"cl", b"dl", b"bl", b"spl", b"bpl", b"sil", b"dil"],
            [b"ax", b"cx", b"dx", b"bx", b"sp", b"bp", b"si", b"di"],
            [
                b"eax", b"ecx", b"edx", b"ebx", b"esp", b"ebp", b"esi", b"edi",
            ],
            [
                b"rax", b"rcx", b"rdx", b"rbx", b"rsp", b"rbp", b"rsi", b"rdi",
            ],
        ];
        let row = match r.bits() {
            8 => 0,
            16 => 1,
            32 => 2,
            _ => 3,
        };
        Name::new(LOW[row][k as usize])
    } else {
        let suffix: &[u8] = match r.bits() {
            8 => b"b",
            16 => b"w",
            32 => b"d",
            _ => b"",
        };
        Name::numbered(b"r", k, suffix)
    }
}

const fn table() -> [Name; COUNT] {
    let mut names = [Name::new(b"?"); COUNT];
    let mut id = 0;
    while id < COUNT {
        names[id] = spell(id as u16);
        id += 1;
    }
    names
}

/// The spellings, for other compile-time tables.
pub(super) const TABLE: [Name; COUNT] = table();
static NAMES: [Name; COUNT] = TABLE;
static UNKNOWN: Name = Name::new(b"?");

/// Packed 64-bit register spellings (7 ASCII bytes + `len` in byte 7),
/// indexed by the 9-bit slot ID (`0..512`) so lookups need no clamp.
static PACKED: [u64; 512] = {
    assert!(COUNT < 512);
    let mut t = [Name::new(b"?").word(); 512];
    let mut i = 0;
    while i < COUNT {
        t[i] = TABLE[i].word();
        i += 1;
    }
    t
};

pub(super) fn valid(id: u16) -> bool {
    id != 0 && usize::from(id) < COUNT
}

pub(super) fn register(id: u16) -> &'static Name {
    NAMES.get(usize::from(id)).unwrap_or(&UNKNOWN)
}

#[inline(always)]
pub(super) fn packed(id: u16) -> u64 {
    PACKED[usize::from(id.min(511))]
}

#[cfg(test)]
mod tests {
    #[test]
    fn spellings() {
        for (id, text) in [
            (1, "al"),
            (97, "rax"),
            (104, "rdi"),
            (105, "r8"),
            (73, "r8d"),
            (128, "r31"),
            (129, "ah"),
            (133, "xmm0"),
            (165, "xmm16"),
            (229, "k0"),
            (253, "es"),
            (389, "bsr0"),
            (0, "?"),
            (390, "?"),
        ] {
            assert_eq!(super::register(id).text(), text.as_bytes(), "{id}");
        }
    }
}
