//! Constraints requiring the enclosing PUC function. Instruction grouping,
//! open results and loop windows are checked separately in code and pairs.
use super::{Constant, Dialect, Error, Prototype, Reader, Result};
use varcha_core::{Instruction, Operand};

pub(super) fn abc(d: Dialect, word: u32) -> (u32, u32, u32) {
    let a = (word >> d.opcode_bits()) & 255;
    if d == Dialect::Lua54 {
        (a, word >> 16 & 255, word >> 24)
    } else {
        (a, word >> 23, word >> 14 & 511)
    }
}

// Check exclusive ends as wider integers. The B/C fields can themselves
// exceed the size of the frame. Zero open counts add no fixed slots here.
pub(super) fn check_span(d: Dialect, name: &str, word: u32, stack: u8) -> Result<()> {
    use Dialect::*;
    let (a, b, c) = abc(d, word);
    let end = match name {
        "LOADNIL" if d == Lua51 => {
            if b < a {
                return Err(Error::Range);
            }
            b + 1
        }
        "LOADNIL" | "SETLIST" => a + b + 1,
        "SELF" => a + 2,
        "CONCAT" if d == Lua54 => {
            if b < 2 {
                return Err(Error::Range);
            }
            a + b
        }
        "CONCAT" => {
            if c <= b {
                return Err(Error::Range);
            }
            c + 1
        }
        // CALL reads the function and B-1 arguments, then writes C-1
        // results at the same base. TAILCALL never returns into this frame.
        "CALL" => a + b.max(c.saturating_sub(1)),
        "TAILCALL" => a + b,
        "RETURN" => a + b.saturating_sub(1),
        "VARARG" => a + (if d == Lua54 { c } else { b }).saturating_sub(1),
        // Nonzero A encodes the first register to close plus one.
        "JMP" if matches!(d, Lua52 | Lua53) => a,
        _ => return Ok(()),
    };
    if end > u32::from(stack) {
        Err(Error::Range)
    } else {
        Ok(())
    }
}

#[inline]
pub(super) fn check_span_54(op: u8, a: u32, b: u32, c: u32, stack: u32) -> Result<()> {
    let end = match op {
        8 | 78 => a + b + 1, // LOADNIL | SETLIST
        20 => a + 2,         // SELF
        53 => {
            // CONCAT
            if b < 2 {
                return Err(Error::Range);
            }
            a + b
        }
        68 => a + b.max(c.saturating_sub(1)), // CALL
        69 => a + b,                          // TAILCALL
        70 => a + b.saturating_sub(1),        // RETURN
        80 => a + c.saturating_sub(1),        // VARARG
        _ => return Ok(()),
    };
    if end > stack {
        Err(Error::Range)
    } else {
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Tag {
    Other,
    Float,
    Integer,
    ShortString,
    LongString,
}
impl Tag {
    fn of(value: Constant<'_>) -> Self {
        match value {
            Constant::Integer(_) => Self::Integer,
            Constant::Number(_) => Self::Float,
            // Stock PUC 5.4 loadString uses LUAI_MAXSHORTLEN, regardless
            // of which of the two string tags the chunk used.
            Constant::String(bytes) if bytes.len() <= 40 => Self::ShortString,
            Constant::String(_) => Self::LongString,
            _ => Self::Other,
        }
    }
}

// 5.3 and 5.4 need only the first 256 tags. Lua 5.1 GETGLOBAL and
// SETGLOBAL use 18-bit Bx indexes. Cache a 256-entry window and index
// every 1024th record lazily to bound the cost of out-of-order lookups.
// This avoids rescanning an entire pool for each global or using a heap.
pub(super) struct Tags {
    page: usize,
    entries: [Tag; 256],
    offsets: [usize; 256],
    indexed: usize,
}
impl Tags {
    pub fn new() -> Self {
        Self {
            page: usize::MAX,
            entries: [Tag::Other; 256],
            offsets: [0; 256],
            indexed: 0,
        }
    }
    pub fn get(&mut self, p: &Prototype<'_>, index: usize) -> Result<Tag> {
        if index >= p.constant_count || index >= 1 << 18 {
            return Err(Error::Range);
        }
        let page = index / 256;
        if page != self.page {
            let block = page / 4;
            let mut reader = Reader::new(p.constants, p.format);
            reader.pos = self.offsets[self.indexed.min(block)];
            while self.indexed < block {
                for _ in 0..1024 {
                    reader.constant()?;
                }
                self.indexed += 1;
                self.offsets[self.indexed] = reader.pos;
            }
            for _ in 0..(page % 4) * 256 {
                reader.constant()?;
            }
            for entry in self.entries.iter_mut().take(p.constant_count - page * 256) {
                *entry = Tag::of(reader.constant()?);
            }
            self.page = page;
        }
        Ok(self.entries[index % 256])
    }

    pub fn check_key(&mut self, p: &Prototype<'_>, i: &Instruction<'_>) -> Result<()> {
        use Dialect::*;
        let (slot, short) = match (p.format.dialect, i.mnemonic) {
            (Lua51, "GETGLOBAL" | "SETGLOBAL") => (1, false),
            (Lua53 | Lua54, "SELF") => (2, false),
            (Lua54, "GETTABUP" | "GETFIELD") => (2, true),
            (Lua54, "SETTABUP" | "SETFIELD") => (1, true),
            _ => return Ok(()),
        };
        // SELF's RK register alternative requires a runtime string.
        let Operand::Index(k) = i.operands[slot] else {
            return Ok(());
        };
        match self.get(p, k as usize)? {
            Tag::ShortString => Ok(()),
            Tag::LongString if !short => Ok(()),
            _ => Err(Error::Context),
        }
    }
}

pub(super) struct Tags54 {
    loaded: bool,
    entries: [Tag; 256],
}
impl Tags54 {
    #[inline]
    pub fn new() -> Self {
        Self {
            loaded: false,
            entries: [Tag::Other; 256],
        }
    }
    #[inline]
    pub fn get(&mut self, p: &Prototype<'_>, index: usize) -> Result<Tag> {
        if index >= p.constant_count || index >= 256 {
            return Err(Error::Range);
        }
        if !self.loaded {
            self.load(p)?;
        }
        Ok(self.entries[index])
    }
    #[cold]
    fn load(&mut self, p: &Prototype<'_>) -> Result<()> {
        let mut reader = Reader::new(p.constants, p.format);
        let limit = p.constant_count.min(256);
        for entry in &mut self.entries[..limit] {
            *entry = Tag::of(reader.constant()?);
        }
        self.loaded = true;
        Ok(())
    }
    #[inline]
    pub fn check_key_54(&mut self, p: &Prototype<'_>, op: u8, word: u32) -> Result<()> {
        let (k, short) = match op {
            11 | 14 => (word >> 24, true),
            15 | 18 => ((word >> 16) & 255, true),
            20 if word & 0x8000 != 0 => (word >> 24, false),
            _ => return Ok(()),
        };
        match self.get(p, k as usize)? {
            Tag::ShortString => Ok(()),
            Tag::LongString if !short => Ok(()),
            _ => Err(Error::Context),
        }
    }
}
