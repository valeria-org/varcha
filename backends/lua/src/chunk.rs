//! Checked, borrowed views of PUC Lua 5.1 through 5.4 chunks.
//! No allocation, native struct casts or assumptions about host byte order.
use super::{BIG_ENDIAN, Dialect, unpack};
use varcha_core::{Error, Profile, Result};

mod code;
pub use code::{Capture, Instructions};
#[cfg(feature = "encode")]
mod debug;
mod frame;
mod pairs;
pub use pairs::{ForKind, ForLoop};

/// Upper bound on the number of active prototypes, including the root.
pub const MAX_DEPTH: usize = 64;

/// Validated, borrowed view of a complete PUC Lua 5.1 through 5.4 binary chunk.
#[derive(Clone, Copy, Debug)]
pub struct Chunk<'a> {
    bytes: &'a [u8],
    profile: Profile,
    count: usize,
}

/// Borrowed view of one function prototype inside a PUC Lua binary chunk.
#[derive(Clone, Copy, Debug)]
pub struct Prototype<'a> {
    /// Depth-first, parent-before-child index, starting at zero.
    pub index: usize,
    /// Preorder index of the enclosing prototype, or `None` for the root.
    pub parent: Option<usize>,
    /// Effective name, including inheritance from the parent.
    pub source: Option<&'a [u8]>,
    /// First source line of the function definition (`0` when stripped or chunk root).
    pub first_line: usize,
    /// Last source line of the function definition (`0` when stripped or chunk root).
    pub last_line: usize,
    /// Number of fixed parameters.
    pub parameters: u8,
    /// Whether the function accepts varargs.
    pub vararg: bool,
    /// Declared register frame size (`maxstacksize`).
    pub stack_size: u8,
    /// Byte offset of `code` from the start of the chunk file.
    pub code_offset: usize,
    /// Raw 32-bit instruction words in chunk byte order.
    pub code: &'a [u8],
    /// Number of entries in the constant pool.
    pub constant_count: usize,
    /// Number of direct child prototypes.
    pub child_count: usize,
    /// Number of upvalues captured by this function.
    pub upvalue_count: usize,
    /// Two bytes per capture in 5.2 and 5.3, three in 5.4. In 5.1 the
    /// sources live in the enclosing CLOSURE instruction instead.
    pub upvalues: &'a [u8],
    /// Number of local-variable debug records.
    pub local_count: usize,
    /// Number of upvalue name records (`0` or `upvalue_count`).
    pub named_upvalues: usize,
    format: Format,
    file: &'a [u8],
    children_at: usize,
    depth: usize,
    constants: &'a [u8],
    lines: &'a [u8],
    absolute: &'a [u8],
    locals: &'a [u8],
    names: &'a [u8],
    #[cfg(feature = "encode")]
    count_at: usize,
    #[cfg(feature = "encode")]
    debug_start: usize,
    #[cfg(feature = "encode")]
    debug_end: usize,
}

/// Debug lifetime record for one local variable in a prototype.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Local<'a> {
    /// Variable name bytes, if present.
    pub name: Option<&'a [u8]>,
    /// Inclusive start and exclusive end, in bytes relative to the code slice.
    pub start: usize,
    /// Exclusive end byte offset relative to the code slice.
    pub end: usize,
}

/// One typed entry in a PUC Lua or LuaJIT table constant pool.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Constant<'a> {
    /// Lua `nil`.
    Nil,
    /// Lua boolean value.
    Boolean(bool),
    /// Signed 64-bit integer constant (Lua 5.3/5.4 and LuaJIT table keys/values).
    Integer(i64),
    /// IEEE binary64 floating-point constant.
    Number(f64),
    /// Borrowed byte string constant.
    String(&'a [u8]),
}

#[derive(Clone, Copy, Debug)]
struct Format {
    dialect: Dialect,
    profile: Profile,
    size_t: usize,
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    format: Format,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], format: Format) -> Self {
        Self {
            bytes,
            pos: 0,
            format,
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Overflow)?;
        let bytes = self.bytes.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn unsigned(&mut self, max: usize) -> Result<usize> {
        let mut n = 0usize;
        loop {
            let b = self.byte()?;
            if b == 0 && n == 0 {
                return Err(Error::Invalid);
            }
            if n >= max >> 7 {
                return Err(Error::Range);
            }
            n = n << 7 | usize::from(b & 127);
            if b >= 128 {
                return Ok(n);
            }
        }
    }

    fn count(&mut self) -> Result<usize> {
        if self.format.dialect == Dialect::Lua54 {
            return self.unsigned(i32::MAX as usize);
        }
        let n = unpack(self.format.profile, self.take(4)?);
        if n > i32::MAX as u32 {
            return Err(Error::Range);
        }
        Ok(n as usize)
    }

    fn bits(&mut self) -> Result<u64> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| Error::Truncated)?;
        Ok(if self.format.profile.options & BIG_ENDIAN == 0 {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    }

    fn size_t(&mut self) -> Result<usize> {
        if self.format.size_t == 4 {
            Ok(unpack(self.format.profile, self.take(4)?) as usize)
        } else {
            usize::try_from(self.bits()?).map_err(|_| Error::Range)
        }
    }

    fn string(&mut self) -> Result<Option<&'a [u8]>> {
        let terminated = matches!(self.format.dialect, Dialect::Lua51 | Dialect::Lua52);
        let n = match self.format.dialect {
            Dialect::Lua54 => self.unsigned(usize::MAX)?,
            Dialect::Lua53 => match self.byte()? {
                255 => self.size_t()?,
                n => usize::from(n),
            },
            _ => self.size_t()?,
        };
        if n == 0 {
            return Ok(None);
        }
        let value = self.take(n - 1)?;
        if terminated && self.byte()? != 0 {
            return Err(Error::Invalid);
        }
        Ok(Some(value))
    }

    fn constant(&mut self) -> Result<Constant<'a>> {
        let v54 = self.format.dialect == Dialect::Lua54;
        let tagged = v54 || self.format.dialect == Dialect::Lua53;
        match self.byte()? {
            0 => Ok(Constant::Nil),
            1 if v54 => Ok(Constant::Boolean(false)),
            17 if v54 => Ok(Constant::Boolean(true)),
            1 => match self.byte()? {
                b @ 0..=1 => Ok(Constant::Boolean(b == 1)),
                _ => Err(Error::Invalid),
            },
            19 | 20 if !tagged => Err(Error::Invalid),
            // Lua 5.4 exchanged the integer and floating point type tags.
            tag @ (3 | 19) if (tag == 3) == v54 => Ok(Constant::Integer(self.bits()? as i64)),
            3 | 19 => Ok(Constant::Number(f64::from_bits(self.bits()?))),
            4 | 20 => Ok(Constant::String(self.string()?.ok_or(Error::Invalid)?)),
            _ => Err(Error::Invalid),
        }
    }

    fn header(bytes: &'a [u8]) -> Result<Self> {
        use Dialect::*;
        const MARKER: &[u8] = b"\x19\x93\r\n\x1a\n";
        let mut r = Self::new(
            bytes,
            Format {
                profile: Lua54.profile(),
                dialect: Lua54,
                size_t: 0,
            },
        );
        if r.take(4)? != b"\x1bLua" {
            return Err(Error::Invalid);
        }
        let dialect = match r.byte()? {
            0x51 => Lua51,
            0x52 => Lua52,
            0x53 => Lua53,
            0x54 => Lua54,
            _ => return Err(Error::Profile),
        };
        if r.byte()? != 0 {
            return Err(Error::Profile);
        }
        let old = matches!(dialect, Lua51 | Lua52);
        let options = if old {
            match r.byte()? {
                0 => BIG_ENDIAN,
                1 => 0,
                _ => return Err(Error::Profile),
            }
        } else {
            if r.take(6)? != MARKER {
                return Err(Error::Invalid);
            }
            0
        };
        let mut format = Format {
            dialect,
            profile: dialect.profile().with_options(options),
            size_t: 0,
        };
        if dialect != Lua54 {
            if r.byte()? != 4 {
                return Err(Error::Profile);
            }
            format.size_t = match r.byte()? {
                n @ (4 | 8) => usize::from(n),
                _ => return Err(Error::Profile),
            };
        }
        if old {
            if r.take(3)? != [4, 8, 0] {
                return Err(Error::Profile);
            }
            if dialect == Lua52 && r.take(6)? != MARKER {
                return Err(Error::Invalid);
            }
        } else {
            if r.take(3)? != [4, 8, 8] {
                return Err(Error::Profile);
            }
            let integer = r.take(8)?;
            let number = r.take(8)?;
            if integer == 0x5678i64.to_be_bytes() && number == 370.5f64.to_be_bytes() {
                format.profile = dialect.profile().with_options(BIG_ENDIAN);
            } else if integer != 0x5678i64.to_le_bytes() || number != 370.5f64.to_le_bytes() {
                return Err(Error::Profile);
            }
        }
        r.format = format;
        Ok(r)
    }

    fn local(&mut self) -> Result<Local<'a>> {
        let name = self.string()?;
        let start = self.count()?.checked_mul(4).ok_or(Error::Overflow)?;
        let end = self.count()?.checked_mul(4).ok_or(Error::Overflow)?;
        Ok(Local { name, start, end })
    }

    fn skip_debug(&mut self) -> Result<()> {
        if self.format.dialect == Dialect::Lua52 {
            self.string()?;
        }
        let n = self.count()?;
        if self.format.dialect == Dialect::Lua54 {
            self.take(n)?;
            let count = self.count()?;
            for _ in 0..count {
                self.count()?;
                self.count()?;
            }
        } else {
            self.take(n.checked_mul(4).ok_or(Error::Overflow)?)?;
        }
        let local_count = self.count()?;
        for _ in 0..local_count {
            self.string()?;
            self.count()?;
            self.count()?;
        }
        let named_upvalues = self.count()?;
        for _ in 0..named_upvalues {
            self.string()?;
        }
        Ok(())
    }

    fn prototype_selected(
        &mut self,
        target: usize,
        count: &mut usize,
        parent: Option<&Prototype<'a>>,
        depth: usize,
    ) -> Result<Option<Prototype<'a>>> {
        if depth >= MAX_DEPTH {
            return Err(Error::Range);
        }
        let index = *count;
        *count = count.checked_add(1).ok_or(Error::Overflow)?;
        let d = self.format.dialect;
        let source = if d == Dialect::Lua52 {
            None
        } else {
            self.string()?.or_else(|| parent.and_then(|p| p.source))
        };
        let first_line = self.count()?;
        let last_line = self.count()?;
        let upvalue_count = if d == Dialect::Lua51 {
            usize::from(self.byte()?)
        } else {
            0
        };
        let parameters = self.byte()?;
        let vararg = self.byte()?;
        let stack_size = self.byte()?;
        #[cfg(feature = "encode")]
        let count_at = self.pos;
        let words = self.count()?;
        let code_offset = self.pos;
        let code = self.take(words.checked_mul(4).ok_or(Error::Overflow)?)?;
        let constant_count = self.count()?;
        let constants_at = self.pos;
        for _ in 0..constant_count {
            self.constant()?;
        }
        let constants = &self.bytes[constants_at..self.pos];
        let mut p = Prototype {
            index,
            parent: parent.map(|p| p.index),
            source,
            first_line,
            last_line,
            parameters,
            vararg: vararg != 0,
            stack_size,
            code_offset,
            code,
            constant_count,
            child_count: 0,
            upvalue_count,
            upvalues: &[],
            local_count: 0,
            named_upvalues: 0,
            format: self.format,
            file: self.bytes,
            children_at: 0,
            depth,
            constants,
            lines: &[],
            absolute: &[],
            locals: &[],
            names: &[],
            #[cfg(feature = "encode")]
            count_at,
            #[cfg(feature = "encode")]
            debug_start: 0,
            #[cfg(feature = "encode")]
            debug_end: 0,
        };
        let stride = if d == Dialect::Lua54 { 3 } else { 2 };
        if matches!(d, Dialect::Lua53 | Dialect::Lua54) {
            p.upvalue_count = self.count()?;
            p.upvalues = self.take(p.upvalue_count * stride)?;
        }
        p.child_count = self.count()?;
        p.children_at = self.pos;
        for _ in 0..p.child_count {
            if let Some(found) = self.prototype_selected(target, count, Some(&p), depth + 1)? {
                return Ok(Some(found));
            }
        }
        if d == Dialect::Lua52 {
            p.upvalue_count = self.count()?;
            p.upvalues = self.take(p.upvalue_count * stride)?;
        }
        if index == target {
            self.debug(&mut p)?;
            return Ok(Some(p));
        }
        self.skip_debug()?;
        Ok(None)
    }

    fn visit_prototypes(
        &mut self,
        count: &mut usize,
        parent: Option<&Prototype<'a>>,
        depth: usize,
        f: &mut impl FnMut(Prototype<'a>) -> Result<()>,
    ) -> Result<()> {
        if depth >= MAX_DEPTH {
            return Err(Error::Range);
        }
        let index = *count;
        *count = count.checked_add(1).ok_or(Error::Overflow)?;
        let d = self.format.dialect;
        let source = if d == Dialect::Lua52 {
            None
        } else {
            self.string()?.or_else(|| parent.and_then(|p| p.source))
        };
        let first_line = self.count()?;
        let last_line = self.count()?;
        let upvalue_count = if d == Dialect::Lua51 {
            usize::from(self.byte()?)
        } else {
            0
        };
        let parameters = self.byte()?;
        let vararg = self.byte()?;
        let stack_size = self.byte()?;
        #[cfg(feature = "encode")]
        let count_at = self.pos;
        let words = self.count()?;
        let code_offset = self.pos;
        let code = self.take(words.checked_mul(4).ok_or(Error::Overflow)?)?;
        let constant_count = self.count()?;
        let constants_at = self.pos;
        for _ in 0..constant_count {
            self.constant()?;
        }
        let constants = &self.bytes[constants_at..self.pos];
        let mut p = Prototype {
            index,
            parent: parent.map(|p| p.index),
            source,
            first_line,
            last_line,
            parameters,
            vararg: vararg != 0,
            stack_size,
            code_offset,
            code,
            constant_count,
            child_count: 0,
            upvalue_count,
            upvalues: &[],
            local_count: 0,
            named_upvalues: 0,
            format: self.format,
            file: self.bytes,
            children_at: 0,
            depth,
            constants,
            lines: &[],
            absolute: &[],
            locals: &[],
            names: &[],
            #[cfg(feature = "encode")]
            count_at,
            #[cfg(feature = "encode")]
            debug_start: 0,
            #[cfg(feature = "encode")]
            debug_end: 0,
        };
        let stride = if d == Dialect::Lua54 { 3 } else { 2 };
        if matches!(d, Dialect::Lua53 | Dialect::Lua54) {
            p.upvalue_count = self.count()?;
            p.upvalues = self.take(p.upvalue_count * stride)?;
        }
        p.child_count = self.count()?;
        p.children_at = self.pos;
        for _ in 0..p.child_count {
            self.visit_prototypes(count, Some(&p), depth + 1, f)?;
        }
        if d == Dialect::Lua52 {
            p.upvalue_count = self.count()?;
            p.upvalues = self.take(p.upvalue_count * stride)?;
        }
        self.debug(&mut p)?;
        f(p)
    }

    fn debug(&mut self, p: &mut Prototype<'a>) -> Result<()> {
        // In Lua 5.2 the source is serialized with debug info, after the children.
        if self.format.dialect == Dialect::Lua52 {
            p.source = self.string()?;
        }
        #[cfg(feature = "encode")]
        {
            p.debug_start = self.pos;
        }
        let words = p.code.len() / 4;
        let n = self.count()?;
        if n != 0 && n != words {
            return Err(Error::Invalid);
        }
        if self.format.dialect == Dialect::Lua54 {
            p.lines = self.take(n)?;
            self.absolute_lines(p)?;
        } else {
            let at = self.pos;
            for _ in 0..n {
                self.count()?;
            }
            p.lines = &self.bytes[at..self.pos];
        }
        p.local_count = self.count()?;
        let start = self.pos;
        for _ in 0..p.local_count {
            let local = self.local()?;
            if local.start > local.end || local.end > p.code.len() {
                return Err(Error::Range);
            }
        }
        p.locals = &self.bytes[start..self.pos];
        #[cfg(feature = "encode")]
        {
            p.debug_end = self.pos;
        }
        p.named_upvalues = self.count()?;
        if p.named_upvalues != 0 && p.named_upvalues != p.upvalue_count {
            return Err(Error::Invalid);
        }
        let start = self.pos;
        for _ in 0..p.named_upvalues {
            self.string()?;
        }
        p.names = &self.bytes[start..self.pos];
        Ok(())
    }

    fn absolute_lines(&mut self, p: &mut Prototype<'a>) -> Result<()> {
        let count = self.count()?;
        let absolute = self.pos;
        let mut seen = 0;
        let mut line = p.first_line;
        for (pc, &delta) in p.lines.iter().enumerate() {
            if delta == 0x80 {
                if seen >= count || self.count()? != pc {
                    return Err(Error::Invalid);
                }
                line = self.count()?;
                seen += 1;
            } else {
                line = line
                    .checked_add_signed(delta as i8 as isize)
                    .filter(|&n| n <= i32::MAX as usize)
                    .ok_or(Error::Range)?;
            }
        }
        if seen != count {
            return Err(Error::Invalid);
        }
        p.absolute = &self.bytes[absolute..self.pos];
        Ok(())
    }

    /// Return the number of parent upvalues required by this function.
    /// In Lua 5.2 the parent count has not yet been read at this point.
    fn captures(&mut self, p: &mut Prototype<'a>, parent: Option<&Prototype<'a>>) -> Result<usize> {
        p.upvalue_count = self.count()?;
        if p.upvalue_count > 255 {
            return Err(Error::Range);
        }
        let stride = if self.format.dialect == Dialect::Lua54 {
            3
        } else {
            2
        };
        p.upvalues = self.take(p.upvalue_count * stride)?;
        let mut needed = 0;
        for item in p.upvalues.chunks_exact(stride) {
            if item[0] > 1 || (stride == 3 && item[2] > 3) {
                return Err(Error::Invalid);
            }
            if let Some(outer) = parent {
                if item[0] == 0 {
                    needed = needed.max(usize::from(item[1]) + 1);
                } else if item[1] >= outer.stack_size {
                    return Err(Error::Range);
                }
            }
        }
        Ok(needed)
    }

    fn prototype(
        &mut self,
        tree: &mut Tree<'a>,
        parent: Option<&Prototype<'a>>,
        depth: usize,
        visit: &mut impl FnMut(Prototype<'a>) -> Result<()>,
    ) -> Result<usize> {
        if depth >= MAX_DEPTH {
            return Err(Error::Range);
        }
        let index = tree.count;
        tree.count = tree.count.checked_add(1).ok_or(Error::Overflow)?;
        let d = self.format.dialect;
        let source = if d == Dialect::Lua52 {
            None
        } else {
            self.string()?.or_else(|| parent.and_then(|p| p.source))
        };
        let first_line = self.count()?;
        let last_line = self.count()?;
        let upvalue_count = if d == Dialect::Lua51 {
            usize::from(self.byte()?)
        } else {
            0
        };
        let parameters = self.byte()?;
        let vararg = self.byte()?;
        let stack_size = self.byte()?;
        // Lua 5.1 may also allocate the compatibility 'arg' table.
        let valid_vararg = if d == Dialect::Lua51 {
            matches!(vararg, 0 | 2 | 3 | 7)
        } else {
            vararg <= 1
        };
        if first_line > last_line || !valid_vararg || stack_size < 2 || parameters > stack_size {
            return Err(Error::Invalid);
        }
        #[cfg(feature = "encode")]
        let count_at = self.pos;
        let words = self.count()?;
        let code_offset = self.pos;
        let code = self.take(words.checked_mul(4).ok_or(Error::Overflow)?)?;
        let constant_count = self.count()?;
        let constants_at = self.pos;
        for _ in 0..constant_count {
            self.constant()?;
        }
        let constants = &self.bytes[constants_at..self.pos];
        let mut p = Prototype {
            index,
            parent: parent.map(|p| p.index),
            source,
            first_line,
            last_line,
            parameters,
            vararg: vararg != 0,
            stack_size,
            code_offset,
            code,
            constant_count,
            child_count: 0,
            upvalue_count,
            upvalues: &[],
            local_count: 0,
            named_upvalues: 0,
            format: self.format,
            file: self.bytes,
            children_at: 0,
            depth,
            constants,
            lines: &[],
            absolute: &[],
            locals: &[],
            names: &[],
            #[cfg(feature = "encode")]
            count_at,
            #[cfg(feature = "encode")]
            debug_start: 0,
            #[cfg(feature = "encode")]
            debug_end: 0,
        };
        let mut needed = 0;
        if matches!(d, Dialect::Lua53 | Dialect::Lua54) {
            needed = self.captures(&mut p, parent)?;
            if parent.is_none() && p.upvalue_count != tree.root_captures {
                return Err(Error::Invalid);
            }
        }
        p.child_count = self.count()?;
        p.children_at = self.pos;
        let mut required = 0;
        for _ in 0..p.child_count {
            required = required.max(self.prototype(tree, Some(&p), depth + 1, visit)?);
        }
        if d == Dialect::Lua52 {
            needed = self.captures(&mut p, parent)?;
        }
        if required > p.upvalue_count {
            return Err(Error::Range);
        }
        self.debug(&mut p)?;
        if tree.selected.is_none() {
            p.check_code(code)?;
            visit(p)?;
        } else if tree.selected == Some(index) {
            tree.found = Some(p);
        }
        Ok(needed)
    }
}

struct Tree<'a> {
    profile: Profile,
    root_captures: usize,
    count: usize,
    selected: Option<usize>,
    found: Option<Prototype<'a>>,
}

// Keep iteration over sibling closures linear in the usual compiler order.
// Only an out-of-order child reference needs to rewind this scan.
#[derive(Default)]
struct ChildCursor {
    next: usize,
    file_offset: usize,
    preorder: usize,
}

fn scan<'a>(
    bytes: &'a [u8],
    selected: Option<usize>,
    visit: &mut impl FnMut(Prototype<'a>) -> Result<()>,
) -> Result<Tree<'a>> {
    let mut r = Reader::header(bytes)?;
    let mut tree = Tree {
        profile: r.format.profile,
        root_captures: if matches!(r.format.dialect, Dialect::Lua53 | Dialect::Lua54) {
            usize::from(r.byte()?)
        } else {
            0
        },
        count: 0,
        selected,
        found: None,
    };
    r.prototype(&mut tree, None, 0, visit)?;
    if r.pos != bytes.len() {
        return Err(Error::Invalid);
    }
    Ok(tree)
}

fn scan_selected(bytes: &[u8], target: usize) -> Result<Prototype<'_>> {
    let mut r = Reader::header(bytes)?;
    if matches!(r.format.dialect, Dialect::Lua53 | Dialect::Lua54) {
        r.byte()?;
    }
    let mut count = 0usize;
    r.prototype_selected(target, &mut count, None, 0)?
        .ok_or(Error::Range)
}

impl<'a> Chunk<'a> {
    /// Parse one complete binary chunk. Trailing bytes are rejected.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        Self::parse_and_visit(bytes, |_| Ok(()))
    }

    /// Parse and validate one complete binary chunk while visiting each
    /// validated [`Prototype`] in postorder (`Prototype::index` carries its
    /// zero-based preorder index) in a single pass.
    ///
    /// Every prototype passes full structural and `check_code` verification
    /// before `f` is called; returning `Err` from `f` aborts immediately, and
    /// trailing bytes after the root prototype still fail with `Error::Invalid`.
    pub fn parse_and_visit(
        bytes: &'a [u8],
        mut f: impl FnMut(Prototype<'a>) -> Result<()>,
    ) -> Result<Self> {
        let tree = scan(bytes, None, &mut f)?;
        Ok(Self {
            bytes,
            profile: tree.profile,
            count: tree.count,
        })
    }

    /// Return the dialect profile inferred from the chunk header.
    pub fn profile(&self) -> Profile {
        self.profile
    }
    /// Return the total number of prototypes in the chunk, including the root.
    pub fn prototype_count(&self) -> usize {
        self.count
    }

    /// Find a prototype by preorder index. Each lookup scans the chunk without building an index.
    pub fn prototype(&self, index: usize) -> Result<Prototype<'a>> {
        if index >= self.count {
            return Err(Error::Range);
        }
        scan_selected(self.bytes, index)
    }

    /// Visit every prototype in the chunk in a single pass without rescanning
    /// from the chunk root.
    ///
    /// Each [`Prototype`] is yielded with its debug metadata populated once its
    /// nested child subtree has been read (postorder; [`Prototype::index`]
    /// carries its zero-based preorder index).
    pub fn visit_prototypes(&self, mut f: impl FnMut(Prototype<'a>) -> Result<()>) -> Result<()> {
        let mut r = Reader::header(self.bytes)?;
        if matches!(r.format.dialect, Dialect::Lua53 | Dialect::Lua54) {
            r.byte()?;
        }
        let mut count = 0usize;
        r.visit_prototypes(&mut count, None, 0, &mut f)
    }
}

impl<'a> Prototype<'a> {
    /// Return the dialect profile of this prototype.
    pub fn profile(&self) -> Profile {
        self.format.profile
    }

    /// Structurally verify this prototype and all nested child prototypes without
    /// allocating.
    ///
    /// Checks:
    /// - valid PUC Lua 5.1–5.4 profile, nesting depth (`< MAX_DEPTH`), header
    ///   bounds (`stack_size >= 2`, `parameters <= stack_size`,
    ///   `first_line <= last_line`, `upvalue_count <= 255`),
    /// - `upvalues` descriptor slice length and byte tags (Lua 5.2–5.4),
    /// - line-table decoding and length consistency,
    /// - instruction opcodes, `EXTRAARG` grouping, `CLOSURE` capture counts and
    ///   bounds against `stack_size` / `upvalue_count`, register indices and
    ///   fixed register spans, constant/upvalue/prototype index bounds, constant
    ///   key kinds, branch target bounds/alignment/entry rules, open-result
    ///   chains, loop boundaries, Lua 5.4 arithmetic pairs, and terminator,
    /// - recursive verification of every nested child prototype.
    ///
    /// Needs runtime context (not checked here): dynamic register values and
    /// types, runtime open-result counts, metatable behavior, global
    /// environment contents, capture lifetimes, and non-compiler control flow.
    pub fn verify(&self) -> Result<()> {
        let d = crate::dialect(self.format.profile)?;
        if !matches!(
            d,
            Dialect::Lua51 | Dialect::Lua52 | Dialect::Lua53 | Dialect::Lua54
        ) {
            return Err(Error::Profile);
        }
        if self.depth >= MAX_DEPTH {
            return Err(Error::Range);
        }
        if self.first_line > self.last_line
            || self.stack_size < 2
            || self.parameters > self.stack_size
        {
            return Err(Error::Invalid);
        }
        if self.upvalue_count > 255 {
            return Err(Error::Range);
        }
        let stride = match d {
            Dialect::Lua51 => 0,
            Dialect::Lua54 => 3,
            _ => 2,
        };
        let expected_uv_len = self
            .upvalue_count
            .checked_mul(stride)
            .ok_or(Error::Overflow)?;
        if self.upvalues.len() != expected_uv_len {
            return Err(Error::Invalid);
        }
        if stride != 0 {
            for item in self.upvalues.chunks_exact(stride) {
                if item[0] > 1 || (stride == 3 && item[2] > 3) {
                    return Err(Error::Invalid);
                }
            }
        }
        if self.code.len() & 3 != 0 {
            return Err(Error::Alignment);
        }
        if !self.lines.is_empty() && d == Dialect::Lua54 && self.lines.len() != self.code.len() / 4
        {
            return Err(Error::Invalid);
        }
        for line in self.word_lines() {
            line?;
        }
        self.check_code(self.code)?;
        for child in self.children() {
            child?.verify()?;
        }
        Ok(())
    }

    /// Resolve a prototype operand, whose index is local to this function.
    /// The returned prototype's index is global within the chunk.
    pub fn child(&self, n: usize) -> Result<Self> {
        self.child_at(n, &mut ChildCursor::default())
    }

    /// Direct children in operand order, with the original chunk's global indices.
    pub fn children(&self) -> impl Iterator<Item = Result<Self>> + '_ {
        let mut cursor = ChildCursor::default();
        (0..self.child_count).map(move |n| self.child_at(n, &mut cursor))
    }

    fn child_at(&self, n: usize, cursor: &mut ChildCursor) -> Result<Self> {
        if n >= self.child_count {
            return Err(Error::Range);
        }
        if cursor.next == 0 || n < cursor.next {
            cursor.next = 0;
            cursor.file_offset = self.children_at;
            cursor.preorder = self.index.checked_add(1).ok_or(Error::Overflow)?;
        }
        let mut reader = Reader::new(self.file, self.format);
        reader.pos = cursor.file_offset;
        let mut tree = Tree {
            profile: self.profile(),
            root_captures: 0,
            count: cursor.preorder,
            selected: None,
            found: None,
        };
        for _ in cursor.next..=n {
            tree.selected = Some(tree.count);
            reader.prototype(&mut tree, Some(self), self.depth + 1, &mut |_| Ok(()))?;
        }
        cursor.next = n + 1;
        cursor.file_offset = reader.pos;
        cursor.preorder = tree.count;
        tree.found.ok_or(Error::Range)
    }

    /// Iterate over constants in pool index order.
    pub fn constants(&self) -> impl Iterator<Item = Constant<'a>> + '_ {
        let mut r = Reader::new(self.constants, self.format);
        core::iter::from_fn(move || r.constant().ok())
    }

    /// Iterate over local-variable lifetime records in serialized order.
    pub fn locals(&self) -> impl Iterator<Item = Local<'a>> + '_ {
        let mut r = Reader::new(self.locals, self.format);
        core::iter::from_fn(move || r.local().ok())
    }

    /// Iterate over upvalue debug names in upvalue index order.
    pub fn upvalue_names(&self) -> impl Iterator<Item = Option<&'a [u8]>> + '_ {
        let mut r = Reader::new(self.names, self.format);
        core::iter::from_fn(move || r.string().ok())
    }

    /// Resolve a byte offset within this prototype, returning None for absent line information.
    pub fn line(&self, offset: usize) -> Result<Option<usize>> {
        if offset & 3 != 0 {
            return Err(Error::Alignment);
        }
        if offset >= self.code.len() {
            return Err(Error::Range);
        }
        if self.lines.is_empty() {
            return Ok(None);
        }
        if self.format.dialect != Dialect::Lua54 {
            let slice = self.lines.get(offset..).ok_or(Error::Range)?;
            return Reader::new(slice, self.format).count().map(Some);
        }
        self.word_lines().nth(offset / 4).ok_or(Error::Range)?
    }

    /// One location per physical instruction word, including inline operands.
    /// Walks delta-coded 5.4 debug information in a single pass.
    pub fn word_lines(&self) -> impl ExactSizeIterator<Item = Result<Option<usize>>> + '_ {
        let mut line = self.first_line;
        let mut absolute = Reader::new(self.absolute, self.format);
        let mut lines = Reader::new(self.lines, self.format);
        (0..self.code.len() / 4).map(move |pc| {
            if self.lines.is_empty() {
                return Ok(None);
            }
            if self.format.dialect != Dialect::Lua54 {
                return lines.count().map(Some);
            }
            let d = *self.lines.get(pc).ok_or(Error::Range)?;
            if d == 0x80 {
                absolute.count()?;
                line = absolute.count()?;
            } else {
                line = line
                    .checked_add_signed(d as i8 as isize)
                    .ok_or(Error::Range)?;
            }
            Ok(Some(line))
        })
    }
}

/// Policy for handling debug metadata when rewriting a prototype's bytecode.
#[cfg(feature = "encode")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DebugPolicy {
    /// Keep all existing records. Code with position metadata must retain its word count.
    Preserve,
    /// Remove line deltas, absolute-line anchors and local lifetimes only in the selected function.
    DropLocations,
}

#[cfg(feature = "encode")]
impl Chunk<'_> {
    /// Write a complete chunk to disjoint storage. All offsets in replacement code must
    /// already be relative to the selected prototype. The original chunk is never modified.
    pub fn rewrite(
        &self,
        index: usize,
        code: &[u8],
        policy: DebugPolicy,
        out: &mut [u8],
    ) -> Result<usize> {
        let p = self.prototype(index)?;
        if policy == DebugPolicy::Preserve
            && code.len() != p.code.len()
            && (!p.lines.is_empty() || p.local_count != 0)
        {
            return Err(Error::Context);
        }
        p.check_code(code)?;
        p.write_original_debug(code, policy, out)
    }
}
